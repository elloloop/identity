package grant

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

// remembered is what services were told in the last seconds, so that a program that calls a service a hundred times in
// a second is not judged a hundred times. Only an answer that says a token is good is kept. It is kept for ten seconds
// at most, which is what the service is told too.
//
// A grant that ends here is forgotten at once. On another server it goes on for those seconds at the longest.
type remembered struct {
	mu sync.Mutex
	// told has the answers, by a digest of who asked, for which token, and from where it was used.
	told map[string]told
	// over has the grants that ended in the last seconds, so that a question which began before an end keeps nothing
	// after it.
	over map[string]int64
}

// told is one answer, for as long as it is used again.
type told struct {
	worth   Worth
	grantID string
	untilMs int64
}

// mostRemembered bounds the memory. Where it is full, what has run out goes first, and then nothing more is kept until
// there is room.
const mostRemembered = 10_000

// What a service was told, as Meters.Told counts it.
const (
	toldActive     = "active"
	toldInactive   = "inactive"
	toldRemembered = "remembered"
)

// Why a token is worth nothing where may was not asked: the reason of the line program_token_inactive, beside those of
// verdict.Why.
const (
	whyNoToken    = "no_token_of_a_program" //nolint:gosec // G101: why a token is none, not a token.
	whyRefresh    = "token_is_for_renewal"
	whyOtherToken = "token_of_another_service"
	whyEnded      = "grant_ended"
)

// Introspect says what a token is worth to the service that asks, now (RFC 7662).
//
// Only a registered service is answered, and only about tokens that are for itself: of any other it learns no more than
// of nonsense. clientAddress is the network that the program called the service from. Where a rule names networks and
// none is sent, the token is worth nothing, as nobody can say that it was used from there.
//
// What cannot be read is an error and never a token that is worth nothing: a service would turn everybody away because a
// database is slow.
func (s *Service) Introspect(ctx context.Context, serviceID, secret, token, clientAddress string) (Worth, error) {
	asks, err := s.asking(ctx, serviceID, secret)
	if err != nil {
		return Worth{}, err
	}
	began, key := s.now(), askedKey(identity.ProjectOf(ctx).ID, asks.ID, token, clientAddress)
	if w, ok := s.worth.look(key, began); ok {
		s.d.Meters.Told(ctx, toldRemembered)
		return w, nil
	}
	h, err := s.find(ctx, token)
	if err != nil {
		return Worth{}, err
	}
	if why := notFor(*asks, h); why != "" {
		s.noteInactive(ctx, *asks, h, why)
		return Worth{}, nil
	}
	w, why, err := s.worthNow(ctx, *h, clientAddress)
	if err != nil {
		return Worth{}, err
	}
	if !w.Active {
		s.noteInactive(ctx, *asks, h, why)
		return Worth{}, nil
	}
	if err := s.noteUsed(ctx, h.Grant); err != nil {
		return Worth{}, err
	}
	s.worth.keep(key, h.Grant.ID, w, s.now(), min(began+toldMs, w.ExpiresAt*1000))
	s.d.Meters.Told(ctx, toldActive)
	return w, nil
}

// askedKey names a question in the memory. Each part goes in with its length, so that no two questions are one. What is
// kept is a digest, as the token itself is in no memory.
func askedKey(projectID, serviceID, token, clientAddress string) string {
	sum := sha256.New()
	for _, part := range []string{projectID, serviceID, token, clientAddress} {
		sum.Write([]byte(strconv.Itoa(len(part)) + ":" + part))
	}
	return hex.EncodeToString(sum.Sum(nil))
}

// notFor says why a service is told nothing of what it showed, or "": it is no token, none to act with, one for another
// service, or one whose grant ended.
func notFor(asks service, h *held) string {
	switch {
	case h == nil:
		return whyNoToken
	case h.Kind == identity.ProgramRefresh:
		return whyRefresh
	case h.Grant.Resource != asks.Resource:
		return whyOtherToken
	case h.Grant.EndedAtMs != 0:
		return whyEnded
	default:
		return ""
	}
}

// worthNow judges a token anew, and says why where it is worth nothing.
func (s *Service) worthNow(ctx context.Context, h held, clientAddress string) (w Worth, why string, err error) {
	if h.ExpiresAtMs <= s.now() {
		return Worth{}, whyOverdue, nil
	}
	if clientAddress == anywhere {
		clientAddress = "" // It is the word for nobody calling, and no service may say it to get past the networks of a rule.
	}
	j, err := s.kept(ctx, h.Grant, clientAddress)
	if err != nil {
		return Worth{}, "", err
	}
	if j.State != Open {
		return Worth{}, j.Why, nil
	}
	issuer, err := s.d.Origins.Of(ctx)
	if err != nil {
		return Worth{}, "", fmt.Errorf("reading where the project's pages are: %w", err)
	}
	p := ShownProgram{Name: h.Grant.Name, KnownBy: byHuman}
	if h.Grant.ClientID != "" {
		p = shown(j.Program, j.ByStaff)
	}
	w = worthOf(issuer, h, j, p, s.now())
	if !w.Active {
		return Worth{}, whyScopes, nil
	}
	return w, "", nil
}

// noteInactive counts and logs an answer that a token is worth nothing. The service is not told why. The line is at the
// level of debug, as a program may ask every second.
func (s *Service) noteInactive(ctx context.Context, asks service, h *held, why string) {
	s.d.Meters.Told(ctx, toldInactive)
	line := []zap.Field{
		refusal.ProjectID(identity.ProjectOf(ctx).ID), zap.String("service_id", asks.ID), zap.String("why", why),
	}
	if h != nil {
		line = append(line, zap.String("grant_id", h.Grant.ID))
	}
	observability.LoggerFor(ctx, s.d.Log).Debug("program_token_inactive", line...)
}

// noteUsed writes down that a grant, and its program, are used now. That is once in seenEveryMs, and any other question
// writes nothing.
func (s *Service) noteUsed(ctx context.Context, g identity.ProgramGrant) error {
	now := s.now()
	if g.LastUsedAtMs > now-seenEveryMs {
		return nil
	}
	if err := s.d.Grants.Used(ctx, g.ID, now, seenEveryMs); err != nil {
		return fmt.Errorf("noting that a grant is used: %w", err)
	}
	if g.ClientID == "" {
		return nil
	}
	if err := s.d.Programs.Used(ctx, g.ClientID, now, seenEveryMs); err != nil {
		return fmt.Errorf("noting that a program is used: %w", err)
	}
	return nil
}

// asking returns the service that asks, once it showed its secret. The comparison takes the same time for a service
// there is none of.
func (s *Service) asking(ctx context.Context, serviceID, secret string) (*service, error) {
	var row *identity.ResourceServer
	if isText(serviceID) {
		var err error
		if row, err = s.d.Services.Get(ctx, serviceID); err != nil {
			return nil, fmt.Errorf("reading the service that asks: %w", err)
		}
	}
	expected := make([]byte, sha256.Size)
	if row != nil {
		expected = row.SecretSHA256
	}
	matches := subtle.ConstantTimeCompare(expected, digest(secret)) == 1
	if row == nil || !matches {
		line := []zap.Field{refusal.ProjectID(identity.ProjectOf(ctx).ID), zap.Bool("registered", row != nil)}
		if row != nil {
			line = append(line, zap.String("service_id", row.ID))
		}
		observability.LoggerFor(ctx, s.d.Log).Warn("program_service_refused", line...)
		return nil, identity.Refuse(connect.CodeUnauthenticated, refusal.ServiceSecretWrong, "no such service, or not its secret")
	}
	svc, err := ofServer(*row)
	if err != nil {
		return nil, err
	}
	return &svc, nil
}

// worthOf is the answer for a token that is good.
//
// The role and the duties are those of now. A scope has to be left now and in the token: what was taken away since the
// token was made is gone from it, and what was given since is not in it.
func worthOf(issuer string, h held, j judged, p ShownProgram, nowMs int64) Worth {
	f := factsOf(h.Grant, j)
	scopes := slices.DeleteFunc(slices.Clone(j.verdict.Scopes), func(scope string) bool {
		return !slices.Contains(h.Scopes, scope)
	})
	ends := h.ExpiresAtMs
	if f.EndsAtMs != 0 && (ends == 0 || f.EndsAtMs < ends) {
		ends = f.EndsAtMs
	}
	if len(scopes) == 0 || ends <= nowMs {
		return Worth{}
	}
	w := Worth{
		Active: true, Issuer: issuer, Subject: f.Subject, Audience: h.Grant.Resource,
		ClientID: h.Grant.ClientID, ClientName: p.Name, KnownBy: p.KnownBy, Grant: h.Grant.ID,
		Scope: strings.Join(scopes, " "), Kind: f.Kind, Tenant: h.Grant.TenantID, TenantRole: f.Role, TenantDuties: f.Duties,
		IsMinor: j.Account.IsMinor, MadeByHand: h.Kind == identity.ProgramByHand,
		IssuedAt: h.IssuedAtMs / 1000, ExpiresAt: ends / 1000, CacheSeconds: int(min(toldMs, ends-nowMs) / 1000),
	}
	if h.Grant.ClientID != "" {
		w.Act = map[string]string{"sub": h.Grant.ClientID}
	}
	if h.Grant.ActsAsUserID != "" {
		w.Owner = h.Grant.UserID
	}
	if f.Kind == identity.ClaimPerson {
		w.Email, w.Name = named(j)
		w.EmailVerified = w.Email != ""
	}
	return w
}

// named is the address and the name of whom a program acts for, as the service that asks may be told them. The address is
// the one a session's token carries in the same place: in a company the one they belong to it by, so that a company's
// service never learns another, and in their own space the main one.
//
// It is said to be proved, and a service may let somebody in by it. So in a company it has to stand here too, where a
// session proves it at the door. A project that names nobody in tokens has nobody named here either.
func named(j judged) (address, name string) {
	v := j.Visitor
	if !v.Project.AddressInTokens {
		return "", ""
	}
	if j.TenantID == "" {
		return v.MainAddress(), j.Account.Name
	}
	stands := slices.ContainsFunc(v.Identifiers, func(i identity.Identifier) bool {
		return i.ID == v.Membership.IdentifierID && i.Stands(v.ControlledBy[i.ID])
	})
	if !stands {
		return "", j.Account.Name
	}
	return v.BelongingAddress(), j.Account.Name
}

// look returns a remembered answer that is still good. It tells the service to keep it no longer than is left of it.
func (r *remembered) look(key string, nowMs int64) (Worth, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	kept, ok := r.told[key]
	if !ok || kept.untilMs <= nowMs {
		return Worth{}, false
	}
	w := kept.worth
	w.CacheSeconds = min(w.CacheSeconds, int((kept.untilMs-nowMs)/1000))
	return w, true
}

// keep remembers a good answer, unless its grant ended since the question began.
//
// untilMs counts from when the question began. So one that took longer than an end is marked keeps nothing either.
func (r *remembered) keep(key, grantID string, w Worth, nowMs, untilMs int64) {
	if !w.Active || untilMs <= nowMs {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ended := r.over[grantID]; ended {
		return
	}
	if len(r.told) >= mostRemembered {
		for old, kept := range r.told {
			if kept.untilMs <= nowMs {
				delete(r.told, old)
			}
		}
	}
	if len(r.told) >= mostRemembered {
		return
	}
	r.told[key] = told{worth: w, grantID: grantID, untilMs: untilMs}
}

// forget drops every answer about grants that ended. noteEnded calls it once the end is committed.
func (r *remembered) forget(grantIDs []string, nowMs int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, untilMs := range r.over {
		if untilMs <= nowMs {
			delete(r.over, id)
		}
	}
	ended := make(map[string]bool, len(grantIDs))
	for _, id := range grantIDs {
		ended[id] = true
		r.over[id] = nowMs + toldMs
	}
	for key, kept := range r.told {
		if ended[kept.grantID] {
			delete(r.told, key)
		}
	}
}
