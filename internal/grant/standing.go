package grant

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

// at says whom a question is about: a person, in a company or in their own space, and the non-human identity that the
// program is to act as, if any.
type at struct {
	UserID   string
	TenantID string
	ActorID  string
}

// about is everything of a person that is the same in every place, read once.
type about struct {
	Account identity.User
	Groups  []string
}

// anywhere stands in the place of a network where nobody calls: the sweep and a change somewhere else ask whether a
// grant is good at all, and not from where.
const anywhere = "anywhere"

// judged is a query with what may said of it, for whoever goes on with both.
type judged struct {
	query
	verdict
}

// whoIs reads a person's account and groups. An account there is none of is the zero value, for which nothing may act.
func (s *Service) whoIs(ctx context.Context, userID string) (about, error) {
	account, err := s.d.People.Account(ctx, userID)
	if err != nil {
		return about{}, fmt.Errorf("reading the account a program acts for: %w", err)
	}
	if account == nil {
		return about{}, nil
	}
	groups, err := s.d.Groups.OfUser(ctx, userID)
	if err != nil {
		return about{}, fmt.Errorf("reading the groups of whom a program acts for: %w", err)
	}
	ids := make([]string, 0, len(groups))
	for _, group := range groups {
		ids = append(ids, group.ID)
	}
	return about{Account: *account, Groups: ids}, nil
}

// asks reads what decides whether a program may act somewhere, with the person at the door as they are given. It is the
// only maker of a query, so nothing that decides is ever left out of one.
func (s *Service) asks(ctx context.Context, p known, svc service, where at, who about, v identity.Visitor) (query, error) {
	q := query{
		Program: p, Service: svc, Account: who.Account, TenantID: where.TenantID, Live: true,
		PastRule: v.Visit.GlassBrokenAtMs > 0, Groups: who.Groups, Visitor: v, NowMs: s.now(),
	}
	if err := s.readWords(ctx, &q); err != nil {
		return query{}, err
	}
	if q.TenantID != "" {
		tenants, err := s.d.Looks.Shown(ctx, q.TenantID)
		if err != nil {
			return query{}, fmt.Errorf("reading the company a program is to act in: %w", err)
		}
		q.Live = tenants[q.TenantID].Live
	}
	if p.KnownBy == identity.ProgramByApp && p.TenantID != "" && p.TenantID == q.TenantID {
		fits, err := s.d.AppLines.Fit(ctx, p.ClientID, v, who.Groups)
		if err != nil {
			return query{}, fmt.Errorf("reading whom an app lets in: %w", err)
		}
		q.AppFits = fits
	}
	if where.ActorID != "" {
		as, err := s.actorOf(ctx, where, v.Rule, false)
		if err != nil {
			return query{}, err
		}
		q.Actor = as
	}
	return q, nil
}

// readWords puts the word of the project's staff and the one of the company into a query. Nobody says anything of a token
// made by hand, as it names no program.
func (s *Service) readWords(ctx context.Context, q *query) error {
	if q.Program.ClientID == "" {
		return nil
	}
	var companies []string
	if q.TenantID != "" {
		companies = append(companies, q.TenantID)
	}
	said, err := s.d.Words.Of(ctx, q.Program.ClientID, companies...)
	if err != nil {
		return fmt.Errorf("reading what was said of a program: %w", err)
	}
	q.ByStaff = said[""]
	if q.TenantID != "" {
		q.ByCompany = said[q.TenantID]
	}
	return nil
}

// here judges a program for somebody who is signed in now, with what their session proved, from the network
// of their call.
func (s *Service) here(ctx context.Context, p known, svc service, where at, who about, scopes []string, byCode, byHand bool) (judged, error) {
	caller := identity.CallerOf(ctx)
	v, err := s.d.Visitors.Visitor(ctx, caller.SID, where.TenantID, caller.Network)
	if err != nil {
		return judged{}, fmt.Errorf("reading who is at the door for a program: %w", err)
	}
	q, err := s.asks(ctx, p, svc, where, who, v)
	if err != nil {
		return judged{}, err
	}
	q.Scopes, q.ByCode, q.ByHand = scopes, byCode, byHand
	return judged{query: q, verdict: may(s.door, q)}, nil
}

// kept judges a grant that is there, with what the person had proved when they said yes, at that moment, and with
// everything else as it is now. network is where the program calls from, and empty where nobody says.
func (s *Service) kept(ctx context.Context, g identity.ProgramGrant, network string) (judged, error) {
	// What is known without reading, so that the line of a refusal says whose it is.
	q := query{
		Program: known{ClientID: g.ClientID}, Account: identity.User{ID: g.UserID}, TenantID: g.TenantID,
		Scopes: g.Scopes, ByCode: g.ByCode, ByHand: g.ClientID == "", NowMs: s.now(),
	}
	if g.EndsAtMs != 0 && g.EndsAtMs <= q.NowMs {
		return judged{query: q, verdict: refusedFor(whyOverdue)}, nil
	}
	v, err := s.d.Visitors.OfAccount(ctx, g.UserID, g.TenantID)
	if err != nil {
		return judged{}, fmt.Errorf("reading whom a grant is of: %w", err)
	}
	if v == nil {
		return judged{query: q, verdict: refusedFor(whyAccount)}, nil
	}
	if g.ClientID != "" {
		p, err := s.program(ctx, g.ClientID)
		if err != nil {
			return judged{}, fmt.Errorf("reading the program of a grant: %w", err)
		}
		if p == nil {
			return judged{query: q, verdict: refusedFor(whyGoneProgram)}, nil
		}
		q.Program = *p
	}
	svc, err := s.serviceAt(ctx, g.Resource)
	if err != nil {
		return judged{}, fmt.Errorf("reading the service of a grant: %w", err)
	}
	if svc == nil {
		return judged{query: q, verdict: refusedFor(whyGoneService)}, nil
	}
	who, err := s.whoIs(ctx, g.UserID)
	if err != nil {
		return judged{}, err
	}
	visitor := *v
	if visitor.Proofs, err = keptProofs(g, visitor); err != nil {
		return judged{}, err
	}
	visitor.NowMs, visitor.Network = g.MadeAtMs, network
	if network == anywhere {
		visitor = door.Anywhere(visitor)
	}
	now, err := s.asks(ctx, q.Program, *svc, at{UserID: g.UserID, TenantID: g.TenantID, ActorID: g.ActsAsUserID}, who, visitor)
	if err != nil {
		return judged{}, err
	}
	if network == anywhere && now.Actor != nil {
		now.Actor.Networks = nil
	}
	now.Scopes, now.ByCode, now.ByHand = q.Scopes, q.ByCode, q.ByHand
	return judged{query: now, verdict: may(s.door, now)}, nil
}

// keptProofs are the proofs of a yes that still count. One by an address or a way that the account no longer has counts
// for nothing, whoever took it away.
func keptProofs(g identity.ProgramGrant, v identity.Visitor) ([]identity.SessionProof, error) {
	proofs, err := readProofs(g.Proofs)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(proofs, func(p identity.SessionProof) bool {
		return !hasName(v, p.IdentifierID) || !hasWay(v, p.CredentialID)
	}), nil
}

// hasName says whether an account still has the name a proof was made by, one of its own or one attached there. A proof
// that names none hangs on none.
func hasName(v identity.Visitor, id string) bool {
	return id == "" ||
		slices.ContainsFunc(v.Identifiers, func(i identity.Identifier) bool { return i.ID == id }) ||
		slices.ContainsFunc(v.Attached, func(a identity.AttachedLogin) bool { return a.ID == id })
}

// hasWay says whether an account still has the credential a proof was made with. Only a passkey has an id.
func hasWay(v identity.Visitor, id string) bool {
	return id == "" || slices.ContainsFunc(v.Credentials, func(c identity.Credential) bool { return c.ID == id })
}

// proof is a proof as it is kept with an answer and a grant, by the names that session_proofs has. The session and the
// try it was made in are left out, as they mean nothing to anybody later.
type proof struct {
	IdentifierID string `json:"identifier_id,omitempty"`
	CredentialID string `json:"credential_id,omitempty"`
	Way          string `json:"way"`
	Source       string `json:"source"`
	TwoSteps     bool   `json:"two_steps,omitempty"`
	ProvedAtMs   int64  `json:"proved_at_ms"`
}

// writeProofs turns the proofs of a session into what is kept with a yes.
func writeProofs(proofs []identity.SessionProof) (json.RawMessage, error) {
	if len(proofs) == 0 {
		return nil, errors.New("writing the proofs of a yes: there are none")
	}
	kept := make([]proof, 0, len(proofs))
	for _, p := range proofs {
		kept = append(kept, proof{
			IdentifierID: p.IdentifierID, CredentialID: p.CredentialID, Way: p.Way, Source: p.Source,
			TwoSteps: p.TwoSteps, ProvedAtMs: p.ProvedAtMs,
		})
	}
	raw, err := json.Marshal(kept)
	if err != nil {
		return nil, fmt.Errorf("writing the proofs of a yes: %w", err)
	}
	return raw, nil
}

// readProofs reads what writeProofs wrote.
func readProofs(raw json.RawMessage) ([]identity.SessionProof, error) {
	if isNothing(raw) {
		return nil, errors.New("reading the proofs of a yes: nothing is there")
	}
	kept, err := listIn[proof](raw)
	if err != nil {
		return nil, fmt.Errorf("reading the proofs of a yes: %w", err)
	}
	proofs := make([]identity.SessionProof, 0, len(kept))
	for _, p := range kept {
		proofs = append(proofs, identity.SessionProof{
			IdentifierID: p.IdentifierID, CredentialID: p.CredentialID, Way: p.Way, Source: p.Source,
			TwoSteps: p.TwoSteps, ProvedAtMs: p.ProvedAtMs,
		})
	}
	return proofs, nil
}

// isNothing says whether a column holds no JSON, or a null.
func isNothing(raw json.RawMessage) bool {
	kept := bytes.TrimSpace(raw)
	return len(kept) == 0 || bytes.Equal(kept, []byte("null"))
}

// actorOf reads the non-human identity a program is to act as, as it stands with its person in the place. locked keeps
// both places from changing until the transaction ends.
//
// In a company it acts only while both are there. The company's own rule for such identities holds for it here as at its
// own sign-in: its networks, and how long its owner may stay away.
func (s *Service) actorOf(ctx context.Context, where at, rule identity.TenantRule, locked bool) (*actor, error) {
	projectID, as := identity.ProjectOf(ctx).ID, &actor{ID: where.ActorID}
	account, err := s.d.NonHumans.Get(ctx, projectID, where.ActorID)
	if err != nil {
		return nil, fmt.Errorf("reading the identity a program acts as: %w", err)
	}
	if account == nil || account.OwnerUserID == "" || account.OwnerUserID != where.UserID || !identity.IsActiveStatus(account.Status) {
		return as, nil
	}
	own, err := listIn[string](account.AllowedNetworks)
	if err != nil {
		return nil, fmt.Errorf("reading the networks of an identity: %w", err)
	}
	as.Name, as.Networks = account.Name, [][]string{own}
	if where.TenantID == "" {
		as.Works = true
		return as, nil
	}

	look := s.d.NonHumanDoors.Look
	if locked {
		look = s.d.NonHumanDoors.At
	}
	stands, err := look(ctx, projectID, where.TenantID, where.ActorID, where.UserID)
	if err != nil {
		return nil, fmt.Errorf("reading how an identity stands in a company: %w", err)
	}
	asks, err := nonHumanRule(rule)
	if err != nil {
		return nil, err
	}
	now := s.now()
	open := func(status string, endsAtMs int64) bool {
		return status == identity.PlaceActive && (endsAtMs == 0 || endsAtMs > now)
	}
	as.Works = stands.TenantLive && open(stands.PlaceStatus, stands.PlaceEndsAtMs) && open(stands.HumanStatus, stands.HumanEndsAtMs)
	as.Role, as.Duties, as.EndsAtMs = stands.PlaceRole, stands.PlaceDuties, stands.PlaceEndsAtMs
	as.Networks = append(as.Networks, asks.Networks)
	as.OwnerAway = asks.OwnerWithinSeconds > 0 && now-stands.HumanEnteredAtMs > asks.OwnerWithinSeconds*1000
	return as, nil
}

// nonHumanRule reads what a company asks of non-human identities. Nothing said asks for nothing. What cannot be read, and
// a field nobody knows, is an error: no program goes on because a rule was not understood.
func nonHumanRule(rule identity.TenantRule) (identity.NonHumanRule, error) {
	if isNothing(rule.NonHuman) {
		return identity.NonHumanRule{}, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(rule.NonHuman))
	decoder.DisallowUnknownFields()
	var asks identity.NonHumanRule
	if err := decoder.Decode(&asks); err != nil {
		return identity.NonHumanRule{}, fmt.Errorf("reading a company's rule for non-human identities: %w", err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return identity.NonHumanRule{}, errors.New("reading a company's rule for non-human identities: something follows it")
	}
	return asks, nil
}

// actors are those of a person's non-human identities that this program may act as in a place that is open to it.
func (s *Service) actors(ctx context.Context, q query) ([]Actor, error) {
	if !q.Service.NonHuman {
		return nil, nil
	}
	rule, err := ruleOf(q)
	if err != nil {
		return nil, fmt.Errorf("reading what a company says of programs: %w", err)
	}
	if !rule.NonHumanAllowed {
		return nil, nil
	}
	owned, err := s.d.NonHumans.ByOwner(ctx, identity.ProjectOf(ctx).ID, q.Account.ID)
	if err != nil {
		return nil, fmt.Errorf("reading the identities of a person: %w", err)
	}
	var found []Actor
	for _, account := range owned {
		where := at{UserID: q.Account.ID, TenantID: q.TenantID, ActorID: account.ID}
		if q.Actor, err = s.actorOf(ctx, where, q.Visitor.Rule, false); err != nil {
			return nil, err
		}
		if actorLets(rule, q) == "" {
			found = append(found, Actor{UserID: account.ID, Name: q.Actor.Name})
		}
	}
	slices.SortFunc(found, func(a, b Actor) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.UserID, b.UserID))
	})
	return found, nil
}

// hold locks everything a yes hangs on, in the order of this package, and returns the program and the service as they
// are then. Whoever writes a grant or an answer calls it first and judges after it, so that whatever takes the right away
// at the same moment is either seen by that, or finds the grant and ends it.
//
// The person's account comes before the identity's, as whoever merges or deletes a person's account locks them.
func (s *Service) hold(ctx context.Context, where at, clientID, resource string) (known, service, error) {
	no := func(why string) (known, service, error) {
		q := query{Program: known{ClientID: clientID}, Account: identity.User{ID: where.UserID}, TenantID: where.TenantID}
		return known{}, service{}, s.notLet(ctx, judged{query: q, verdict: refusedFor(why)})
	}
	there, err := s.d.Holds.HoldAccount(ctx, where.UserID)
	if err != nil {
		return known{}, service{}, fmt.Errorf("holding the account a program acts for: %w", err)
	}
	if !there {
		return no(whyAccount)
	}
	if where.ActorID != "" {
		// Whether it may act is what actorOf says, for whoever judges after this.
		if _, err := s.d.Holds.HoldAccount(ctx, where.ActorID); err != nil {
			return known{}, service{}, fmt.Errorf("holding the identity a program acts as: %w", err)
		}
	}
	if where.TenantID != "" {
		there, err = s.holdPlaces(ctx, where)
		if err != nil {
			return known{}, service{}, err
		}
		if !there {
			return no(whyCompany)
		}
	}
	var p known
	if clientID != "" {
		held, err := s.holdProgram(ctx, clientID)
		if err != nil {
			return known{}, service{}, fmt.Errorf("holding a program: %w", err)
		}
		if held == nil {
			return no(whyGoneProgram)
		}
		p = *held
	}
	svc, err := s.holdService(ctx, resource)
	if err != nil {
		return known{}, service{}, fmt.Errorf("holding a service: %w", err)
	}
	if svc == nil {
		return no(whyGoneService)
	}
	return p, *svc, nil
}

// holdSession locks the session that the caller lets a program in with, after hold and before what is written. It says
// nothing of the session: whoever judges after this reads whether it is over.
//
// What a program was given does not hang on a session, so nothing else would find it later. Somebody who signs out
// everywhere ends their sessions first and what programs were given after them. So of the two one waits for the other:
// the end finds what was written, or the session is read when it has ended.
func (s *Service) holdSession(ctx context.Context) error {
	if _, err := s.d.Holds.Hold(ctx, identity.CallerOf(ctx).SID); err != nil {
		return fmt.Errorf("holding the session that lets a program in: %w", err)
	}
	return nil
}

// holdPlaces locks a company with its rule, the person's place there, and the one of the identity the program acts as. It
// says whether there is such a company. The places may be gone: whoever judges after this reads that.
func (s *Service) holdPlaces(ctx context.Context, where at) (bool, error) {
	if _, err := s.d.Rules.Hold(ctx, where.TenantID); err != nil {
		var refused *identity.Refusal
		if errors.As(err, &refused) {
			return false, nil
		}
		return false, fmt.Errorf("holding the rule of a company: %w", err)
	}
	persons := identity.Places{TenantID: where.TenantID, UserID: where.UserID}
	if _, err := s.d.Places.Lock(ctx, identity.ProjectOf(ctx).ID, persons); err != nil {
		return false, fmt.Errorf("holding a place: %w", err)
	}
	if where.ActorID != "" {
		if _, err := s.actorOf(ctx, where, identity.TenantRule{}, true); err != nil {
			return false, err
		}
	}
	return true, nil
}

// notLet is the refusal of a verdict that is not open: with the steps where a proof is missing, that an admin has to
// allow it, or that it may not. The reason of the verdict goes to the log and not to the caller.
func (s *Service) notLet(ctx context.Context, j judged) error {
	if j.State == Open {
		return nil
	}
	observability.LoggerFor(ctx, s.d.Log).Info("program_refused",
		refusal.ProjectID(identity.ProjectOf(ctx).ID), refusal.TenantID(j.TenantID), refusal.UserID(j.Account.ID),
		zap.String("client_id", j.Program.ClientID), zap.String("reason", j.Why))
	s.d.Meters.Refused(ctx, j.Why)
	switch j.State {
	case MoreProof:
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.ProgramNeedsProof,
			"prove more of who you are before a program may act there").Until(j.Missing)
	case AskAdmin, AskedAdmin:
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.ProgramNeedsAdmin,
			"an admin has to allow this program first")
	default:
		return identity.Refuse(connect.CodePermissionDenied, refusal.ProgramNotLet, "this program may not act there")
	}
}
