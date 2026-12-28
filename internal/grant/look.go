package grant

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/grant/document"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// mostNoteRunes is the longest note that somebody sends along when they ask their company for a program.
const mostNoteRunes = 500

// Look shows a request to the person it is put to, found by its id or by the code they typed. The first account that
// opens it has it, and to any other there is no such request: so a link that somebody sends on shows nothing about them.
//
// Somebody with no place where the service takes programs is shown what service it is about and nothing of the program,
// so that nobody learns a company's app, and no stranger has words of their own shown here.
//
// A code that ran out, or that somebody else opened, is refused with the words for a wrong one. Otherwise whoever tries
// codes would learn which are real.
func (s *Service) Look(ctx context.Context, requestID, code string) (Asking, error) {
	if code == "" {
		return s.look(ctx, requestID)
	}
	requestID, err := s.typed(ctx, code)
	if err != nil {
		return Asking{}, err
	}
	asking, err := s.look(ctx, requestID)
	var refused *identity.Refusal
	if errors.As(err, &refused) && refused.Reason == refusal.ProgramRequestUnknown {
		return Asking{}, codeWrong()
	}
	return asking, err
}

func (s *Service) look(ctx context.Context, requestID string) (Asking, error) {
	r, err := s.takes(ctx, requestID)
	if err != nil {
		return Asking{}, err
	}
	p, svc, err := s.stillThere(ctx, *r)
	if err != nil {
		return Asking{}, err
	}
	places, err := s.shownPlaces(ctx, p, svc, *r)
	if err != nil {
		return Asking{}, err
	}
	asking := Asking{
		RequestID: r.ID, Revision: r.Revision, Places: places, ByCode: isTyped(*r),
		Service:   inWords(svc, r.Scopes, identity.CallerOf(ctx).Language, identity.ProjectOf(ctx).Look.FirstLanguage()),
		AskedAtMs: r.AskedAtMs, ExpiresAtMs: r.ExpiresAtMs,
	}
	if len(places) == 0 {
		return asking, nil
	}
	program, err := s.shownNow(ctx, p)
	if err != nil {
		return Asking{}, err
	}
	asking.Program = &program
	if isTyped(*r) {
		asking.AskedFrom = r.AskedFrom
		return asking, nil
	}
	asking.AnswerHost, asking.ThisComputer, err = answersAt(r.RedirectURI)
	if err != nil {
		return Asking{}, err
	}
	return asking, nil
}

// typed finds the request whose code somebody typed. Every code is counted before it is looked for, and past the limit
// the right one is refused with the same words as a wrong one, so that trying says nothing.
//
// One account that types too many is stopped by its own limit, and does not use up that of its network. That one is much
// wider, as the people of an office type the right codes from one network.
func (s *Service) typed(ctx context.Context, code string) (string, error) {
	caller, at := identity.CallerOf(ctx), time.UnixMilli(s.now())
	if !s.d.Typed.Allow(limitKey(ctx, "account", caller.UserID), at) ||
		!s.d.Network.Allow(limitKey(ctx, "typed", networkKey(caller.Network)), at) {
		return "", identity.Refuse(connect.CodeResourceExhausted, refusal.ProgramCodeTries,
			"too many codes were typed; wait a while, then try again")
	}
	shown, ok := readShown(code)
	if !ok {
		return "", codeWrong()
	}
	r, err := s.d.Requests.ByShown(ctx, digest(shown))
	if err != nil {
		return "", fmt.Errorf("reading the request of a typed code: %w", err)
	}
	if r == nil {
		return "", codeWrong()
	}
	return r.ID, nil
}

func codeWrong() error {
	return identity.Refuse(connect.CodeNotFound, refusal.ProgramCodeWrong, "no program shows this code now")
}

// takes gives a request to the caller, and returns it. One that another account has, that ran out, or that was answered
// is not there.
func (s *Service) takes(ctx context.Context, requestID string) (*identity.ProgramRequest, error) {
	if requestID == "" || !isText(requestID) {
		return nil, requestUnknown()
	}
	userID := identity.CallerOf(ctx).UserID
	r, err := s.d.Requests.Take(ctx, requestID, userID)
	if err != nil {
		return nil, fmt.Errorf("giving a request to the account that opens it: %w", err)
	}
	if r == nil || !isOpenTo(*r, userID, s.now()) || r.Answer != "" {
		return nil, requestUnknown()
	}
	return r, nil
}

// stillThere returns the program and the service of a request as they are now. A request whose program or service is gone
// is not there either.
func (s *Service) stillThere(ctx context.Context, r identity.ProgramRequest) (known, service, error) {
	p, err := s.program(ctx, r.ClientID)
	if err != nil {
		return known{}, service{}, err
	}
	svc, err := s.serviceAt(ctx, r.Resource)
	if err != nil {
		return known{}, service{}, err
	}
	if p == nil || svc == nil {
		return known{}, service{}, requestUnknown()
	}
	return *p, *svc, nil
}

// shownNow says a program with what the staff say of it now. Their mark is shown only from a host that the project's
// pages may load marks from.
func (s *Service) shownNow(ctx context.Context, p known) (ShownProgram, error) {
	said, err := s.d.Words.Of(ctx, p.ClientID)
	if err != nil {
		return ShownProgram{}, fmt.Errorf("reading what was said of a program: %w", err)
	}
	byStaff := said[""]
	byStaff.LogoURL = markOf(byStaff.LogoURL, identity.ProjectOf(ctx).Look.LogoHosts)
	return shown(p, byStaff), nil
}

// answersAt says where the answer to a request goes: the host of a web address, or the computer the browser runs on.
func answersAt(redirect string) (host string, thisComputer bool, err error) {
	if document.LeadOf(redirect) == document.ThisComputer {
		return "", true, nil
	}
	at, err := url.Parse(redirect)
	if err != nil {
		return "", false, errors.New("reading the address of a request: it is none") // The cause would name it.
	}
	return at.Host, false, nil
}

// shownPlaces says of every place this session is told of whether the program may act there: the person's own space
// first, then their companies in the order Sessions.Places has them.
//
// A place that the service is not made for, or that the app is not of, is left out. So is the person's own space where
// the session could prove nothing that opens it.
func (s *Service) shownPlaces(ctx context.Context, p known, svc service, r identity.ProgramRequest) ([]ShownPlace, error) {
	caller := identity.CallerOf(ctx)
	places, own, err := s.d.Sessions.Places(ctx, caller.SID)
	if err != nil {
		return nil, fmt.Errorf("reading the places of a session: %w", err)
	}
	who, err := s.whoIs(ctx, caller.UserID)
	if err != nil {
		return nil, err
	}
	asked, err := s.d.Asks.Asked(ctx, caller.UserID, p.ClientID)
	if err != nil {
		return nil, fmt.Errorf("reading which companies somebody asked for a program: %w", err)
	}
	var found []ShownPlace
	for _, tenantID := range tenantsOf(places, own) {
		j, err := s.here(ctx, p, svc, at{UserID: caller.UserID, TenantID: tenantID}, who, r.Scopes, isTyped(r), false)
		if err != nil {
			return nil, err
		}
		if j.Why == whyPlaces || j.Why == whyOtherOwner {
			continue
		}
		place := ShownPlace{
			TenantID: tenantID, State: j.State, Missing: j.Missing, Scopes: j.verdict.Scopes,
			LongestSeconds: j.LongestSeconds,
		}
		if place.State == AskAdmin && slices.Contains(asked, tenantID) {
			place.State = AskedAdmin
		}
		if place.State != Refused {
			if place.Actors, err = s.actors(ctx, j.query); err != nil {
				return nil, err
			}
		}
		found = append(found, place)
	}
	return found, nil
}

// tenantsOf are the places of a session by the company of each, with the person's own space first as "". That is left
// out where nothing would open it.
func tenantsOf(places []identity.Place, own identity.Missing) []string {
	ids := make([]string, 0, len(places)+1)
	if !door.IsNever(own) {
		ids = append(ids, "")
	}
	for _, place := range places {
		ids = append(ids, place.TenantID)
	}
	return ids
}

// AskTenant asks the admins of a company to allow the program of a request. Asking twice is asking once.
//
// It is judged under the lock of the company's rule, which an admin's word takes as well: the answer of an admin at the
// same moment is either seen here, or finds this ask.
func (s *Service) AskTenant(ctx context.Context, requestID, tenantID, note string) error {
	if note != "" && !plainText(note, mostNoteRunes, true) {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramNoteInvalid,
			"note: at most 500 characters that can be shown, with no space around them")
	}
	r, err := s.asksAbout(ctx, requestID)
	if err != nil {
		return err
	}
	places, _, err := s.d.Sessions.Places(ctx, identity.CallerOf(ctx).SID)
	if err != nil {
		return fmt.Errorf("reading the places of a session: %w", err)
	}
	if tenantID == "" || !slices.ContainsFunc(places, func(place identity.Place) bool { return place.TenantID == tenantID }) {
		return askNotNeeded()
	}
	return s.d.DB.InTx(ctx, func(ctx context.Context) error { return s.ask(ctx, *r, tenantID, note) })
}

// asksAbout returns a request that the caller opened and has not answered.
func (s *Service) asksAbout(ctx context.Context, requestID string) (*identity.ProgramRequest, error) {
	if requestID == "" || !isText(requestID) {
		return nil, requestUnknown()
	}
	r, err := s.d.Requests.Get(ctx, requestID)
	if err != nil {
		return nil, fmt.Errorf("reading a request: %w", err)
	}
	switch {
	case r == nil || !isOpenTo(*r, identity.CallerOf(ctx).UserID, s.now()):
		return nil, requestUnknown()
	case r.Answer != "":
		return nil, requestAnswered()
	}
	return r, nil
}

// ask is the transaction of AskTenant: it judges again under the locks, and writes the ask where it is a new one.
func (s *Service) ask(ctx context.Context, r identity.ProgramRequest, tenantID, note string) error {
	where := at{UserID: identity.CallerOf(ctx).UserID, TenantID: tenantID}
	// Whether the account and the place are still there is what is judged below.
	if _, err := s.d.Holds.HoldAccount(ctx, where.UserID); err != nil {
		return fmt.Errorf("holding the account that asks for a program: %w", err)
	}
	there, err := s.holdPlaces(ctx, where)
	if err != nil {
		return err
	}
	if !there {
		return askNotNeeded()
	}
	p, err := s.holdProgram(ctx, r.ClientID)
	if err != nil {
		return fmt.Errorf("holding a program: %w", err)
	}
	svc, err := s.serviceAt(ctx, r.Resource)
	if err != nil {
		return err
	}
	if p == nil || svc == nil {
		return requestUnknown()
	}
	who, err := s.whoIs(ctx, where.UserID)
	if err != nil {
		return err
	}
	j, err := s.here(ctx, *p, *svc, where, who, r.Scopes, isTyped(r), false)
	if err != nil {
		return err
	}
	if j.State != AskAdmin {
		return askNotNeeded()
	}
	ask := identity.ProgramAsk{
		ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, ClientID: r.ClientID, UserID: where.UserID,
		Note: note, AskedAtMs: s.now(),
	}
	isNew, err := s.d.Asks.Add(ctx, ask)
	if err != nil {
		return fmt.Errorf("writing down that somebody asks for a program: %w", err)
	}
	if !isNew {
		return nil
	}
	if err := s.noteAsked(ctx, ask, shown(*p, j.ByStaff), nameThere(j.Visitor)); err != nil {
		return err
	}
	store.After(ctx, func(ctx context.Context) {
		observability.LoggerFor(ctx, s.d.Log).Info("program_asked_for",
			refusal.ProjectID(ask.ProjectID), refusal.TenantID(ask.TenantID), refusal.UserID(ask.UserID),
			zap.String("client_id", ask.ClientID))
	})
	return nil
}

// nameThere is the name by which a company knows somebody who is at its door, and empty where their place there hangs on
// none.
func nameThere(v identity.Visitor) string {
	for _, name := range v.Identifiers {
		if name.ID == v.Membership.IdentifierID {
			return name.Value
		}
	}
	return ""
}

func askNotNeeded() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.ProgramAskNotNeeded,
		"there is nothing here that an admin of this company could allow")
}
