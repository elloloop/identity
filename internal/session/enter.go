package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/jwt"
)

const (
	// tenantClaimed is the state of a company that people may be in.
	tenantClaimed = "claimed"
	// timesDecided is how often one call decides again because a visit changed while it did.
	timesDecided = 2
	// pastRuleUsed is the event that tells a company that an owner came in past its rule.
	pastRuleUsed = "break_glass.used"
)

// errVisitChanges is a visit that somebody else changed each time an entry was decided on it.
var errVisitChanges = errors.New("the visit changed each time the entry was decided")

// NotEntered is a refusal to enter a company. Door is why, in the words of a place's Door, and Steps are what would
// open it, as a page offers them to this session. The refresh token was left as it was.
type NotEntered struct { //nolint:errname // It is a refusal that says more, and a refusal is no error by its name either.
	*identity.Refusal
	Door  string
	Steps []identity.Step
}

// Unwrap returns the refusal, so whoever knows nothing of doors still answers it as one.
func (n *NotEntered) Unwrap() error { return n.Refusal }

// admission is a session let in at one door, decided on what was read and not yet written: the token it gets, its visit
// as it was and as it will be, and what is told of it.
type admission struct {
	at          store.Visiting
	tenantID    string
	pastRule    bool
	claims      jwt.Claims
	lifeSeconds int64
	visit       identity.TenantVisit
	enters      bool
}

// token is what the caller is answered once the admission is signed and written.
func (a admission) token(signed string) identity.Token {
	opens := a.claims.Opens
	if opens == "" { // A token to pick a company opens nothing itself, and its session opens only companies.
		opens = identity.OpensTenants
	}
	return identity.Token{AccessToken: signed, ExpiresIn: a.lifeSeconds, TenantID: a.tenantID, Opens: opens}
}

// Enter gives a token for one company, or for the caller's own space where tenantID is empty. It writes the visit and
// the audit line. Where the door is closed it refuses, with what is missing.
func (s *Service) Enter(ctx context.Context, sid, tenantID string) (identity.Token, error) {
	set, err := s.settings(ctx)
	if err != nil {
		return identity.Token{}, err
	}
	for range timesDecided {
		token, written, err := s.enterOnce(ctx, set, sid, tenantID)
		if err != nil || written {
			return token, err
		}
	}
	return identity.Token{}, errVisitChanges
}

// enterOnce decides, signs and writes one entry, and says whether the visit was still as it was read.
func (s *Service) enterOnce(ctx context.Context, set Settings, sid, tenantID string) (token identity.Token, written bool, err error) {
	v, err := s.live(ctx, sid, tenantID)
	if err != nil {
		return identity.Token{}, false, err
	}
	// The account may have been switched off since the access token of this call was made.
	if err := mayBe(v.Account); err != nil {
		return identity.Token{}, false, s.refused(ctx, *v, err)
	}
	if err := s.placed(ctx, *v); err != nil {
		return identity.Token{}, false, err
	}
	if err := s.maySignIn(ctx, *v); err != nil {
		return identity.Token{}, false, err
	}
	a, err := admit(*v, set, false)
	if err != nil {
		return identity.Token{}, false, s.refused(ctx, *v, err)
	}
	signed, err := s.signed(ctx, a)
	if err != nil {
		return identity.Token{}, false, err
	}
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		written, err = s.write(ctx, a)
		return err
	})
	if err != nil || !written {
		return identity.Token{}, false, err
	}
	return a.token(signed), true, nil
}

// settings reads how the project of the context keeps sessions.
func (s *Service) settings(ctx context.Context) (Settings, error) {
	set, err := s.d.Settings(ctx)
	if err != nil {
		return Settings{}, fmt.Errorf("reading how the project keeps sessions: %w", err)
	}
	return set, nil
}

// live reads a session at one door, and refuses where it is over. A company that is not there is read like one that has
// no place for the person, and never as if no company had been asked for.
func (s *Service) live(ctx context.Context, sid, tenantID string) (*store.Visiting, error) {
	v, err := s.at(ctx, sid, tenantID)
	if err != nil {
		return nil, err
	}
	if v == nil {
		return nil, s.over(ctx, nil)
	}
	if v.Session.RevokedAtMs != 0 {
		return nil, s.over(ctx, &v.Session)
	}
	v.Tenant.ID = tenantID
	return v, nil
}

// maySignIn asks of a session that is there what a sign-in would be asked beside the state of the account: who may be in
// the project, and what the project, the host and the law want of it. v names the company it is for, or none.
func (s *Service) maySignIn(ctx context.Context, v store.Visiting) error {
	if err := s.letIn(ctx, v); err != nil {
		return err
	}
	if err := s.pass(ctx, v, identity.NewSession{UserID: v.Account.ID, Proved: v.Proofs, TenantID: v.Tenant.ID}); err != nil {
		return s.refused(ctx, v, err)
	}
	return nil
}

// letIn asks who may be in the project, as its lists may have changed since the sign-in, and ends the session of
// somebody who may not be any more. One name of the account that is let in is enough.
//
// A child is in the project by its guardian, and an account without a name by the project's switch for those, so no list
// is asked about either.
func (s *Service) letIn(ctx context.Context, v store.Visiting) error {
	if v.Account.HasGuardian || v.Account.IsAnonymous {
		return nil
	}
	var refused error
	for _, name := range namesOf(v) {
		err := s.d.Access.SignIn(ctx, name)
		if err == nil {
			return nil
		}
		if reasonOf(err) == "" {
			return fmt.Errorf("asking who may be in the project: %w", err)
		}
		if refused == nil {
			refused = err
		}
	}
	return s.endedFor(ctx, whomOf(v), whyAccessChanged, refused)
}

// namesOf are the names an account goes by now, or one empty name where it has none, which is how the project is asked
// about such an account.
func namesOf(v store.Visiting) []identity.Name {
	var names []identity.Name
	for _, i := range v.Identifiers {
		if i.State != identity.IdentifierActive {
			continue
		}
		names = append(names, i.Name())
	}
	if len(names) == 0 {
		return []identity.Name{{}}
	}
	return names
}

// signed makes the token of an admission. Nothing is written before it, so where the key cannot be reached the same
// call may be made again.
func (s *Service) signed(ctx context.Context, a admission) (string, error) {
	token, err := s.sign(ctx, a.claims, a.lifeSeconds)
	if err != nil {
		return "", s.unavailable(ctx, whomOf(a.at), refusal.SessionNotSigned, "no token can be made now; try again", err)
	}
	return token, nil
}

// unavailable is the refusal where something of ours did not answer and the caller loses nothing by asking again. The
// cause is in the log, and the caller is not told.
func (s *Service) unavailable(ctx context.Context, who identity.Whom, reason refusal.Reason, say string, cause error) error {
	observability.LoggerFor(ctx, s.d.Log).Error(string(reason), zap.Error(cause))
	observability.MarkFaultLogged(ctx, connect.CodeUnavailable.String(), cause)
	return identity.Refuse(connect.CodeUnavailable, reason, say).Of(who)
}

// admit decides whether a session comes in at one door, and what its token says.
func admit(v store.Visiting, set Settings, pastRule bool) (admission, error) {
	a := admission{at: v, tenantID: v.Tenant.ID, pastRule: pastRule}
	if a.tenantID != "" {
		if err := lets(v, pastRule); err != nil {
			return admission{}, err
		}
		a.visit, a.enters = visitAfter(v, pastRule)
	}
	a.claims = claimsAt(v, set, pastRule)
	a.lifeSeconds = lifetime(v, set, pastRule)
	return a, nil
}

// lets refuses where the door of a company is closed to a session, by its rule or past it. One that may not be told of
// the place hears what it would hear of a company the person has nothing to do with.
func lets(v store.Visiting, pastRule bool) error {
	if v.Tenant.Status != tenantClaimed {
		return notEntered(door.NotAMember, nil)
	}
	refused := closedTo(v, pastRule)
	if refused != nil && !mayKnowPlace(v, len(door.New().OwnSpace(v.Visitor)) == 0) {
		return notEntered(door.NotAMember, nil)
	}
	return refused
}

// closedTo is why the door of a company is closed to a session, or nil where it is open.
func closedTo(v store.Visiting, pastRule bool) error {
	asks, at := door.New().Company, v.Visitor
	if pastRule {
		// What is wrong with the rule may be its networks. The place is asked for all the same.
		asks, at = door.New().BreakGlass, door.Anywhere(v.Visitor)
	}
	if word := door.Closed(at); word != "" {
		return notEntered(word, nil)
	}
	missing := asks(at)
	switch {
	case len(missing) == 0:
		return nil
	case !door.IsNever(missing):
		return notEntered(door.MoreProofNeeded, missing)
	case pastRule:
		return identity.Refuse(connect.CodePermissionDenied, refusal.EntryPastRule, "you may not come in past this tenant's rule")
	default:
		// One step that nothing meets, so nobody takes the answer for a door that asks nothing.
		return notEntered(door.MoreProofNeeded, missing)
	}
}

// notEntered is the refusal for a closed door. A company that is not there, one that is suspended and one the person has
// no place in are told in the same words.
func notEntered(word string, missing identity.Missing) *NotEntered {
	shut := func(code connect.Code, reason refusal.Reason, say string) *NotEntered {
		return &NotEntered{Refusal: identity.Refuse(code, reason, say).Until(missing), Door: word}
	}
	switch word {
	case door.AddressGone:
		return shut(connect.CodePermissionDenied, refusal.EntryAddressGone, "the address you belong to this tenant by was taken back or is suspended")
	case door.Ended:
		return shut(connect.CodePermissionDenied, refusal.EntryEnded, "your place in this tenant has ended")
	case door.OtherNetwork:
		return shut(connect.CodePermissionDenied, refusal.EntryNetwork, "this tenant takes nobody from this network")
	case door.MoreProofNeeded:
		return shut(connect.CodeFailedPrecondition, refusal.EntryMoreProof, "this tenant asks for more proof")
	default:
		word = door.NotAMember
		return shut(connect.CodePermissionDenied, refusal.TenantNotMember, "you may not act in this tenant")
	}
}

// visitAfter is a session's visit once it came in. enters says that it was not inside before, which is when a line is
// written.
func visitAfter(v store.Visiting, pastRule bool) (visit identity.TenantVisit, enters bool) {
	visit = v.Visit
	visit.ProjectID, visit.SID, visit.TenantID = v.Session.ProjectID, v.Session.SID, v.Tenant.ID
	visit.MembershipID = v.Membership.ID
	visit.LastUsedAtMs = v.NowMs
	switch {
	case pastRule:
		// Whoever came in past the rule did not enter by it, so the time of the last entry stays as it was.
		visit.GlassBrokenAtMs = v.NowMs
		return visit, true
	case door.Inside(v.Visitor):
		return visit, false
	default:
		visit.EnteredAtMs = v.NowMs
		return visit, true
	}
}

// write writes an admission, in the transaction of the context, and says whether the visit was still as it was read.
func (s *Service) write(ctx context.Context, a admission) (bool, error) {
	// This writes the account's row where the account has no name, so it comes before the row is shared below: two that
	// share it and then both write it would wait for each other.
	if err := s.d.People.Seen(ctx, a.at.Account.ID, false, a.at.NowMs); err != nil {
		return false, fmt.Errorf("writing when an account was last active: %w", err)
	}
	if err := s.hold(ctx, a.at.Account.ID, a.at.Session.SID); err != nil {
		return false, err
	}
	if a.tenantID == "" {
		return true, nil
	}
	same, err := s.d.Visits.Write(ctx, a.visit, a.at.Visit)
	if err != nil {
		return false, fmt.Errorf("writing a visit: %w", err)
	}
	if !same {
		return false, nil
	}
	if a.enters {
		if err := s.tellEntered(ctx, a); err != nil {
			return false, err
		}
	}
	return true, nil
}

// hold keeps an account and then its session as they are until the transaction ends, in the order everybody takes them,
// and refuses where either is over.
func (s *Service) hold(ctx context.Context, userID, sid string) error {
	may, err := s.d.Sessions.HoldAccount(ctx, userID)
	if err != nil {
		return fmt.Errorf("holding the account of a session: %w", err)
	}
	if !may {
		return notActive().Of(identity.Whom{UserID: userID, SID: sid})
	}
	row, err := s.d.Sessions.Hold(ctx, sid)
	if err != nil {
		return fmt.Errorf("holding a session: %w", err)
	}
	if row == nil || row.RevokedAtMs != 0 {
		return s.over(ctx, row)
	}
	return nil
}

// tellEntered says that a session came into a company, by its rule or past it.
func (s *Service) tellEntered(ctx context.Context, a admission) error {
	if a.pastRule {
		return s.tellPastRule(ctx, a)
	}
	return s.note(ctx, a.at, auditEntered, entryDetails{Ways: a.claims.AMR, MembershipID: a.visit.MembershipID})
}

// tellPastRule says that an owner came in past the company's rule, to the company and to the product.
func (s *Service) tellPastRule(ctx context.Context, a admission) error {
	if err := s.note(ctx, a.at, auditPastRule, entryDetails{Ways: a.claims.AMR, MembershipID: a.visit.MembershipID}); err != nil {
		return err
	}
	// The kind of message that goes with this event tells every owner and admin of the company.
	event := identity.Event{Type: pastRuleUsed, TenantID: a.tenantID, UserID: a.at.Account.ID}
	if err := s.d.Events.Write(ctx, event); err != nil {
		return fmt.Errorf("writing that somebody came in past a rule: %w", err)
	}
	store.After(ctx, func(ctx context.Context) {
		// An alert for the product's staff counts these lines.
		observability.LoggerFor(ctx, s.d.Log).Warn("past_rule_entered",
			refusal.ProjectID(a.at.Session.ProjectID), refusal.TenantID(a.tenantID),
			refusal.UserID(a.at.Account.ID), refusal.SessionID(a.at.Session.SID))
	})
	return nil
}

// refused writes that somebody was not let in, and makes the refusal what a page needs, with whom it is about for the
// log. What is no refusal comes back as it is.
//
// An app may ask again every few minutes, so the audit list gets one line in noteAgainMs for a session, a company and a
// reason. Companies the person has no place in count as one, as their ids may be made up and a line names none of them.
// The line stands though the call fails, and where it cannot be written the call fails for that: a refusal nobody can
// read about is not made.
func (s *Service) refused(ctx context.Context, v store.Visiting, err error) error {
	reason := reasonOf(err)
	if reason == "" {
		return err
	}
	word := string(reason)
	var shut *NotEntered
	if errors.As(err, &shut) {
		word = shut.Door
		if len(shut.Missing) > 0 {
			steps, offerErr := s.offer(ctx, v, shut.Missing)
			if offerErr != nil {
				return fmt.Errorf("naming the steps that would open a door: %w", offerErr)
			}
			err = &NotEntered{Refusal: shut.Refusal, Door: shut.Door, Steps: steps}
		}
	}
	err = about(err, whomOf(v))
	key := v.Session.SID + " " + placeNoted(v) + " " + string(reason)
	if !s.noted.first(key, s.now()) {
		return err
	}
	writes := func(ctx context.Context) error {
		noteErr := s.note(ctx, v, auditRefused, entryDetails{Reason: word})
		if noteErr != nil {
			s.noted.forget(key)
		}
		return noteErr
	}
	if !store.Inside(ctx) {
		if noteErr := writes(ctx); noteErr != nil {
			return noteErr
		}
		return err
	}
	// The transaction fails with the refusal and would take the line with it.
	store.OnEnd(ctx, func(ctx context.Context) {
		if noteErr := writes(ctx); noteErr != nil {
			// The caller has its answer already, so all that is left is to say that the line is missing.
			observability.LoggerFor(ctx, s.d.Log).Error("refused_entry_not_audited",
				refusal.ProjectID(v.Session.ProjectID), refusal.TenantID(v.Tenant.ID), refusal.UserID(v.Account.ID),
				refusal.SessionID(v.Session.SID), zap.String("reason", string(reason)), zap.Error(noteErr))
		}
	})
	return err
}

// whomOf is whom a refusal at a door is about.
func whomOf(v store.Visiting) identity.Whom {
	return identity.Whom{UserID: v.Account.ID, TenantID: v.Tenant.ID, SID: v.Session.SID}
}

// about returns a refusal with whom it is about, for the one line whoever answers the call writes of it. A closed door
// keeps its word and its steps. What is no refusal comes back as it is.
func about(err error, who identity.Whom) error {
	var shut *NotEntered
	if errors.As(err, &shut) {
		return &NotEntered{Refusal: shut.Of(who), Door: shut.Door, Steps: shut.Steps}
	}
	var why *identity.Refusal
	if errors.As(err, &why) {
		return why.Of(who)
	}
	return err
}

// forget lets the next refusal of a key be written, as the line of this one was not.
func (n *noted) forget(key string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.seen, key)
}

// entryDetails is what a line of the audit list says of an entry beside who and where. Reason is the word a company
// reads for why somebody was not let in.
type entryDetails struct {
	SID          string   `json:"sid"`
	Ways         []string `json:"ways,omitempty"`
	MembershipID string   `json:"membership_id,omitempty"`
	Reason       string   `json:"reason,omitempty"`
}

// note writes a line of what a session did at a door. The company reads it only where the person has a place there: it
// is not told who else tried its id.
func (s *Service) note(ctx context.Context, v store.Visiting, eventType string, d entryDetails) error {
	d.SID = v.Session.SID
	details, err := json.Marshal(d)
	if err != nil {
		return fmt.Errorf("writing the details of an audit line: %w", err)
	}
	line := identity.AuditEvent{
		EventType: eventType,
		Actor:     v.Account.ID,
		Target:    v.Account.ID,
		TenantID:  placeNoted(v),
		Success:   eventType != auditRefused,
		Details:   details,
	}
	if err := s.d.Events.Audit(asHuman(ctx, v), line); err != nil {
		return fmt.Errorf("writing an audit line of a session: %w", err)
	}
	return nil
}

// placeNoted is the company an audit line of a session names, or empty where the person has no place in it.
func placeNoted(v store.Visiting) string {
	if v.Membership.ID == "" {
		return ""
	}
	return v.Tenant.ID
}

// asHuman returns ctx for a call the person of a session makes. A renewal comes with a refresh token and perhaps with
// no access token, or with another person's, and what is written of it is about the session's own.
func asHuman(ctx context.Context, v store.Visiting) context.Context {
	c := identity.CallerOf(ctx)
	if c.UserID == v.Account.ID && c.SID == v.Session.SID {
		return ctx
	}
	return identity.WithCaller(ctx, identity.Caller{
		Procedure: c.Procedure, UserID: v.Account.ID, SID: v.Session.SID,
		Network: c.Network, UserAgent: c.UserAgent, Language: c.Language,
	})
}

// over is the refusal of a session that ended, or that is not there, where row is nil. The app is told only that it is
// over. Why it ended goes with the refusal to the log.
func (s *Service) over(_ context.Context, row *store.SessionRow) *identity.Refusal {
	refused := identity.Refuse(connect.CodeUnauthenticated, refusal.SessionOver, "the session is over; sign in again")
	if row == nil {
		return refused
	}
	return refused.Of(identity.Whom{UserID: row.UserID, SID: row.SID, Why: row.EndedWhy})
}

// reasonOf is the reason of a refusal, or empty for a fault.
func reasonOf(err error) refusal.Reason {
	var r *identity.Refusal
	if errors.As(err, &r) {
		return r.Reason
	}
	return ""
}
