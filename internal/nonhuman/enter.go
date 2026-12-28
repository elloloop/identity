package nonhuman

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt"
)

// Token is an access token of an identity and the session it hangs on.
type Token struct {
	AccessToken  string
	LastsSeconds int64
	Session      store.NonHumanSession
}

// entrance is a company's door as one identity stands at it: the company's rule, the project's limits, and who is
// there.
type entrance struct {
	rule     identity.NonHumanRule
	project  identity.ProjectWays
	standing store.NonHumanStanding
}

// SignIn opens a session for the program that signed an assertion, in the company it names or in none.
//
// The token is signed after the commit. One that cannot be signed leaves a session that nobody holds, which runs out by
// itself.
func (s *Service) SignIn(ctx context.Context, assertion string) (Token, error) {
	return s.tokenFor(ctx, assertion, attempt{
		typ:  jwt.NonHumanIdentityAssertionType,
		step: audit.EventNonHumanIdentitySignedIn,
		tenant: func(_ context.Context, claims *jwt.NonHumanIdentityAssertion, _ store.NonHumanAccount) (string, error) {
			return claims.Tenant, nil
		},
	}, s.enter)
}

// Renew extends a session of the program that signed an assertion. The company's door is asked again, so what changed
// there since shuts it out within one token's life. The limits are those the session opened under.
func (s *Service) Renew(ctx context.Context, assertion string) (Token, error) {
	return s.tokenFor(ctx, assertion, attempt{
		typ:    jwt.NonHumanIdentityAssertionType,
		step:   audit.EventNonHumanIdentitySessionRenewed,
		tenant: s.companyOfSession,
	}, s.extend)
}

// tokenFor has an assertion open or extend a session, and signs the token of it once that is committed.
func (s *Service) tokenFor(ctx context.Context, assertion string, what attempt, do func(ctx context.Context, a accepted) (store.NonHumanSession, refusal.Reason, error)) (Token, error) {
	var by accepted
	var session store.NonHumanSession
	err := s.signed(ctx, assertion, what, func(ctx context.Context, a accepted) (reason refusal.Reason, err error) {
		by = a
		session, reason, err = do(ctx, a)
		return reason, err
	})
	if err != nil {
		return Token{}, err
	}
	return s.token(ctx, by, session)
}

// enter opens the session of a sign-in, in its transaction, or returns why not.
func (s *Service) enter(ctx context.Context, a accepted) (store.NonHumanSession, refusal.Reason, error) {
	if a.claims.SessionID != "" { // That is a renewal.
		return store.NonHumanSession{}, refusal.SessionClaim, nil
	}
	caller := identity.CallerOf(ctx)
	if reason := shutOut(a, caller.Network); reason != "" {
		return store.NonHumanSession{}, reason, nil
	}
	idleMs, longestMs, err := s.d.Tokens.Limits(ctx, a.tenantID)
	if err != nil {
		return store.NonHumanSession{}, "", fmt.Errorf("reading how long a session of a non-human identity may last: %w", err)
	}
	sid, err := s.d.Tokens.Begin(ctx, a.who.ID, a.atMs)
	if err != nil {
		return store.NonHumanSession{}, "", fmt.Errorf("beginning a session of a non-human identity: %w", err)
	}
	session := store.NonHumanSession{
		ProjectID:     identity.ProjectOf(ctx).ID,
		SID:           sid,
		IdentityID:    a.who.ID,
		KeyID:         a.key.ID,
		TenantID:      a.tenantID,
		IPAddress:     caller.Network,
		UserAgent:     userAgentKept(caller.UserAgent),
		CreatedAtMs:   a.atMs,
		RenewedAtMs:   a.atMs,
		IdleTimeoutMs: idleMs,
	}
	if longestMs > 0 {
		session.ExpiresAtMs = a.atMs + longestMs
	}
	if err := s.d.Sessions.Insert(ctx, session); err != nil {
		return store.NonHumanSession{}, "", fmt.Errorf("keeping a session of a non-human identity: %w", err)
	}
	details := map[string]any{"key_id": a.key.ID, "session_id": sid, "tenant_id": a.tenantID}
	if err := s.did(ctx, audit.EventNonHumanIdentitySignedIn, a, details); err != nil {
		return store.NonHumanSession{}, "", err
	}
	return session, "", nil
}

// extend renews the session an assertion names, in its transaction, or returns why not. A session whose company's door
// is shut to it now is ended, and that stays though the call is refused.
func (s *Service) extend(ctx context.Context, a accepted) (store.NonHumanSession, refusal.Reason, error) {
	if a.claims.SessionID == "" { // That is a sign-in.
		return store.NonHumanSession{}, refusal.SessionClaim, nil
	}
	projectID, caller := identity.ProjectOf(ctx).ID, identity.CallerOf(ctx)
	session, err := s.d.Sessions.Lock(ctx, projectID, a.who.ID, a.claims.SessionID)
	if err != nil {
		return store.NonHumanSession{}, "", fmt.Errorf("locking a session of a non-human identity: %w", err)
	}
	// The door that was read is a.tenantID's, and lets nobody into another company: a session that seemed over when
	// its company was looked for has none here.
	if session == nil || session.TenantID != a.tenantID || !stillOpen(*session, a.atMs) {
		return store.NonHumanSession{}, refusal.SessionEnded, nil
	}
	if reason := shutOut(a, caller.Network); reason != "" {
		if err := s.d.Ending.Session(ctx, session.SID, identity.End{Why: endKeyStopped, By: caller.By()}); err != nil {
			return store.NonHumanSession{}, "", fmt.Errorf("ending a session its company's door is shut to: %w", err)
		}
		return store.NonHumanSession{}, reason, nil
	}
	if err := s.d.Sessions.Renewed(ctx, projectID, a.who.ID, session.SID, a.key.ID, a.atMs); err != nil {
		return store.NonHumanSession{}, "", fmt.Errorf("renewing a session of a non-human identity: %w", err)
	}
	session.KeyID, session.RenewedAtMs = a.key.ID, max(session.RenewedAtMs, a.atMs)
	details := map[string]any{"key_id": a.key.ID, "session_id": session.SID}
	if err := s.did(ctx, audit.EventNonHumanIdentitySessionRenewed, a, details); err != nil {
		return store.NonHumanSession{}, "", err
	}
	return *session, "", nil
}

// companyOfSession returns the company of the session an assertion names, or "" where it is in none or is over. The
// company of a session never changes, so it is read before the session is locked, and the assertion never says it.
func (s *Service) companyOfSession(ctx context.Context, claims *jwt.NonHumanIdentityAssertion, who store.NonHumanAccount) (string, error) {
	if claims.SessionID == "" {
		return "", nil
	}
	which := store.NonHumanSessionsOf{IdentityIDs: []string{who.ID}, SID: claims.SessionID}
	live, err := s.d.Sessions.Live(ctx, identity.ProjectOf(ctx).ID, which, s.now())
	if err != nil {
		return "", fmt.Errorf("reading the session an assertion names: %w", err)
	}
	if len(live) == 0 {
		return "", nil
	}
	return live[0].TenantID, nil
}

// stillOpen says whether a session that nobody ended has not run out and was renewed in time. The very moment a limit
// names is past it.
func stillOpen(session store.NonHumanSession, nowMs int64) bool {
	inTime := session.ExpiresAtMs == 0 || nowMs < session.ExpiresAtMs
	return inTime && (session.IdleTimeoutMs == 0 || nowMs < session.RenewedAtMs+session.IdleTimeoutMs)
}

// userAgentKept is a user agent as a session keeps it: valid UTF-8 without a zero byte, as the database takes no other, and
// cut at the start of a character.
func userAgentKept(agent string) string {
	agent = strings.ReplaceAll(strings.ToValidUTF8(agent, ""), "\x00", "")
	if len(agent) <= maxUserAgentBytes {
		return agent
	}
	return strings.ToValidUTF8(agent[:maxUserAgentBytes], "") // A character that was cut in two goes.
}

// at reads a company's door for one identity, with everybody in it held until the transaction ends. humanID is who the
// identity stands with there: the first adder of its key for a company's own, and its owner otherwise.
//
// The rule is not held: one that changes at this moment holds from the next renewal. In a company nobody knows nothing
// is live.
func (s *Service) at(ctx context.Context, tenantID string, who store.NonHumanAccount, humanID string) (entrance, error) {
	project := identity.ProjectOf(ctx)
	kept, err := s.d.Rules.Of(ctx, tenantID)
	if err != nil {
		return entrance{}, fmt.Errorf("reading the rule of a non-human identity's company: %w", err)
	}
	rule, err := readRule(kept)
	if err != nil {
		return entrance{}, err
	}
	standing, err := s.d.Doors.At(ctx, project.ID, tenantID, who.ID, humanID)
	if err != nil {
		return entrance{}, fmt.Errorf("reading who a non-human identity stands with in a company: %w", err)
	}
	return entrance{rule: rule, project: project.Ways, standing: standing}, nil
}

// shutOut says why an identity may not be where an assertion takes it, in a company or in none, or "". A company's own
// is nobody outside its company.
func shutOut(a accepted, network string) refusal.Reason {
	if a.tenantID != "" {
		return mayEnter(a.entrance, a.who, a.key, a.tenantID, network, a.atMs)
	}
	if a.who.OwnerTenantID != "" {
		return refusal.NonHumanCompanyMissing
	}
	return ""
}

// mayEnter says why an identity may not be in a company now with this key, or "". The order is fixed, so that a line in
// the audit list always names the first thing to put right.
//
// A key of a company's own is not revoked by its first adder being out, of the company or of the whole project: it works
// again when that person does. A
// person's identity whose owner never had a place in the company passes, as an admin may bring in somebody's identity
// from outside. Only a company that wants its owners near shuts those out.
func mayEnter(e entrance, who store.NonHumanAccount, key identity.NonHumanKey, tenantID, network string, nowMs int64) refusal.Reason {
	st, companysOwn := e.standing, who.OwnerTenantID != ""
	switch {
	case !st.TenantLive || !worksThere(st.PlaceStatus, st.PlaceEndsAtMs, nowMs) || (companysOwn && who.OwnerTenantID != tenantID):
		return refusal.TenantNotMember
	case !door.NetworkTaken(e.rule.Networks, network):
		return refusal.NonHumanNetwork
	case tooOld(key, e, companysOwn, nowMs):
		return refusal.NonHumanKeyOld
	case companysOwn && !standsForKeys(st, nowMs):
		return refusal.NonHumanAdderOut
	case companysOwn:
		return ""
	case st.HumanStatus != "" && !worksThere(st.HumanStatus, st.HumanEndsAtMs, nowMs):
		return refusal.NonHumanOwnerOut
	case ownerAway(e.rule, st, nowMs):
		return refusal.NonHumanOwnerAway
	}
	return ""
}

// worksThere says whether a place in a company is active and has not ended.
func worksThere(status string, endsAtMs, nowMs int64) bool {
	return status == identity.PlaceActive && (endsAtMs == 0 || nowMs < endsAtMs)
}

// ownerAway says whether a company wants the owners of identities to have been there lately, and this one was not.
func ownerAway(rule identity.NonHumanRule, st store.NonHumanStanding, nowMs int64) bool {
	if rule.OwnerWithinSeconds <= 0 {
		return false
	}
	return st.HumanEnteredAtMs == 0 || nowMs > st.HumanEnteredAtMs+rule.OwnerWithinSeconds*time.Second.Milliseconds()
}

// tooOld says whether a key is older than the company takes it. The limit is the company's rule, and for its own
// identities the shorter of that and the project's. The age counts from the first day of the key, so rotating does not
// make it young. The very moment the limit names still passes.
func tooOld(key identity.NonHumanKey, e entrance, companysOwn bool, nowMs int64) bool {
	oldestMs := door.OldestKeyMs(e.project, e.rule, companysOwn)
	return oldestMs > 0 && nowMs > key.FirstAddedAtMs+oldestMs
}

// standsForKeys says whether a person's keys work for a company's own identity: their account is in use, and they run
// identities there now, as an owner or as an admin with that duty. An admin with no duties named has them all.
func standsForKeys(st store.NonHumanStanding, nowMs int64) bool {
	if st.HumanOff || !worksThere(st.HumanStatus, st.HumanEndsAtMs, nowMs) {
		return false
	}
	switch st.HumanRole {
	case identity.RoleOwner:
		return true
	case identity.RoleAdmin:
		return len(st.HumanDuties) == 0 || slices.Contains(st.HumanDuties, identity.DutyNonHuman)
	default:
		return false
	}
}

// token signs the token of a session. It says what the identity is and may do, and nothing of who owns it. In a company
// it lasts no longer than everybody's token there.
func (s *Service) token(ctx context.Context, a accepted, session store.NonHumanSession) (Token, error) {
	says := identity.Claims{
		Kind:     identity.ClaimNonHuman,
		Tenant:   session.TenantID,
		AuthTime: session.CreatedAtMs / time.Second.Milliseconds(),
	}
	if effectiveRole(a.who.Role, a.policy.AdminRoles) == identity.RoleAdmin {
		says.Role = identity.RoleAdmin
	}
	lastsSeconds := a.policy.TokenLastsSeconds
	if session.TenantID != "" {
		lastsSeconds = min(lastsSeconds, a.entrance.project.Times.TenantTokenSeconds)
		says.TenantRole = effectiveRole(a.entrance.standing.PlaceRole, a.policy.AdminRoles)
		if says.TenantRole == identity.RoleAdmin {
			says.TenantDuties = a.entrance.standing.PlaceDuties
		}
	}
	signed, err := s.d.Tokens.Sign(ctx, a.who.ID, session.SID, says, lastsSeconds)
	if err != nil {
		return Token{}, fmt.Errorf("signing the token of a non-human identity: %w", err)
	}
	return Token{AccessToken: signed, LastsSeconds: lastsSeconds, Session: session}, nil
}
