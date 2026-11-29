package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
)

const (
	teammateTestCompany     = "company-1"
	teammateTestWorkstation = "workstation-1"
	teammateTestIP          = "203.0.113.7"
	teammateTestUserAgent   = "console/1"
)

// teammateKeyFixture is an agent fixture with teammate keys on: a teammate
// its owner owns, a managing service's credential, and the service under
// test over an in-memory key store.
type teammateKeyFixture struct {
	*agentFixture
	t        *testing.T
	ctx      context.Context
	store    *teammateKeyStore
	keys     *TeammateKeyService
	manager  string
	teammate *User
}

func newTeammateKeyFixture(t *testing.T) *teammateKeyFixture {
	t.Helper()
	agents := newAgentFixture(t)
	cfg := agents.svc.cfg
	cfg.TeammateKeysEnabled, cfg.RevocationMode = true, config.RevocationModeSession
	cfg.JWTIssuer, cfg.JWTAudience = "https://auth.example.test", "https://api.example.test"
	control := newFakeControlPlaneStore()
	_, err := control.CreateProjectCredential(context.Background(), &AdminProjectCredential{ProjectID: mTestProject, Kind: CredentialKindTeammateKeyManager, PublicID: "tk_test", SecretHash: sha256Hex("manager-secret")})
	require.NoError(t, err)
	store := newTeammateKeyStore(agents.repo)
	keys, err := NewTeammateKeyService(agents.svc, control, store, nil)
	require.NoError(t, err)
	return &teammateKeyFixture{agentFixture: agents, t: t, ctx: managedScope(ProjectAccessConfig{}), store: store, keys: keys, manager: "tk_test.manager-secret", teammate: seedAgent(agents.repo, agents.owner.ID)}
}

// signedIn is user as the person behind a call: signed in just now, from a
// session the store holds.
func (f *teammateKeyFixture) signedIn(user *User) AgentOAuthHuman {
	f.t.Helper()
	sid := "sid-" + user.ID
	held, err := f.repo.GetSessionBySid(f.ctx, sid)
	require.NoError(f.t, err)
	if held == nil {
		_, err = f.repo.CreateSession(f.ctx, &SessionRecord{SID: sid, UserID: user.ID, CreatedAtMs: time.Now().UnixMilli()})
		require.NoError(f.t, err)
	}
	return AgentOAuthHuman{UserID: user.ID, SignIn: SessionSignIn{SessionID: sid, AuthTimeSec: time.Now().Unix()}}
}

func (f *teammateKeyFixture) placement(claim string) string { return "placement-" + claim }

func (f *teammateKeyFixture) grant(by *User, claim string) *HireGrant {
	f.t.Helper()
	grant, err := f.keys.CreateHireGrant(f.ctx, f.signedIn(by), f.teammate.ID, f.placement(claim), teammateTestCompany)
	require.NoError(f.t, err)
	return grant
}

func (f *teammateKeyFixture) registration(claim, grantID string, public []byte) TeammateKeyRegistration {
	return TeammateKeyRegistration{ClaimID: claim, TeammateID: f.teammate.ID, CompanyID: teammateTestCompany, WorkstationID: teammateTestWorkstation, PublicKey: public, Algorithm: TeammateKeyECDSAP256, GrantID: grantID, PlacementID: f.placement(claim)}
}

// hire grants the teammate's hire as by and registers a new key for claim.
func (f *teammateKeyFixture) hire(by *User, claim string) (string, *ecdsa.PrivateKey) {
	f.t.Helper()
	private, public := p256PublicKey(f.t, elliptic.P256())
	keyID, err := f.keys.RegisterTeammateKey(f.ctx, f.manager, f.registration(claim, f.grant(by, claim).ID, public))
	require.NoError(f.t, err)
	return keyID, private
}

// exchange asks for a challenge, signs it and exchanges it.
func (f *teammateKeyFixture) exchange(keyID string, private *ecdsa.PrivateKey) (*AgentOAuthTokens, error) {
	f.t.Helper()
	challenge, err := f.keys.CreateChallenge(f.ctx, keyID)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(challenge.Message))
	signature, err := ecdsa.SignASN1(rand.Reader, private, digest[:])
	require.NoError(f.t, err)
	return f.keys.Exchange(f.ctx, keyID, AgentMachineProof{ChallengeID: challenge.ID, Signature: signature})
}

func (f *teammateKeyFixture) setUser(user *User, change func(*User)) {
	f.repo.mu.Lock()
	defer f.repo.mu.Unlock()
	change(f.repo.users[user.ID])
}

// auditRow is one recorded audit event.
type auditRow struct {
	actor, target string
	success       bool
	details       map[string]any
}

func auditRows(w *recordingAuditWriter, event audit.EventType) []auditRow {
	w.mu.Lock()
	defer w.mu.Unlock()
	var rows []auditRow
	for i, recorded := range w.events {
		if recorded != string(event) {
			continue
		}
		row := auditRow{actor: w.actors[i], target: w.targets[i], success: w.successes[i], details: map[string]any{}}
		_ = json.Unmarshal([]byte(w.details[i]), &row.details)
		rows = append(rows, row)
	}
	return rows
}

// A teammate key mints a token only while the project admits the teammate's
// owner, by the rule every other token an agent gets is issued under: what
// refuses the owner there refuses the exchange.
func TestTeammateExchange_RefusesAnOwnerTheProjectNoLongerAdmits(t *testing.T) {
	for name, stopAdmitting := range map[string]func(f *teammateKeyFixture){
		"identity verification required": func(f *teammateKeyFixture) { f.svc.cfg.IDVRequired = true },
		"email verification required":    func(f *teammateKeyFixture) { f.svc.cfg.AuthRequireVerifiedEmail = true },
		"date of birth required":         func(f *teammateKeyFixture) { f.svc.cfg.AgeGateRequireDOB = true },
		"access mode closed": func(f *teammateKeyFixture) {
			f.ctx = managedScope(ProjectAccessConfig{Mode: AccessModeClosed})
		},
		"owner's domain on the deny list": func(f *teammateKeyFixture) {
			f.ctx = managedScope(ProjectAccessConfig{BlockedDomains: []string{"example.com"}})
		},
		"owner deactivated": func(f *teammateKeyFixture) {
			f.setUser(f.owner, func(u *User) { u.Status = StatusDeactivated })
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newTeammateKeyFixture(t)
			keyID, private := f.hire(f.owner, "claim-1")
			_, err := f.exchange(keyID, private)
			require.NoError(t, err, "while the owner is admitted")

			stopAdmitting(f)
			owner, err := f.repo.GetUser(f.ctx, f.owner.ID)
			require.NoError(t, err)
			require.True(t, isAgentOAuthAdmissionRefusal(f.svc.admitAgentOwner(f.ctx, owner, "")), "the rule a delegated or machine token is issued under refuses the owner")
			_, err = f.exchange(keyID, private)
			require.ErrorIs(t, err, ErrUnauthenticated)
			require.Len(t, auditRows(f.writer, audit.EventTeammateAccessIssued), 1, "nothing was issued after the refusal")
		})
	}
}

// The person who granted the hire is named in the token, so a project admin
// who granted it for someone else's teammate must be admitted too, and so
// must the teammate's owner.
func TestTeammateExchange_AnAdminsGrantNeedsBothPeopleAdmitted(t *testing.T) {
	f := newTeammateKeyFixture(t)
	keyID, private := f.hire(f.admin, "claim-admin")
	_, err := f.exchange(keyID, private)
	require.NoError(t, err)

	f.svc.cfg.IDVRequired = true
	f.setUser(f.admin, func(u *User) { u.IDVVerified = true })
	_, err = f.exchange(keyID, private)
	require.ErrorIs(t, err, ErrUnauthenticated, "the owner is not verified")
	f.setUser(f.owner, func(u *User) { u.IDVVerified = true })
	f.setUser(f.admin, func(u *User) { u.IDVVerified = false })
	_, err = f.exchange(keyID, private)
	require.ErrorIs(t, err, ErrUnauthenticated, "the admin who granted it is not verified")
	f.setUser(f.admin, func(u *User) { u.IDVVerified = true })
	_, err = f.exchange(keyID, private)
	require.NoError(t, err, "both admitted")

	f.setUser(f.admin, func(u *User) { u.Role = RoleMember })
	_, err = f.exchange(keyID, private)
	require.ErrorIs(t, err, ErrUnauthenticated, "the grantor lost the admin role")
}

// An admission that could not be judged is not a refusal: it mints nothing
// and stays retryable.
func TestTeammateExchange_AnUnreadStandingIsRetryable(t *testing.T) {
	f := newTeammateKeyFixture(t)
	keyID, private := f.hire(f.owner, "claim-1")
	f.setUser(f.owner, func(u *User) { u.ManagedByTenantID, u.SetUpAtMs = mTestTenant, 1 })
	f.ctx = managedScope(admitted())

	_, err := f.exchange(keyID, private)
	require.ErrorIs(t, err, ErrUnavailable, "no reader of the owner's standing is wired")
	require.NotErrorIs(t, err, ErrUnauthenticated)

	f.svc.WithManagedMemberships(&managedMembershipsMock{get: membershipIn(MembershipStatusActive)}, tenantIn(TenantStatusClaimed))
	tokens, err := f.exchange(keyID, private)
	require.NoError(t, err)
	require.LessOrEqual(t, float64(tokens.ExpiresIn), f.svc.cfg.ManagedAccessTokenExpiry().Seconds(), "a managed owner's teammate gets the short lifetime")
}

// A key is bound to the teammate's owner when the hire was granted. Once the
// teammate has another owner the key mints nothing, whoever granted it: a
// project admin who is still an admin does not keep it alive.
func TestTeammateExchange_EndsWhenTheTeammateChangesOwner(t *testing.T) {
	f := newTeammateKeyFixture(t)
	keyID, private := f.hire(f.admin, "claim-before")
	_, err := f.exchange(keyID, private)
	require.NoError(t, err)
	unused := f.grant(f.admin, "claim-late")

	f.setUser(f.teammate, func(u *User) { u.OwnerUserID = f.stranger.ID })
	_, err = f.exchange(keyID, private)
	require.ErrorIs(t, err, ErrUnauthenticated, "the admin's grant does not outlive the transfer")

	_, public := p256PublicKey(t, elliptic.P256())
	_, err = f.keys.RegisterTeammateKey(f.ctx, f.manager, f.registration("claim-late", unused.ID, public))
	require.ErrorIs(t, err, ErrPermissionDenied, "a grant made under the previous owner registers nothing")
	require.ErrorIs(t, err, errHireGrant)

	underNewOwner, newPrivate := f.hire(f.admin, "claim-after")
	_, err = f.exchange(underNewOwner, newPrivate)
	require.NoError(t, err, "a hire granted under the new owner works")
	stored, err := f.store.GetTeammateKey(f.ctx, underNewOwner)
	require.NoError(t, err)
	require.Equal(t, f.stranger.ID, stored.TeammateOwnerID)
	require.Equal(t, f.admin.ID, stored.OwnerUserID)
}

// CreateHireGrant hands out authority that outlasts the session, so it needs
// what registering an agent machine needs: a sign-in in the last five
// minutes and a session the store still holds.
func TestCreateHireGrant_NeedsARecentSignInFromALiveSession(t *testing.T) {
	for name, c := range map[string]struct {
		weaken func(f *teammateKeyFixture, human *AgentOAuthHuman)
		want   error
	}{
		"a sign-in older than five minutes": {func(_ *teammateKeyFixture, h *AgentOAuthHuman) {
			h.SignIn.AuthTimeSec = time.Now().Add(-config.AgentOAuthRecentSignIn - time.Second).Unix()
		}, ErrAgentOAuthReauthenticationRequired},
		"no sign-in time": {func(_ *teammateKeyFixture, h *AgentOAuthHuman) { h.SignIn.AuthTimeSec = 0 }, ErrAgentOAuthReauthenticationRequired},
		"no session id":   {func(_ *teammateKeyFixture, h *AgentOAuthHuman) { h.SignIn.SessionID = "" }, ErrAgentOAuthReauthenticationRequired},
		"a session that has ended": {func(f *teammateKeyFixture, h *AgentOAuthHuman) {
			require.NoError(f.t, f.repo.RevokeSession(f.ctx, h.SignIn.SessionID, time.Now().UnixMilli()))
		}, ErrAgentOAuthReauthenticationRequired},
		"a session the store never held": {func(_ *teammateKeyFixture, h *AgentOAuthHuman) { h.SignIn.SessionID = "sid-unknown" }, ErrAgentOAuthReauthenticationRequired},
		"another account's session": {func(f *teammateKeyFixture, h *AgentOAuthHuman) {
			h.SignIn.SessionID = f.signedIn(f.stranger).SignIn.SessionID
		}, ErrAgentOAuthReauthenticationRequired},
		"no caller": {func(_ *teammateKeyFixture, h *AgentOAuthHuman) { h.UserID = "" }, ErrUnauthenticated},
	} {
		t.Run(name, func(t *testing.T) {
			f := newTeammateKeyFixture(t)
			human := f.signedIn(f.owner)
			_, err := f.keys.CreateHireGrant(f.ctx, human, f.teammate.ID, "placement-1", teammateTestCompany)
			require.NoError(t, err, "a fresh sign-in from a live session")

			c.weaken(f, &human)
			_, err = f.keys.CreateHireGrant(f.ctx, human, f.teammate.ID, "placement-2", teammateTestCompany)
			require.ErrorIs(t, err, c.want)
			require.Len(t, f.store.grants, 1, "nothing was granted")
		})
	}
}

// A caller the project no longer admits grants nothing, and the refusal is
// on record.
func TestCreateHireGrant_RefusesACallerTheProjectDoesNotAdmit(t *testing.T) {
	f := newTeammateKeyFixture(t)
	f.svc.cfg.IDVRequired = true
	_, err := f.keys.CreateHireGrant(f.ctx, f.signedIn(f.owner), f.teammate.ID, "placement-1", teammateTestCompany)
	require.ErrorIs(t, err, ErrIDVRequired)
	refusals := auditRows(f.writer, audit.EventHireGrantRefused)
	require.Len(t, refusals, 1)
	require.Equal(t, "caller_not_admitted", refusals[0].details["step"])
	require.False(t, refusals[0].success)

	f.svc.cfg.IDVRequired = false
	_, err = f.keys.CreateHireGrant(f.ctx, f.signedIn(f.stranger), f.teammate.ID, "placement-1", teammateTestCompany)
	require.ErrorIs(t, err, errHireGrantCaller, "neither the owner nor an admin")
	_, err = f.keys.CreateHireGrant(f.ctx, f.signedIn(f.owner), f.owner.ID, "placement-1", teammateTestCompany)
	require.ErrorIs(t, err, errHireGrantCaller, "a person is not a teammate")
	f.setUser(f.stranger, func(u *User) { u.Status = StatusDeactivated })
	_, err = f.keys.CreateHireGrant(f.ctx, f.signedIn(f.stranger), f.teammate.ID, "placement-1", teammateTestCompany)
	require.ErrorIs(t, err, errHireGrantCaller, "a caller who is not an active person")
	require.Empty(t, f.store.grants)
}

// The grant and the key it registers can be joined afterwards, whatever
// became of the grant's row: hire_grant_created names the grant, and
// teammate_key_registered names the grant and the placement.
func TestTeammateKeyAudit_JoinsAGrantToItsKey(t *testing.T) {
	f := newTeammateKeyFixture(t)
	keyID, _ := f.hire(f.owner, "claim-1")

	granted := auditRows(f.writer, audit.EventHireGrantCreated)
	registered := auditRows(f.writer, audit.EventTeammateKeyRegistered)
	require.Len(t, granted, 1)
	require.Len(t, registered, 1)
	require.NotEmpty(t, granted[0].details["grant_id"])
	require.Equal(t, granted[0].details["grant_id"], registered[0].details["grant_id"])
	require.Equal(t, f.placement("claim-1"), granted[0].details["placement_id"])
	require.Equal(t, granted[0].details["placement_id"], registered[0].details["placement_id"])
	require.Equal(t, keyID, registered[0].details["key_id"])
	require.Equal(t, f.owner.ID, granted[0].actor)
	require.Equal(t, f.teammate.ID, registered[0].target)
	require.Equal(t, f.owner.ID, registered[0].details["teammate_owner_id"])
}

// A managing service's revocation names the key it stopped. Revoking a claim
// that has no key ends the claim, so a registration that arrives afterwards
// is refused.
func TestRevokeTeammateKey_NamesTheKeyAndEndsAClaimThatHasNone(t *testing.T) {
	f := newTeammateKeyFixture(t)
	keyID, private := f.hire(f.owner, "claim-1")
	stopsAt, err := f.keys.RevokeTeammateKey(f.ctx, f.manager, "claim-1", TeammateKeyReleased, time.Time{})
	require.NoError(t, err)
	require.False(t, stopsAt.IsZero())
	_, err = f.exchange(keyID, private)
	require.ErrorIs(t, err, ErrUnauthenticated)
	revoked := auditRows(f.writer, audit.EventTeammateKeyRevoked)
	require.Len(t, revoked, 1)
	require.Equal(t, keyID, revoked[0].target)
	require.Equal(t, "claim-1", revoked[0].details["claim_id"])
	require.Equal(t, TeammateKeyReleased, revoked[0].details["reason"])
	require.Equal(t, true, revoked[0].details["key_registered"])

	late := f.grant(f.owner, "claim-late")
	stopsAt, err = f.keys.RevokeTeammateKey(f.ctx, f.manager, "claim-late", TeammateKeyReclaimed, time.Now().Add(time.Minute))
	require.NoError(t, err)
	require.True(t, stopsAt.IsZero(), "no key stops")
	_, public := p256PublicKey(t, elliptic.P256())
	_, err = f.keys.RegisterTeammateKey(f.ctx, f.manager, f.registration("claim-late", late.ID, public))
	require.ErrorIs(t, err, ErrTeammateKeyConflict, "the claim was revoked before its key arrived")
	revoked = auditRows(f.writer, audit.EventTeammateKeyRevoked)
	require.Len(t, revoked, 2)
	require.Equal(t, revoked[1].actor, revoked[1].target, "it names no key")
	require.Equal(t, false, revoked[1].details["key_registered"])

	_, err = f.keys.RevokeTeammateKey(f.ctx, f.manager, "claim-late", TeammateKeyReclaimed, time.Time{})
	require.NoError(t, err)
	require.Len(t, auditRows(f.writer, audit.EventTeammateKeyRevoked), 2, "a repeat records nothing")
	_, err = f.keys.RevokeTeammateKey(f.ctx, f.manager, "claim-1", TeammateKeyStopped, time.Time{})
	require.ErrorIs(t, err, ErrInvalidArgument, "stopped is a person's reason")
}

// The person responsible for a teammate, its owner or a project admin, sees
// its keys and stops them. Nobody else learns whether it has any.
func TestTeammateKeys_TheOwnerAndAnAdminSeeAndStopThem(t *testing.T) {
	f := newTeammateKeyFixture(t)
	ownerKey, ownerPrivate := f.hire(f.owner, "claim-owner")
	adminKey, adminPrivate := f.hire(f.admin, "claim-admin")
	list := func(caller *User, teammateID, after string, limit int) ([]*TeammateKey, error) {
		return f.keys.ListTeammateKeys(f.ctx, caller.ID, teammateID, after, limit, teammateTestIP, teammateTestUserAgent)
	}

	keys, err := list(f.owner, f.teammate.ID, "", 0)
	require.NoError(t, err)
	require.Len(t, keys, 2)
	require.Less(t, keys[0].ID, keys[1].ID, "in key id order")
	byID := map[string]*TeammateKey{keys[0].ID: keys[0], keys[1].ID: keys[1]}
	require.Equal(t, f.owner.ID, byID[ownerKey].OwnerUserID)
	require.Equal(t, f.admin.ID, byID[adminKey].OwnerUserID, "who granted the hire")
	require.Equal(t, f.owner.ID, byID[adminKey].TeammateOwnerID, "whose teammate it was")
	require.Equal(t, "claim-admin", byID[adminKey].ClaimID)
	require.NotEmpty(t, byID[adminKey].RegistrarCredentialID)
	require.Empty(t, auditRows(f.writer, audit.EventTeammateKeysListed), "an owner's look at their own teammate is not logged")

	page, err := list(f.owner, f.teammate.ID, "", 1)
	require.NoError(t, err)
	require.Len(t, page, 1)
	rest, err := list(f.owner, f.teammate.ID, page[0].ID, 1)
	require.NoError(t, err)
	require.Len(t, rest, 1)
	require.NotEqual(t, page[0].ID, rest[0].ID)

	_, err = list(f.admin, f.teammate.ID, "", 0)
	require.NoError(t, err)
	listed := auditRows(f.writer, audit.EventTeammateKeysListed)
	require.Len(t, listed, 1, "an admin's look at someone else's teammate is logged")
	require.Equal(t, auditRow{actor: f.admin.ID, target: f.teammate.ID, success: true, details: map[string]any{}}, listed[0])

	var refusals []string
	for _, id := range []string{f.teammate.ID, f.owner.ID, "no-such-account"} {
		_, err = list(f.stranger, id, "", 0)
		require.ErrorIs(t, err, ErrPermissionDenied)
		refusals = append(refusals, err.Error())
		_, err = f.keys.StopTeammateKey(f.ctx, f.stranger.ID, id, ownerKey, teammateTestIP, teammateTestUserAgent)
		require.ErrorIs(t, err, ErrPermissionDenied)
		refusals = append(refusals, err.Error())
	}
	require.Len(t, uniqueStrings(refusals), 1, "the same answer whether the id names an agent, a person or nothing")
	require.Len(t, auditRows(f.writer, audit.EventTeammateKeysListed), 4, "each refused look is on record")
	for name, bad := range map[string]func() error{
		"a limit over the page size": func() error { _, err := list(f.owner, f.teammate.ID, "", MaxTeammateKeyListLimit+1); return err },
		"a negative limit":           func() error { _, err := list(f.owner, f.teammate.ID, "", -1); return err },
		"a malformed cursor":         func() error { _, err := list(f.owner, f.teammate.ID, "not a cursor", 0); return err },
		"no teammate":                func() error { _, err := list(f.owner, "", "", 0); return err },
	} {
		require.ErrorIs(t, bad(), ErrInvalidArgument, name)
	}

	before := time.Now().Add(-time.Second)
	stoppedAt, err := f.keys.StopTeammateKey(f.ctx, f.owner.ID, f.teammate.ID, ownerKey, teammateTestIP, teammateTestUserAgent)
	require.NoError(t, err)
	require.WithinRange(t, stoppedAt, before, time.Now().Add(time.Second))
	_, err = f.exchange(ownerKey, ownerPrivate)
	require.ErrorIs(t, err, ErrUnauthenticated, "a stopped key mints nothing")
	stops := auditRows(f.writer, audit.EventTeammateKeyRevoked)
	require.Equal(t, auditRow{actor: f.owner.ID, target: ownerKey, success: true, details: map[string]any{"claim_id": "claim-owner", "reason": TeammateKeyStopped, "key_registered": true, "revoked_at_ms": float64(stoppedAt.UnixMilli())}}, stops[len(stops)-1])
	require.Equal(t, [2]string{teammateTestIP, teammateTestUserAgent}, f.writer.clientsOf(string(audit.EventTeammateKeyRevoked))[len(stops)-1])
	again, err := f.keys.StopTeammateKey(f.ctx, f.owner.ID, f.teammate.ID, ownerKey, teammateTestIP, teammateTestUserAgent)
	require.NoError(t, err)
	require.Equal(t, stoppedAt, again, "a stopped key keeps its time")
	require.Len(t, auditRows(f.writer, audit.EventTeammateKeyRevoked), len(stops), "and a repeat records nothing")
	listedKeys, err := list(f.owner, f.teammate.ID, "", 0)
	require.NoError(t, err)
	for _, key := range listedKeys {
		require.Equal(t, key.ID == ownerKey, key.RevocationReason == TeammateKeyStopped)
	}

	other := seedAgent(f.repo, f.owner.ID)
	for name, c := range map[string]struct{ teammateID, keyID string }{
		"a key the teammate does not have": {f.teammate.ID, "no-such-key"},
		"another teammate's key":           {other.ID, adminKey},
	} {
		_, err = f.keys.StopTeammateKey(f.ctx, f.owner.ID, c.teammateID, c.keyID, teammateTestIP, teammateTestUserAgent)
		require.ErrorIs(t, err, ErrNotFound, name)
	}
	_, err = f.exchange(adminKey, adminPrivate)
	require.NoError(t, err, "a refused stop stops nothing")

	_, err = f.keys.StopTeammateKey(f.ctx, f.admin.ID, f.teammate.ID, adminKey, teammateTestIP, teammateTestUserAgent)
	require.NoError(t, err)
	_, err = f.exchange(adminKey, adminPrivate)
	require.ErrorIs(t, err, ErrUnauthenticated)
}

// After a transfer the new owner, who answers for the teammate now, sees the
// keys granted before it and can stop them; the previous owner cannot.
func TestTeammateKeys_FollowTheTeammateToItsNewOwner(t *testing.T) {
	f := newTeammateKeyFixture(t)
	keyID, _ := f.hire(f.owner, "claim-1")
	f.setUser(f.teammate, func(u *User) { u.OwnerUserID = f.stranger.ID })

	keys, err := f.keys.ListTeammateKeys(f.ctx, f.stranger.ID, f.teammate.ID, "", 0, teammateTestIP, teammateTestUserAgent)
	require.NoError(t, err)
	require.Len(t, keys, 1)
	require.Equal(t, f.owner.ID, keys[0].TeammateOwnerID, "it shows whose teammate the key was granted for")
	_, err = f.keys.StopTeammateKey(f.ctx, f.owner.ID, f.teammate.ID, keyID, teammateTestIP, teammateTestUserAgent)
	require.ErrorIs(t, err, ErrPermissionDenied, "the previous owner")
	_, err = f.keys.StopTeammateKey(f.ctx, f.stranger.ID, f.teammate.ID, keyID, teammateTestIP, teammateTestUserAgent)
	require.NoError(t, err)
}

// Turning agent accounts off stops every call a person makes about a
// teammate's keys, as it stops every other agent operation.
func TestTeammateKeys_AreOffWithAgents(t *testing.T) {
	f := newTeammateKeyFixture(t)
	keyID, _ := f.hire(f.owner, "claim-1")
	f.svc.cfg.AgentsEnabled = false
	_, err := f.keys.ListTeammateKeys(f.ctx, f.owner.ID, f.teammate.ID, "", 0, teammateTestIP, teammateTestUserAgent)
	require.ErrorIs(t, err, ErrAgentsDisabled)
	_, err = f.keys.StopTeammateKey(f.ctx, f.owner.ID, f.teammate.ID, keyID, teammateTestIP, teammateTestUserAgent)
	require.ErrorIs(t, err, ErrAgentsDisabled)
}

func uniqueStrings(values []string) map[string]bool {
	seen := map[string]bool{}
	for _, v := range values {
		seen[v] = true
	}
	return seen
}
