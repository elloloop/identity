package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"maps"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
)

const (
	nonHumanIdentityKeyTestIP        = "203.0.113.7"
	nonHumanIdentityKeyTestUserAgent = "console/1"
)

// The fixture's labels: what the person approves, and what the provisioning
// service registers, which adds one of its own.
var (
	nonHumanIdentityKeyTestApprovedLabels = map[string]string{"environment": "staging"}
	nonHumanIdentityKeyTestLabels         = map[string]string{"environment": "staging", "host": "host-1"}
)

// nonHumanIdentityKeyFixture is a non-human identity fixture with non-human
// identity keys on: a non-human identity its owner owns, a provisioning
// service's credential, and the service under test over an in-memory key
// store.
type nonHumanIdentityKeyFixture struct {
	*nonHumanIdentityFixture
	t           *testing.T
	ctx         context.Context
	store       *nonHumanIdentityKeyStore
	keys        *NonHumanIdentityKeyService
	provisioner string
	nonHumanIdentity       *User
}

func newNonHumanIdentityKeyFixture(t *testing.T) *nonHumanIdentityKeyFixture {
	t.Helper()
	nonHumanIdentities := newNonHumanIdentityFixture(t)
	cfg := nonHumanIdentities.svc.cfg
	cfg.NonHumanIdentityKeysEnabled, cfg.RevocationMode = true, config.RevocationModeSession
	cfg.JWTIssuer, cfg.JWTAudience = "https://auth.example.test", "https://api.example.test"
	control := newFakeControlPlaneStore()
	_, err := control.CreateProjectCredential(context.Background(), &AdminProjectCredential{ProjectID: mTestProject, Kind: CredentialKindNonHumanIdentityKeyProvisioner, PublicID: "nk_test", SecretHash: sha256Hex("provisioner-secret")})
	require.NoError(t, err)
	store := newNonHumanIdentityKeyStore(nonHumanIdentities.repo)
	keys, err := NewNonHumanIdentityKeyService(nonHumanIdentities.svc, control, store, nil)
	require.NoError(t, err)
	return &nonHumanIdentityKeyFixture{nonHumanIdentityFixture: nonHumanIdentities, t: t, ctx: managedScope(ProjectAccessConfig{}), store: store, keys: keys, provisioner: "nk_test.provisioner-secret", nonHumanIdentity: seedNonHumanIdentity(nonHumanIdentities.repo, nonHumanIdentities.owner.ID)}
}

// signedIn is user as the person behind a call: signed in just now, from a
// session the store holds.
func (f *nonHumanIdentityKeyFixture) signedIn(user *User) NonHumanIdentityOAuthHuman {
	f.t.Helper()
	sid := "sid-" + user.ID
	held, err := f.repo.GetSessionBySid(f.ctx, sid)
	require.NoError(f.t, err)
	if held == nil {
		_, err = f.repo.CreateSession(f.ctx, &SessionRecord{SID: sid, UserID: user.ID, CreatedAtMs: time.Now().UnixMilli()})
		require.NoError(f.t, err)
	}
	return NonHumanIdentityOAuthHuman{UserID: user.ID, SignIn: SessionSignIn{SessionID: sid, AuthTimeSec: time.Now().Unix()}}
}

func (f *nonHumanIdentityKeyFixture) approve(by *User) *NonHumanIdentityKeyApproval {
	f.t.Helper()
	approval, err := f.keys.CreateNonHumanIdentityKeyApproval(f.ctx, f.signedIn(by), f.nonHumanIdentity.ID, nonHumanIdentityKeyTestApprovedLabels)
	require.NoError(f.t, err)
	return approval
}

func (f *nonHumanIdentityKeyFixture) registration(externalID, approvalID string, public []byte) NonHumanIdentityKeyRegistration {
	return NonHumanIdentityKeyRegistration{ExternalID: externalID, NonHumanIdentityID: f.nonHumanIdentity.ID, Labels: maps.Clone(nonHumanIdentityKeyTestLabels), PublicKey: public, Algorithm: NonHumanIdentityKeyECDSAP256, ApprovalID: approvalID}
}

// provision approves a non-human identity key for the non-human identity as by
// and registers a new key under externalID with that approval.
func (f *nonHumanIdentityKeyFixture) provision(by *User, externalID string) (string, *ecdsa.PrivateKey) {
	f.t.Helper()
	private, public := p256PublicKey(f.t, elliptic.P256())
	keyID, err := f.keys.RegisterNonHumanIdentityKey(f.ctx, f.provisioner, f.registration(externalID, f.approve(by).ID, public))
	require.NoError(f.t, err)
	return keyID, private
}

// exchange asks for a challenge, signs it and exchanges it.
func (f *nonHumanIdentityKeyFixture) exchange(keyID string, private *ecdsa.PrivateKey) (*NonHumanIdentityOAuthTokens, error) {
	f.t.Helper()
	challenge, err := f.keys.CreateChallenge(f.ctx, keyID)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(challenge.Message))
	signature, err := ecdsa.SignASN1(rand.Reader, private, digest[:])
	require.NoError(f.t, err)
	return f.keys.Exchange(f.ctx, keyID, NonHumanIdentityMachineProof{ChallengeID: challenge.ID, Signature: signature})
}

func (f *nonHumanIdentityKeyFixture) setUser(user *User, change func(*User)) {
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

// A non-human identity key mints a token only while the project admits the
// non-human identity's owner, by the rule every other token a non-human
// identity gets is issued under: what refuses the owner there refuses the
// exchange.
func TestNonHumanIdentityKeyExchange_RefusesAnOwnerTheProjectNoLongerAdmits(t *testing.T) {
	for name, stopAdmitting := range map[string]func(f *nonHumanIdentityKeyFixture){
		"identity verification required": func(f *nonHumanIdentityKeyFixture) { f.svc.cfg.IDVRequired = true },
		"email verification required":    func(f *nonHumanIdentityKeyFixture) { f.svc.cfg.AuthRequireVerifiedEmail = true },
		"date of birth required":         func(f *nonHumanIdentityKeyFixture) { f.svc.cfg.AgeGateRequireDOB = true },
		"access mode closed": func(f *nonHumanIdentityKeyFixture) {
			f.ctx = managedScope(ProjectAccessConfig{Mode: AccessModeClosed})
		},
		"owner's domain on the deny list": func(f *nonHumanIdentityKeyFixture) {
			f.ctx = managedScope(ProjectAccessConfig{BlockedDomains: []string{"example.com"}})
		},
		"owner deactivated": func(f *nonHumanIdentityKeyFixture) {
			f.setUser(f.owner, func(u *User) { u.Status = StatusDeactivated })
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newNonHumanIdentityKeyFixture(t)
			keyID, private := f.provision(f.owner, "external-1")
			_, err := f.exchange(keyID, private)
			require.NoError(t, err, "while the owner is admitted")

			stopAdmitting(f)
			owner, err := f.repo.GetUser(f.ctx, f.owner.ID)
			require.NoError(t, err)
			require.True(t, isNonHumanIdentityOAuthAdmissionRefusal(f.svc.admitNonHumanIdentityOwner(f.ctx, owner, "")), "the rule a delegated or machine token is issued under refuses the owner")
			_, err = f.exchange(keyID, private)
			require.ErrorIs(t, err, ErrUnauthenticated)
			require.Len(t, auditRows(f.writer, audit.EventNonHumanIdentityKeyTokenIssued), 1, "nothing was issued after the refusal")
		})
	}
}

// The person who approved the key is named in the token, so a project admin
// who approved it for someone else's non-human identity must be admitted too,
// and so must the non-human identity's owner.
func TestNonHumanIdentityKeyExchange_AnAdminsApprovalNeedsBothPeopleAdmitted(t *testing.T) {
	f := newNonHumanIdentityKeyFixture(t)
	keyID, private := f.provision(f.admin, "external-admin")
	_, err := f.exchange(keyID, private)
	require.NoError(t, err)

	f.svc.cfg.IDVRequired = true
	f.setUser(f.admin, func(u *User) { u.IDVVerified = true })
	_, err = f.exchange(keyID, private)
	require.ErrorIs(t, err, ErrUnauthenticated, "the owner is not verified")
	f.setUser(f.owner, func(u *User) { u.IDVVerified = true })
	f.setUser(f.admin, func(u *User) { u.IDVVerified = false })
	_, err = f.exchange(keyID, private)
	require.ErrorIs(t, err, ErrUnauthenticated, "the admin who approved it is not verified")
	f.setUser(f.admin, func(u *User) { u.IDVVerified = true })
	_, err = f.exchange(keyID, private)
	require.NoError(t, err, "both admitted")

	f.setUser(f.admin, func(u *User) { u.Role = RoleMember })
	_, err = f.exchange(keyID, private)
	require.ErrorIs(t, err, ErrUnauthenticated, "the approver lost the admin role")
}

// An admission that could not be judged is not a refusal: it mints nothing
// and stays retryable.
func TestNonHumanIdentityKeyExchange_AnUnreadStandingIsRetryable(t *testing.T) {
	f := newNonHumanIdentityKeyFixture(t)
	keyID, private := f.provision(f.owner, "external-1")
	f.setUser(f.owner, func(u *User) { u.ManagedByTenantID, u.SetUpAtMs = mTestTenant, 1 })
	f.ctx = managedScope(admitted())

	_, err := f.exchange(keyID, private)
	require.ErrorIs(t, err, ErrUnavailable, "no reader of the owner's standing is wired")
	require.NotErrorIs(t, err, ErrUnauthenticated)

	f.svc.WithManagedMemberships(&managedMembershipsMock{get: membershipIn(MembershipStatusActive)}, tenantIn(TenantStatusClaimed))
	tokens, err := f.exchange(keyID, private)
	require.NoError(t, err)
	require.LessOrEqual(t, float64(tokens.ExpiresIn), f.svc.cfg.ManagedAccessTokenExpiry().Seconds(), "a managed owner's non-human identity gets the short lifetime")
}

// A key is bound to the non-human identity's owner when it was approved. Once
// the non-human identity has another owner the key mints nothing, whoever
// approved it: a project admin who is still an admin does not keep it alive.
func TestNonHumanIdentityKeyExchange_EndsWhenTheNonHumanIdentityChangesOwner(t *testing.T) {
	f := newNonHumanIdentityKeyFixture(t)
	keyID, private := f.provision(f.admin, "external-before")
	_, err := f.exchange(keyID, private)
	require.NoError(t, err)
	unused := f.approve(f.admin)

	f.setUser(f.nonHumanIdentity, func(u *User) { u.OwnerUserID = f.stranger.ID })
	_, err = f.exchange(keyID, private)
	require.ErrorIs(t, err, ErrUnauthenticated, "the admin's approval does not outlive the transfer")

	_, public := p256PublicKey(t, elliptic.P256())
	_, err = f.keys.RegisterNonHumanIdentityKey(f.ctx, f.provisioner, f.registration("external-late", unused.ID, public))
	require.ErrorIs(t, err, ErrPermissionDenied, "an approval made under the previous owner registers nothing")
	require.ErrorIs(t, err, errNonHumanIdentityKeyApproval)

	underNewOwner, newPrivate := f.provision(f.admin, "external-after")
	_, err = f.exchange(underNewOwner, newPrivate)
	require.NoError(t, err, "a key approved under the new owner works")
	stored, err := f.store.GetNonHumanIdentityKey(f.ctx, underNewOwner)
	require.NoError(t, err)
	require.Equal(t, f.stranger.ID, stored.NonHumanIdentityOwnerUserID)
	require.Equal(t, f.admin.ID, stored.ApprovedByUserID)
}

// CreateNonHumanIdentityKeyApproval hands out authority that outlasts the
// session, so it needs what registering a non-human identity machine needs: a
// sign-in in the last five minutes and a session the store still holds.
func TestCreateNonHumanIdentityKeyApproval_NeedsARecentSignInFromALiveSession(t *testing.T) {
	for name, c := range map[string]struct {
		weaken func(f *nonHumanIdentityKeyFixture, human *NonHumanIdentityOAuthHuman)
		want   error
	}{
		"a sign-in older than five minutes": {func(_ *nonHumanIdentityKeyFixture, h *NonHumanIdentityOAuthHuman) {
			h.SignIn.AuthTimeSec = time.Now().Add(-config.NonHumanIdentityOAuthRecentSignIn - time.Second).Unix()
		}, ErrNonHumanIdentityOAuthReauthenticationRequired},
		"no sign-in time": {func(_ *nonHumanIdentityKeyFixture, h *NonHumanIdentityOAuthHuman) { h.SignIn.AuthTimeSec = 0 }, ErrNonHumanIdentityOAuthReauthenticationRequired},
		"no session id":   {func(_ *nonHumanIdentityKeyFixture, h *NonHumanIdentityOAuthHuman) { h.SignIn.SessionID = "" }, ErrNonHumanIdentityOAuthReauthenticationRequired},
		"a session that has ended": {func(f *nonHumanIdentityKeyFixture, h *NonHumanIdentityOAuthHuman) {
			require.NoError(f.t, f.repo.RevokeSession(f.ctx, h.SignIn.SessionID, time.Now().UnixMilli()))
		}, ErrNonHumanIdentityOAuthReauthenticationRequired},
		"a session the store never held": {func(_ *nonHumanIdentityKeyFixture, h *NonHumanIdentityOAuthHuman) { h.SignIn.SessionID = "sid-unknown" }, ErrNonHumanIdentityOAuthReauthenticationRequired},
		"another account's session": {func(f *nonHumanIdentityKeyFixture, h *NonHumanIdentityOAuthHuman) {
			h.SignIn.SessionID = f.signedIn(f.stranger).SignIn.SessionID
		}, ErrNonHumanIdentityOAuthReauthenticationRequired},
		"no caller": {func(_ *nonHumanIdentityKeyFixture, h *NonHumanIdentityOAuthHuman) { h.UserID = "" }, ErrUnauthenticated},
	} {
		t.Run(name, func(t *testing.T) {
			f := newNonHumanIdentityKeyFixture(t)
			human := f.signedIn(f.owner)
			_, err := f.keys.CreateNonHumanIdentityKeyApproval(f.ctx, human, f.nonHumanIdentity.ID, nonHumanIdentityKeyTestApprovedLabels)
			require.NoError(t, err, "a fresh sign-in from a live session")

			c.weaken(f, &human)
			_, err = f.keys.CreateNonHumanIdentityKeyApproval(f.ctx, human, f.nonHumanIdentity.ID, nonHumanIdentityKeyTestApprovedLabels)
			require.ErrorIs(t, err, c.want)
			require.Len(t, f.store.approvals, 1, "nothing was approved")
		})
	}
}

// A caller the project no longer admits approves nothing, and the refusal is
// on record.
func TestCreateNonHumanIdentityKeyApproval_RefusesACallerTheProjectDoesNotAdmit(t *testing.T) {
	f := newNonHumanIdentityKeyFixture(t)
	f.svc.cfg.IDVRequired = true
	_, err := f.keys.CreateNonHumanIdentityKeyApproval(f.ctx, f.signedIn(f.owner), f.nonHumanIdentity.ID, nonHumanIdentityKeyTestApprovedLabels)
	require.ErrorIs(t, err, ErrIDVRequired)
	refusals := auditRows(f.writer, audit.EventNonHumanIdentityKeyApprovalRefused)
	require.Len(t, refusals, 1)
	require.Equal(t, "caller_not_admitted", refusals[0].details["step"])
	require.False(t, refusals[0].success)

	f.svc.cfg.IDVRequired = false
	_, err = f.keys.CreateNonHumanIdentityKeyApproval(f.ctx, f.signedIn(f.stranger), f.nonHumanIdentity.ID, nonHumanIdentityKeyTestApprovedLabels)
	require.ErrorIs(t, err, errNonHumanIdentityKeyApprovalCaller, "neither the owner nor an admin")
	_, err = f.keys.CreateNonHumanIdentityKeyApproval(f.ctx, f.signedIn(f.owner), f.owner.ID, nonHumanIdentityKeyTestApprovedLabels)
	require.ErrorIs(t, err, errNonHumanIdentityKeyApprovalCaller, "a person is not a non-human identity")
	f.setUser(f.stranger, func(u *User) { u.Status = StatusDeactivated })
	_, err = f.keys.CreateNonHumanIdentityKeyApproval(f.ctx, f.signedIn(f.stranger), f.nonHumanIdentity.ID, nonHumanIdentityKeyTestApprovedLabels)
	require.ErrorIs(t, err, errNonHumanIdentityKeyApprovalCaller, "a caller who is not an active person")
	require.Empty(t, f.store.approvals)
}

// An approval is for its labels: a registration consumes it only when it
// carries every one of them with the same value. The provisioning service
// may add labels of its own, and an approval with none asks for none. What
// the key was registered with is what its tokens carry.
func TestNonHumanIdentityKeyRegistration_CarriesEveryApprovedLabel(t *testing.T) {
	f := newNonHumanIdentityKeyFixture(t)
	_, public := p256PublicKey(t, elliptic.P256())
	approval := f.approve(f.owner)
	for name, labels := range map[string]map[string]string{
		"no labels":                  nil,
		"an approved label left out": {"host": "host-1"},
		"another value":              {"environment": "production", "host": "host-1"},
	} {
		registration := f.registration("external-refused", approval.ID, public)
		registration.Labels = labels
		_, err := f.keys.RegisterNonHumanIdentityKey(f.ctx, f.provisioner, registration)
		require.ErrorIs(t, err, errNonHumanIdentityKeyApproval, name)
	}
	keyID, err := f.keys.RegisterNonHumanIdentityKey(f.ctx, f.provisioner, f.registration("external-1", approval.ID, public))
	require.NoError(t, err, "the refusals left the approval unused")
	stored, err := f.store.GetNonHumanIdentityKey(f.ctx, keyID)
	require.NoError(t, err)
	require.Equal(t, nonHumanIdentityKeyTestLabels, stored.Labels, "the key keeps the approved label and the one added")

	again, err := f.keys.RegisterNonHumanIdentityKey(f.ctx, f.provisioner, f.registration("external-1", approval.ID, public))
	require.NoError(t, err)
	require.Equal(t, keyID, again, "the same registration again")
	changed := f.registration("external-1", approval.ID, public)
	changed.Labels = map[string]string{"environment": "staging"}
	_, err = f.keys.RegisterNonHumanIdentityKey(f.ctx, f.provisioner, changed)
	require.ErrorIs(t, err, ErrNonHumanIdentityKeyConflict, "the same external id with other labels is another registration")

	unlabelled, err := f.keys.CreateNonHumanIdentityKeyApproval(f.ctx, f.signedIn(f.owner), f.nonHumanIdentity.ID, nil)
	require.NoError(t, err)
	require.Empty(t, unlabelled.Labels)
	require.NotNil(t, unlabelled.Labels, "no labels are kept as an empty set")
	_, other := p256PublicKey(t, elliptic.P256())
	_, err = f.keys.RegisterNonHumanIdentityKey(f.ctx, f.provisioner, f.registration("external-2", unlabelled.ID, other))
	require.NoError(t, err, "an approval with no labels asks for none")
}

// Labels outside their limits are refused before anything is read or
// written, on an approval and on a registration alike.
func TestNonHumanIdentityKeyLabels_OutsideTheirLimitsAreInvalid(t *testing.T) {
	f := newNonHumanIdentityKeyFixture(t)
	_, public := p256PublicKey(t, elliptic.P256())
	tooLong := map[string]string{"environment": string(make([]byte, MaxNonHumanIdentityKeyLabelValueBytes+1))}
	_, err := f.keys.CreateNonHumanIdentityKeyApproval(f.ctx, f.signedIn(f.owner), f.nonHumanIdentity.ID, tooLong)
	require.ErrorIs(t, err, ErrInvalidArgument)
	require.Empty(t, f.store.approvals)
	registration := f.registration("external-1", "approval", public)
	registration.Labels = map[string]string{"Environment": "staging"}
	_, err = f.keys.RegisterNonHumanIdentityKey(f.ctx, f.provisioner, registration)
	require.ErrorIs(t, err, ErrInvalidArgument, "a name that is not a lower-case identifier")
}

// The approval and the key it registers can be joined afterwards, whatever
// became of the approval's row: non_human_identity_key_approval_created and
// non_human_identity_key_registered both name the approval, and each says
// the labels it had.
func TestNonHumanIdentityKeyAudit_JoinsAnApprovalToItsKey(t *testing.T) {
	f := newNonHumanIdentityKeyFixture(t)
	keyID, _ := f.provision(f.owner, "external-1")

	approved := auditRows(f.writer, audit.EventNonHumanIdentityKeyApprovalCreated)
	registered := auditRows(f.writer, audit.EventNonHumanIdentityKeyRegistered)
	require.Len(t, approved, 1)
	require.Len(t, registered, 1)
	require.NotEmpty(t, approved[0].details["approval_id"])
	require.Equal(t, approved[0].details["approval_id"], registered[0].details["approval_id"])
	require.Equal(t, map[string]any{"environment": "staging"}, approved[0].details["labels"])
	require.Equal(t, map[string]any{"environment": "staging", "host": "host-1"}, registered[0].details["labels"])
	require.Equal(t, keyID, registered[0].details["key_id"])
	require.Equal(t, f.owner.ID, approved[0].actor)
	require.Equal(t, f.nonHumanIdentity.ID, registered[0].target)
	require.Equal(t, f.owner.ID, registered[0].details["non_human_identity_owner_user_id"])
}

// A provisioning service's revocation names the key it stopped. Revoking an
// external id that has no key ends it, so a registration that arrives
// afterwards is refused.
func TestRevokeNonHumanIdentityKey_NamesTheKeyAndEndsAnExternalIDThatHasNone(t *testing.T) {
	f := newNonHumanIdentityKeyFixture(t)
	keyID, private := f.provision(f.owner, "external-1")
	stopsAt, err := f.keys.RevokeNonHumanIdentityKey(f.ctx, f.provisioner, "external-1", NonHumanIdentityKeyUnenrolled, time.Time{})
	require.NoError(t, err)
	require.False(t, stopsAt.IsZero())
	_, err = f.exchange(keyID, private)
	require.ErrorIs(t, err, ErrUnauthenticated)
	revoked := auditRows(f.writer, audit.EventNonHumanIdentityKeyRevoked)
	require.Len(t, revoked, 1)
	require.Equal(t, keyID, revoked[0].target)
	require.Equal(t, "external-1", revoked[0].details["external_id"])
	require.Equal(t, NonHumanIdentityKeyUnenrolled, revoked[0].details["reason"])
	require.Equal(t, true, revoked[0].details["key_registered"])

	late := f.approve(f.owner)
	stopsAt, err = f.keys.RevokeNonHumanIdentityKey(f.ctx, f.provisioner, "external-late", NonHumanIdentityKeyRetired, time.Now().Add(time.Minute))
	require.NoError(t, err)
	require.True(t, stopsAt.IsZero(), "no key stops")
	_, public := p256PublicKey(t, elliptic.P256())
	_, err = f.keys.RegisterNonHumanIdentityKey(f.ctx, f.provisioner, f.registration("external-late", late.ID, public))
	require.ErrorIs(t, err, ErrNonHumanIdentityKeyConflict, "the external id was revoked before its key arrived")
	revoked = auditRows(f.writer, audit.EventNonHumanIdentityKeyRevoked)
	require.Len(t, revoked, 2)
	require.Equal(t, revoked[1].actor, revoked[1].target, "it names no key")
	require.Equal(t, false, revoked[1].details["key_registered"])

	_, err = f.keys.RevokeNonHumanIdentityKey(f.ctx, f.provisioner, "external-late", NonHumanIdentityKeyRetired, time.Time{})
	require.NoError(t, err)
	require.Len(t, auditRows(f.writer, audit.EventNonHumanIdentityKeyRevoked), 2, "a repeat records nothing")
	_, err = f.keys.RevokeNonHumanIdentityKey(f.ctx, f.provisioner, "external-1", NonHumanIdentityKeyStopped, time.Time{})
	require.ErrorIs(t, err, ErrInvalidArgument, "stopped is a person's reason")
}

// The person responsible for a non-human identity, its owner or a project
// admin, sees its keys and stops them. Nobody else learns whether it has any.
func TestNonHumanIdentityKeys_TheOwnerAndAnAdminSeeAndStopThem(t *testing.T) {
	f := newNonHumanIdentityKeyFixture(t)
	ownerKey, ownerPrivate := f.provision(f.owner, "external-owner")
	adminKey, adminPrivate := f.provision(f.admin, "external-admin")
	list := func(caller *User, nonHumanIdentityID, after string, limit int) ([]*NonHumanIdentityKey, error) {
		return f.keys.ListNonHumanIdentityKeys(f.ctx, caller.ID, nonHumanIdentityID, after, limit, nonHumanIdentityKeyTestIP, nonHumanIdentityKeyTestUserAgent)
	}

	keys, err := list(f.owner, f.nonHumanIdentity.ID, "", 0)
	require.NoError(t, err)
	require.Len(t, keys, 2)
	require.Less(t, keys[0].ID, keys[1].ID, "in key id order")
	byID := map[string]*NonHumanIdentityKey{keys[0].ID: keys[0], keys[1].ID: keys[1]}
	require.Equal(t, f.owner.ID, byID[ownerKey].ApprovedByUserID)
	require.Equal(t, f.admin.ID, byID[adminKey].ApprovedByUserID, "who approved the key")
	require.Equal(t, f.owner.ID, byID[adminKey].NonHumanIdentityOwnerUserID, "whose non-human identity it was")
	require.Equal(t, "external-admin", byID[adminKey].ExternalID)
	require.NotEmpty(t, byID[adminKey].ProvisionerCredentialID)
	require.Empty(t, auditRows(f.writer, audit.EventNonHumanIdentityKeysListed), "an owner's look at their own non-human identity is not logged")

	page, err := list(f.owner, f.nonHumanIdentity.ID, "", 1)
	require.NoError(t, err)
	require.Len(t, page, 1)
	rest, err := list(f.owner, f.nonHumanIdentity.ID, page[0].ID, 1)
	require.NoError(t, err)
	require.Len(t, rest, 1)
	require.NotEqual(t, page[0].ID, rest[0].ID)

	_, err = list(f.admin, f.nonHumanIdentity.ID, "", 0)
	require.NoError(t, err)
	listed := auditRows(f.writer, audit.EventNonHumanIdentityKeysListed)
	require.Len(t, listed, 1, "an admin's look at someone else's non-human identity is logged")
	require.Equal(t, auditRow{actor: f.admin.ID, target: f.nonHumanIdentity.ID, success: true, details: map[string]any{}}, listed[0])

	var refusals []string
	for _, id := range []string{f.nonHumanIdentity.ID, f.owner.ID, "no-such-account"} {
		_, err = list(f.stranger, id, "", 0)
		require.ErrorIs(t, err, ErrPermissionDenied)
		refusals = append(refusals, err.Error())
		_, err = f.keys.StopNonHumanIdentityKey(f.ctx, f.stranger.ID, id, ownerKey, nonHumanIdentityKeyTestIP, nonHumanIdentityKeyTestUserAgent)
		require.ErrorIs(t, err, ErrPermissionDenied)
		refusals = append(refusals, err.Error())
	}
	require.Len(t, uniqueStrings(refusals), 1, "the same answer whether the id names a non-human identity, a person or nothing")
	require.Len(t, auditRows(f.writer, audit.EventNonHumanIdentityKeysListed), 4, "each refused look is on record")
	for name, bad := range map[string]func() error{
		"a limit over the page size": func() error { _, err := list(f.owner, f.nonHumanIdentity.ID, "", MaxNonHumanIdentityKeyListLimit+1); return err },
		"a negative limit":           func() error { _, err := list(f.owner, f.nonHumanIdentity.ID, "", -1); return err },
		"a malformed cursor":         func() error { _, err := list(f.owner, f.nonHumanIdentity.ID, "not a cursor", 0); return err },
		"no non-human identity":                   func() error { _, err := list(f.owner, "", "", 0); return err },
	} {
		require.ErrorIs(t, bad(), ErrInvalidArgument, name)
	}

	before := time.Now().Add(-time.Second)
	stoppedAt, err := f.keys.StopNonHumanIdentityKey(f.ctx, f.owner.ID, f.nonHumanIdentity.ID, ownerKey, nonHumanIdentityKeyTestIP, nonHumanIdentityKeyTestUserAgent)
	require.NoError(t, err)
	require.WithinRange(t, stoppedAt, before, time.Now().Add(time.Second))
	_, err = f.exchange(ownerKey, ownerPrivate)
	require.ErrorIs(t, err, ErrUnauthenticated, "a stopped key mints nothing")
	stops := auditRows(f.writer, audit.EventNonHumanIdentityKeyRevoked)
	require.Equal(t, auditRow{actor: f.owner.ID, target: ownerKey, success: true, details: map[string]any{"external_id": "external-owner", "reason": NonHumanIdentityKeyStopped, "key_registered": true, "revoked_at_ms": float64(stoppedAt.UnixMilli())}}, stops[len(stops)-1])
	require.Equal(t, [2]string{nonHumanIdentityKeyTestIP, nonHumanIdentityKeyTestUserAgent}, f.writer.clientsOf(string(audit.EventNonHumanIdentityKeyRevoked))[len(stops)-1])
	again, err := f.keys.StopNonHumanIdentityKey(f.ctx, f.owner.ID, f.nonHumanIdentity.ID, ownerKey, nonHumanIdentityKeyTestIP, nonHumanIdentityKeyTestUserAgent)
	require.NoError(t, err)
	require.Equal(t, stoppedAt, again, "a stopped key keeps its time")
	require.Len(t, auditRows(f.writer, audit.EventNonHumanIdentityKeyRevoked), len(stops), "and a repeat records nothing")
	listedKeys, err := list(f.owner, f.nonHumanIdentity.ID, "", 0)
	require.NoError(t, err)
	for _, key := range listedKeys {
		require.Equal(t, key.ID == ownerKey, key.RevocationReason == NonHumanIdentityKeyStopped)
	}

	other := seedNonHumanIdentity(f.repo, f.owner.ID)
	for name, c := range map[string]struct{ nonHumanIdentityID, keyID string }{
		"a key the non-human identity does not have": {f.nonHumanIdentity.ID, "no-such-key"},
		"another non-human identity's key":           {other.ID, adminKey},
	} {
		_, err = f.keys.StopNonHumanIdentityKey(f.ctx, f.owner.ID, c.nonHumanIdentityID, c.keyID, nonHumanIdentityKeyTestIP, nonHumanIdentityKeyTestUserAgent)
		require.ErrorIs(t, err, ErrNotFound, name)
	}
	_, err = f.exchange(adminKey, adminPrivate)
	require.NoError(t, err, "a refused stop stops nothing")

	_, err = f.keys.StopNonHumanIdentityKey(f.ctx, f.admin.ID, f.nonHumanIdentity.ID, adminKey, nonHumanIdentityKeyTestIP, nonHumanIdentityKeyTestUserAgent)
	require.NoError(t, err)
	_, err = f.exchange(adminKey, adminPrivate)
	require.ErrorIs(t, err, ErrUnauthenticated)
}

// After a transfer the new owner, who answers for the non-human identity now,
// sees the keys approved before it and can stop them; the previous owner
// cannot.
func TestNonHumanIdentityKeys_FollowTheNonHumanIdentityToItsNewOwner(t *testing.T) {
	f := newNonHumanIdentityKeyFixture(t)
	keyID, _ := f.provision(f.owner, "external-1")
	f.setUser(f.nonHumanIdentity, func(u *User) { u.OwnerUserID = f.stranger.ID })

	keys, err := f.keys.ListNonHumanIdentityKeys(f.ctx, f.stranger.ID, f.nonHumanIdentity.ID, "", 0, nonHumanIdentityKeyTestIP, nonHumanIdentityKeyTestUserAgent)
	require.NoError(t, err)
	require.Len(t, keys, 1)
	require.Equal(t, f.owner.ID, keys[0].NonHumanIdentityOwnerUserID, "it shows whose non-human identity the key was approved for")
	_, err = f.keys.StopNonHumanIdentityKey(f.ctx, f.owner.ID, f.nonHumanIdentity.ID, keyID, nonHumanIdentityKeyTestIP, nonHumanIdentityKeyTestUserAgent)
	require.ErrorIs(t, err, ErrPermissionDenied, "the previous owner")
	_, err = f.keys.StopNonHumanIdentityKey(f.ctx, f.stranger.ID, f.nonHumanIdentity.ID, keyID, nonHumanIdentityKeyTestIP, nonHumanIdentityKeyTestUserAgent)
	require.NoError(t, err)
}

// Turning non-human identities off stops every call a person makes about a
// non-human identity's keys, as it stops every other non-human identity
// operation.
func TestNonHumanIdentityKeys_AreOffWithNonHumanIdentities(t *testing.T) {
	f := newNonHumanIdentityKeyFixture(t)
	keyID, _ := f.provision(f.owner, "external-1")
	f.svc.cfg.NonHumanIdentitiesEnabled = false
	_, err := f.keys.ListNonHumanIdentityKeys(f.ctx, f.owner.ID, f.nonHumanIdentity.ID, "", 0, nonHumanIdentityKeyTestIP, nonHumanIdentityKeyTestUserAgent)
	require.ErrorIs(t, err, ErrNonHumanIdentitiesDisabled)
	_, err = f.keys.StopNonHumanIdentityKey(f.ctx, f.owner.ID, f.nonHumanIdentity.ID, keyID, nonHumanIdentityKeyTestIP, nonHumanIdentityKeyTestUserAgent)
	require.ErrorIs(t, err, ErrNonHumanIdentitiesDisabled)
}

func uniqueStrings(values []string) map[string]bool {
	seen := map[string]bool{}
	for _, v := range values {
		seen[v] = true
	}
	return seen
}
