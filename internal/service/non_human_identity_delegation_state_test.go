package service

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func oauthHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func nonHumanIdentityDelegationFixture() (*NonHumanIdentityAuthorization, NonHumanIdentityDelegationAuthority, NonHumanIdentityDelegationMutation) {
	r := &NonHumanIdentityAuthorization{ID: "request", ClientID: "client", ClientRevision: 1, RedirectURI: "http://127.0.0.1:3123/callback", Resource: "https://files.example.test", Scopes: []string{"files:read"}, Challenge: strings.Repeat("a", 43), CreatedAtMs: 1000, ExpiresAtMs: 20000, Revision: 1, Decision: NonHumanIdentityAuthorizationPending}
	a := NonHumanIdentityDelegationAuthority{Owner: &User{ID: "human", Kind: UserKindHuman, Status: StatusActive}, NonHumanIdentity: &User{ID: "agent", Kind: UserKindNonHuman, Status: StatusActive, OwnerUserID: "human"}, HumanSession: &SessionRecord{SID: "human-sid", UserID: "human"}, Client: &OAuthClient{ID: "client", Kind: OAuthClientNativePublic, Revision: 1, ConsentRevision: 1, Registration: OAuthClientRegistration{Name: "Example client", RedirectURIs: []string{r.RedirectURI}, Resources: []OAuthResourceBounds{{Resource: r.Resource, Scopes: r.Scopes}}, GrantTypes: []string{OAuthGrantAuthorizationCode, OAuthGrantRefreshToken}}}}
	m := NonHumanIdentityDelegationMutation{Operation: NonHumanIdentityDelegationApprove, AtMs: 2000, ExpectedRevision: 1, OwnerID: "human", NonHumanIdentityID: "agent", HumanSID: "human-sid", GrantExpiresAtMs: 50000, CodeHash: oauthHash("code"), CodeExpiresAtMs: 10000, AuthorityFingerprint: a.Fingerprint()}
	return r, a, m
}

func TestNonHumanIdentityDelegationConsentTerminalAndSnapshotBound(t *testing.T) {
	r, a, m := nonHumanIdentityDelegationFixture()
	require.NoError(t, ValidateNonHumanIdentityAuthorization(r))
	approved, err := ApplyNonHumanIdentityDelegationMutation(r, a, nil, m)
	require.NoError(t, err)
	require.Equal(t, NonHumanIdentityAuthorizationApproved, approved.Decision)
	require.Equal(t, int64(2), approved.Revision)
	require.Equal(t, NonHumanIdentityAuthorizationPending, r.Decision)
	_, err = ApplyNonHumanIdentityDelegationMutation(approved, a, nil, m)
	require.ErrorIs(t, err, ErrNonHumanIdentityDelegationRevision)
	a.Owner.Email = "changed@example.test"
	_, err = ApplyNonHumanIdentityDelegationMutation(r, a, nil, m)
	require.ErrorIs(t, err, ErrPermissionDenied)
	m.Operation = NonHumanIdentityDelegationDeny
	m.AuthorityFingerprint = a.Fingerprint()
	denied, err := ApplyNonHumanIdentityDelegationMutation(r, a, nil, m)
	require.NoError(t, err)
	m.Operation = NonHumanIdentityDelegationApprove
	_, err = ApplyNonHumanIdentityDelegationMutation(denied, a, nil, m)
	require.ErrorIs(t, err, ErrNonHumanIdentityDelegationRevision)
}

func TestNonHumanIdentityDelegationCodeWrongProofDoesNotConsumeAndReplayRevokes(t *testing.T) {
	r, a, m := nonHumanIdentityDelegationFixture()
	grant, err := ApplyNonHumanIdentityDelegationMutation(r, a, nil, m)
	require.NoError(t, err)
	redeem := NonHumanIdentityDelegationMutation{Operation: NonHumanIdentityDelegationRedeem, AtMs: 3000, AuthorityFingerprint: a.Fingerprint(), CodeHash: oauthHash("wrong"), SessionID: "delegated-sid", NextRefreshHash: oauthHash("refresh-one"), RefreshExpiresAtMs: 40000}
	_, err = ApplyNonHumanIdentityDelegationMutation(grant, a, nil, redeem)
	require.ErrorIs(t, err, ErrNonHumanIdentityDelegationGrant)
	require.Zero(t, grant.CodeUsedAtMs)
	redeem.CodeHash = m.CodeHash
	issued, err := ApplyNonHumanIdentityDelegationMutation(grant, a, nil, redeem)
	require.NoError(t, err)
	_, err = ApplyNonHumanIdentityDelegationMutation(issued, a, nil, redeem)
	require.ErrorIs(t, err, ErrNonHumanIdentityDelegationGrant)
	refresh := &NonHumanIdentityDelegationRefresh{Hash: redeem.NextRefreshHash, AuthorizationID: grant.ID, ExpiresAtMs: 40000}
	rotate := NonHumanIdentityDelegationMutation{Operation: NonHumanIdentityDelegationRotate, AtMs: 4000, AuthorityFingerprint: a.Fingerprint(), RefreshHash: refresh.Hash, NextRefreshHash: oauthHash("refresh-two"), RefreshExpiresAtMs: 45000}
	rotated, err := ApplyNonHumanIdentityDelegationMutation(issued, a, refresh, rotate)
	require.NoError(t, err)
	refresh.ConsumedAtMs = rotate.AtMs
	revoked, err := ApplyNonHumanIdentityDelegationMutation(rotated, a, refresh, rotate)
	require.ErrorIs(t, err, ErrNonHumanIdentityDelegationGrant)
	require.NotZero(t, revoked.RevokedAtMs)
	_, err = ApplyNonHumanIdentityDelegationMutation(revoked, a, nil, NonHumanIdentityDelegationMutation{Operation: NonHumanIdentityDelegationValidate, AtMs: 5000, AuthorityFingerprint: a.Fingerprint()})
	require.ErrorIs(t, err, ErrNonHumanIdentityDelegationGrant)
}

func TestNonHumanIdentityDelegationAuthorityAndLifetimeRefusals(t *testing.T) {
	cases := []struct {
		name  string
		apply func(*NonHumanIdentityAuthorization, *NonHumanIdentityDelegationAuthority)
	}{
		{"owner inactive", func(_ *NonHumanIdentityAuthorization, a *NonHumanIdentityDelegationAuthority) {
			a.Owner.Status = StatusDeactivated
		}},
		{"owner anonymous", func(_ *NonHumanIdentityAuthorization, a *NonHumanIdentityDelegationAuthority) {
			a.Owner.IsAnonymous = true
		}},
		{"owner merged", func(_ *NonHumanIdentityAuthorization, a *NonHumanIdentityDelegationAuthority) {
			a.Owner.MergedIntoUserID = "other"
		}},
		{"wrong owner", func(_ *NonHumanIdentityAuthorization, a *NonHumanIdentityDelegationAuthority) {
			a.NonHumanIdentity.OwnerUserID = "other"
		}},
		{"non-human identity inactive", func(_ *NonHumanIdentityAuthorization, a *NonHumanIdentityDelegationAuthority) {
			a.NonHumanIdentity.Status = StatusDeactivated
		}},
		{"sid revoked", func(_ *NonHumanIdentityAuthorization, a *NonHumanIdentityDelegationAuthority) {
			a.HumanSession.RevokedAtMs = 2500
		}},
		{"client consent revision", func(_ *NonHumanIdentityAuthorization, a *NonHumanIdentityDelegationAuthority) {
			a.Client.ConsentRevision++
		}},
		{"client disabled", func(_ *NonHumanIdentityAuthorization, a *NonHumanIdentityDelegationAuthority) {
			a.Client.Registration.Disabled = true
		}},
		{"expiry", func(r *NonHumanIdentityAuthorization, _ *NonHumanIdentityDelegationAuthority) {
			r.GrantExpiresAtMs = 3000
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, a, m := nonHumanIdentityDelegationFixture()
			r, err := ApplyNonHumanIdentityDelegationMutation(r, a, nil, m)
			require.NoError(t, err)
			tc.apply(r, &a)
			_, err = ApplyNonHumanIdentityDelegationMutation(r, a, nil, NonHumanIdentityDelegationMutation{Operation: NonHumanIdentityDelegationValidate, AtMs: 3000, AuthorityFingerprint: a.Fingerprint()})
			require.ErrorIs(t, err, ErrNonHumanIdentityDelegationGrant)
		})
	}
}

func TestNonHumanIdentityDelegationAuthorityLost(t *testing.T) {
	before := &User{ID: "human", Kind: UserKindHuman, Status: StatusActive}
	require.False(t, NonHumanIdentityDelegationAuthorityLost(nil, before))
	require.True(t, NonHumanIdentityDelegationAuthorityLost(before, nil))
	next := *before
	next.Name = "New display"
	next.PendingOwnerUserID = "pending"
	require.False(t, NonHumanIdentityDelegationAuthorityLost(before, &next))
	changes := []func(*User){func(u *User) { u.Status = StatusDeactivated }, func(u *User) { u.OwnerUserID = "other" }, func(u *User) { u.Kind = UserKindNonHuman }, func(u *User) { u.IsAnonymous = true }, func(u *User) { u.MergedIntoUserID = "other" }, func(u *User) { u.Email = "x@example.test" }, func(u *User) { u.EmailVerified = true }, func(u *User) { u.IDVVerified = true }, func(u *User) { u.DateOfBirthMs = new(int64(1)) }, func(u *User) { u.Market = "IN" }, func(u *User) { u.Role = RoleAdmin }}
	for _, change := range changes {
		next := *before
		change(&next)
		require.True(t, NonHumanIdentityDelegationAuthorityLost(before, &next))
	}
}

func TestNonHumanIdentityDelegationCloneAndChallengeValidation(t *testing.T) {
	var empty *NonHumanIdentityAuthorization
	require.Nil(t, empty.Clone())
	r, _, _ := nonHumanIdentityDelegationFixture()
	clone := r.Clone()
	clone.Scopes[0] = "changed"
	require.Equal(t, "files:read", r.Scopes[0])
	require.True(t, ValidS256Challenge(strings.Repeat("a", 43)))
	require.False(t, ValidS256Challenge(strings.Repeat("a", 42)))
	require.False(t, ValidS256Challenge(strings.Repeat("a", 42)+"+"))
	clone = r.Clone()
	clone.OwnerID = "prebound"
	require.ErrorIs(t, ValidateNonHumanIdentityAuthorization(clone), ErrInvalidArgument)
}

func TestNonHumanIdentityDelegationGrantExpiryHonorsOriginalHumanPolicy(t *testing.T) {
	auth, _, _ := newAuthSvcWithMailer(t)
	auth.cfg.NonHumanIdentityDelegationConsentSeconds = 86400
	auth.cfg.RefreshExpirySeconds = 86400
	auth.WithLoginGovernance(withSessionTimeouts(60, 3600))
	ctx := withProject("proj-1")
	now := auth.nowMs()
	oauth := &NonHumanIdentityDelegationService{auth: auth}
	owner := &User{ID: "owner", Email: "alice@acme.com"}
	session := &SessionRecord{SID: "human-sid", UserID: owner.ID, CreatedAtMs: now - 10000}
	expiry, err := oauth.grantExpiry(ctx, owner, session)
	require.NoError(t, err)
	require.Equal(t, session.CreatedAtMs+60000, expiry)
	auth.WithLoginGovernance(withSessionTimeouts(0, 30))
	expiry, err = oauth.grantExpiry(ctx, owner, session)
	require.NoError(t, err)
	require.Equal(t, session.CreatedAtMs+30000, expiry)
}

func TestNonHumanIdentityDelegationPolicyLookupFailureIsNotAbsentPolicy(t *testing.T) {
	for _, stage := range []string{"domain", "tenant", "policy"} {
		t.Run(stage, func(t *testing.T) {
			auth, _, _ := newAuthSvcWithMailer(t)
			governance := withSessionTimeouts(60, 3600)
			unavailable := errors.New("offline test governance unavailable")
			switch stage {
			case "domain":
				governance.Domains.(*lpDomainStore).err = unavailable
			case "tenant":
				governance.Tenants.(*lpTenantStore).err = unavailable
			case "policy":
				governance.Policies.(*fakePolicyStore).err = unavailable
			}
			auth.WithLoginGovernance(governance)
			oauth := &NonHumanIdentityDelegationService{auth: auth}
			_, err := oauth.grantExpiry(withProject("proj-1"), &User{Email: "alice@acme.com"}, &SessionRecord{CreatedAtMs: auth.nowMs()})
			require.ErrorIs(t, err, unavailable)
			_, policy := auth.resolveLoginPolicy(withProject("proj-1"), "alice@acme.com")
			require.Nil(t, policy, "ordinary human login retains its documented project default")
		})
	}
}
