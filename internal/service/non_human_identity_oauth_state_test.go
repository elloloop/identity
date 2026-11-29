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

func nonHumanIdentityOAuthFixture() (*NonHumanIdentityAuthorization, NonHumanIdentityOAuthAuthority, NonHumanIdentityOAuthMutation) {
	r := &NonHumanIdentityAuthorization{ID: "request", ClientID: "client", ClientRevision: 1, RedirectURI: "http://127.0.0.1:3123/callback", Resource: "https://files.example.test", Scopes: []string{"files:read"}, Challenge: strings.Repeat("a", 43), CreatedAtMs: 1000, ExpiresAtMs: 20000, Revision: 1, Decision: NonHumanIdentityAuthorizationPending}
	a := NonHumanIdentityOAuthAuthority{Owner: &User{ID: "human", Kind: UserKindHuman, Status: StatusActive}, NonHumanIdentity: &User{ID: "agent", Kind: UserKindNonHuman, Status: StatusActive, OwnerUserID: "human"}, HumanSession: &SessionRecord{SID: "human-sid", UserID: "human"}, Client: &OAuthClient{ID: "client", Kind: OAuthClientNativePublic, Revision: 1, Registration: OAuthClientRegistration{Name: "Example client", RedirectURIs: []string{r.RedirectURI}, Resources: []OAuthResourceBounds{{Resource: r.Resource, Scopes: r.Scopes}}, GrantTypes: []string{OAuthGrantAuthorizationCode, OAuthGrantRefreshToken}}}}
	m := NonHumanIdentityOAuthMutation{Operation: NonHumanIdentityOAuthApprove, AtMs: 2000, ExpectedRevision: 1, OwnerID: "human", NonHumanIdentityID: "agent", HumanSID: "human-sid", GrantExpiresAtMs: 50000, CodeHash: oauthHash("code"), CodeExpiresAtMs: 10000, AuthorityFingerprint: a.Fingerprint()}
	return r, a, m
}

func TestNonHumanIdentityOAuthConsentTerminalAndSnapshotBound(t *testing.T) {
	r, a, m := nonHumanIdentityOAuthFixture()
	require.NoError(t, ValidateNonHumanIdentityAuthorization(r))
	approved, err := ApplyNonHumanIdentityOAuthMutation(r, a, nil, m)
	require.NoError(t, err)
	require.Equal(t, NonHumanIdentityAuthorizationApproved, approved.Decision)
	require.Equal(t, int64(2), approved.Revision)
	require.Equal(t, NonHumanIdentityAuthorizationPending, r.Decision)
	_, err = ApplyNonHumanIdentityOAuthMutation(approved, a, nil, m)
	require.ErrorIs(t, err, ErrNonHumanIdentityOAuthRevision)
	a.Owner.Email = "changed@example.test"
	_, err = ApplyNonHumanIdentityOAuthMutation(r, a, nil, m)
	require.ErrorIs(t, err, ErrPermissionDenied)
	m.Operation = NonHumanIdentityOAuthDeny
	m.AuthorityFingerprint = a.Fingerprint()
	denied, err := ApplyNonHumanIdentityOAuthMutation(r, a, nil, m)
	require.NoError(t, err)
	m.Operation = NonHumanIdentityOAuthApprove
	_, err = ApplyNonHumanIdentityOAuthMutation(denied, a, nil, m)
	require.ErrorIs(t, err, ErrNonHumanIdentityOAuthRevision)
}

func TestNonHumanIdentityOAuthCodeWrongProofDoesNotConsumeAndReplayRevokes(t *testing.T) {
	r, a, m := nonHumanIdentityOAuthFixture()
	grant, err := ApplyNonHumanIdentityOAuthMutation(r, a, nil, m)
	require.NoError(t, err)
	redeem := NonHumanIdentityOAuthMutation{Operation: NonHumanIdentityOAuthRedeem, AtMs: 3000, AuthorityFingerprint: a.Fingerprint(), CodeHash: oauthHash("wrong"), SessionID: "delegated-sid", NextRefreshHash: oauthHash("refresh-one"), RefreshExpiresAtMs: 40000}
	_, err = ApplyNonHumanIdentityOAuthMutation(grant, a, nil, redeem)
	require.ErrorIs(t, err, ErrNonHumanIdentityOAuthGrant)
	require.Zero(t, grant.CodeUsedAtMs)
	redeem.CodeHash = m.CodeHash
	issued, err := ApplyNonHumanIdentityOAuthMutation(grant, a, nil, redeem)
	require.NoError(t, err)
	_, err = ApplyNonHumanIdentityOAuthMutation(issued, a, nil, redeem)
	require.ErrorIs(t, err, ErrNonHumanIdentityOAuthGrant)
	refresh := &NonHumanIdentityOAuthRefresh{Hash: redeem.NextRefreshHash, AuthorizationID: grant.ID, ExpiresAtMs: 40000}
	rotate := NonHumanIdentityOAuthMutation{Operation: NonHumanIdentityOAuthRotate, AtMs: 4000, AuthorityFingerprint: a.Fingerprint(), RefreshHash: refresh.Hash, NextRefreshHash: oauthHash("refresh-two"), RefreshExpiresAtMs: 45000}
	rotated, err := ApplyNonHumanIdentityOAuthMutation(issued, a, refresh, rotate)
	require.NoError(t, err)
	refresh.ConsumedAtMs = rotate.AtMs
	revoked, err := ApplyNonHumanIdentityOAuthMutation(rotated, a, refresh, rotate)
	require.ErrorIs(t, err, ErrNonHumanIdentityOAuthGrant)
	require.NotZero(t, revoked.RevokedAtMs)
	_, err = ApplyNonHumanIdentityOAuthMutation(revoked, a, nil, NonHumanIdentityOAuthMutation{Operation: NonHumanIdentityOAuthValidate, AtMs: 5000, AuthorityFingerprint: a.Fingerprint()})
	require.ErrorIs(t, err, ErrNonHumanIdentityOAuthGrant)
}

func TestNonHumanIdentityOAuthAuthorityAndLifetimeRefusals(t *testing.T) {
	cases := []struct {
		name  string
		apply func(*NonHumanIdentityAuthorization, *NonHumanIdentityOAuthAuthority)
	}{
		{"owner inactive", func(_ *NonHumanIdentityAuthorization, a *NonHumanIdentityOAuthAuthority) { a.Owner.Status = StatusDeactivated }},
		{"owner anonymous", func(_ *NonHumanIdentityAuthorization, a *NonHumanIdentityOAuthAuthority) { a.Owner.IsAnonymous = true }},
		{"owner merged", func(_ *NonHumanIdentityAuthorization, a *NonHumanIdentityOAuthAuthority) { a.Owner.MergedIntoUserID = "other" }},
		{"wrong owner", func(_ *NonHumanIdentityAuthorization, a *NonHumanIdentityOAuthAuthority) { a.NonHumanIdentity.OwnerUserID = "other" }},
		{"non-human identity inactive", func(_ *NonHumanIdentityAuthorization, a *NonHumanIdentityOAuthAuthority) { a.NonHumanIdentity.Status = StatusDeactivated }},
		{"sid revoked", func(_ *NonHumanIdentityAuthorization, a *NonHumanIdentityOAuthAuthority) { a.HumanSession.RevokedAtMs = 2500 }},
		{"client revision", func(_ *NonHumanIdentityAuthorization, a *NonHumanIdentityOAuthAuthority) { a.Client.Revision++ }},
		{"client disabled", func(_ *NonHumanIdentityAuthorization, a *NonHumanIdentityOAuthAuthority) { a.Client.Registration.Disabled = true }},
		{"expiry", func(r *NonHumanIdentityAuthorization, _ *NonHumanIdentityOAuthAuthority) { r.GrantExpiresAtMs = 3000 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, a, m := nonHumanIdentityOAuthFixture()
			r, err := ApplyNonHumanIdentityOAuthMutation(r, a, nil, m)
			require.NoError(t, err)
			tc.apply(r, &a)
			_, err = ApplyNonHumanIdentityOAuthMutation(r, a, nil, NonHumanIdentityOAuthMutation{Operation: NonHumanIdentityOAuthValidate, AtMs: 3000, AuthorityFingerprint: a.Fingerprint()})
			require.ErrorIs(t, err, ErrNonHumanIdentityOAuthGrant)
		})
	}
}

func TestNonHumanIdentityOAuthAuthorityLost(t *testing.T) {
	before := &User{ID: "person", Kind: UserKindHuman, Status: StatusActive}
	require.False(t, NonHumanIdentityOAuthAuthorityLost(nil, before))
	require.True(t, NonHumanIdentityOAuthAuthorityLost(before, nil))
	next := *before
	next.Name = "New display"
	next.PendingOwnerUserID = "pending"
	require.False(t, NonHumanIdentityOAuthAuthorityLost(before, &next))
	changes := []func(*User){func(u *User) { u.Status = StatusDeactivated }, func(u *User) { u.OwnerUserID = "other" }, func(u *User) { u.Kind = UserKindNonHuman }, func(u *User) { u.IsAnonymous = true }, func(u *User) { u.MergedIntoUserID = "other" }, func(u *User) { u.Email = "x@example.test" }, func(u *User) { u.EmailVerified = true }, func(u *User) { u.IDVVerified = true }, func(u *User) { u.DateOfBirthMs = new(int64(1)) }, func(u *User) { u.Market = "IN" }, func(u *User) { u.Role = RoleAdmin }}
	for _, change := range changes {
		next := *before
		change(&next)
		require.True(t, NonHumanIdentityOAuthAuthorityLost(before, &next))
	}
}

func TestNonHumanIdentityOAuthCloneAndChallengeValidation(t *testing.T) {
	var empty *NonHumanIdentityAuthorization
	require.Nil(t, empty.Clone())
	r, _, _ := nonHumanIdentityOAuthFixture()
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

func TestNonHumanIdentityOAuthGrantExpiryHonorsOriginalHumanPolicy(t *testing.T) {
	auth, _, _ := newAuthSvcWithMailer(t)
	auth.cfg.NonHumanIdentityOAuthConsentSeconds = 86400
	auth.cfg.RefreshExpirySeconds = 86400
	auth.WithLoginGovernance(withSessionTimeouts(60, 3600))
	ctx := withProject("proj-1")
	now := auth.nowMs()
	oauth := &NonHumanIdentityOAuthService{auth: auth}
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

func TestNonHumanIdentityOAuthPolicyLookupFailureIsNotAbsentPolicy(t *testing.T) {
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
			oauth := &NonHumanIdentityOAuthService{auth: auth}
			_, err := oauth.grantExpiry(withProject("proj-1"), &User{Email: "alice@acme.com"}, &SessionRecord{CreatedAtMs: auth.nowMs()})
			require.ErrorIs(t, err, unavailable)
			_, policy := auth.resolveLoginPolicy(withProject("proj-1"), "alice@acme.com")
			require.Nil(t, policy, "ordinary human login retains its documented project default")
		})
	}
}
