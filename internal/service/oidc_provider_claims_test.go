package service

import (
	"context"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The groups claim is what a relying party maps roles from (Grafana's
// role_attribute_path, say): it lists the human's groups by name, sorted,
// and a group lookup that fails fails the token, never shortens the list.
func TestOIDCUserClaims_GroupsAreSortedNamesAndALookupFailureIsAnError(t *testing.T) {
	db := newErrorDB()
	seedGroupAdmin(db.fakeDB)
	db.addUser("user-1", "alice@example.test", "Alice", RoleMember, StatusActive)
	groups := newGroupWithDB(db)
	ctx := context.Background()
	for _, name := range []string{"dashboard-editors", "auditors"} {
		group, err := groups.CreateGroup(ctx, "admin-1", name, "")
		require.NoError(t, err)
		require.NoError(t, groups.AddGroupMember(ctx, "admin-1", group.ID, "user-1"))
	}
	provider := &OIDCProviderService{groups: groups}
	user := &User{ID: "user-1", Email: "alice@example.test", Role: RoleMember, Kind: UserKindHuman}
	authorization := &OIDCAuthorization{Scopes: []string{OIDCScopeOpenID, OIDCScopeGroups, OIDCScopeRoles}}

	claims, err := provider.userClaims(ctx, user, authorization)
	require.NoError(t, err)
	require.Equal(t, []string{"auditors", "dashboard-editors"}, claims.Groups)
	require.Equal(t, RoleMember, claims.Role)
	require.NotNil(t, claims.Tenants)
	require.Nil(t, claims.OIDCEmailClaims, "email was not granted")
	require.Nil(t, claims.OIDCProfileClaims, "profile was not granted")

	db.failGetNode = true
	_, err = provider.userClaims(ctx, user, authorization)
	require.Error(t, err, "a group that cannot be read fails the claims")
}

// A non-human identity's role claim is the role it acts with; the provider
// never reaches one, but the claim reads the same rule every token does.
func TestOIDCUserClaims_RoleIsTheEffectiveRole(t *testing.T) {
	provider := &OIDCProviderService{}
	claims, err := provider.userClaims(context.Background(), &User{ID: "u", Role: RoleAdmin, Kind: UserKindHuman}, &OIDCAuthorization{Scopes: []string{OIDCScopeOpenID, OIDCScopeRoles}})
	require.NoError(t, err)
	require.Equal(t, RoleAdmin, claims.Role)
	require.Nil(t, claims.OIDCGroupsClaims, "groups was not granted")
}

func TestParseOIDCAuthorization(t *testing.T) {
	client := &OIDCClient{ID: "oidc_a", Revision: 3, Scopes: []string{"openid", "email"}, RequirePKCE: true}
	challenge := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	valid := OIDCAuthorizationRequest{ResponseType: "code", Scope: "openid email openid offline_access", CodeChallenge: challenge, CodeChallengeMethod: "S256", State: "s"}
	got, refusal := parseOIDCAuthorization(client, valid)
	require.Nil(t, refusal)
	require.Equal(t, []string{"openid", "email"}, got.Scopes, "duplicates and offline_access drop out")
	require.EqualValues(t, -1, got.MaxAgeSec)
	require.EqualValues(t, 3, got.ClientRevision)

	for want, mutate := range map[string]func(*OIDCAuthorizationRequest){
		"unsupported_response_type": func(r *OIDCAuthorizationRequest) { r.ResponseType = "code id_token" },
		"invalid_scope":             func(r *OIDCAuthorizationRequest) { r.Scope = "openid groups" },
		"login_required":            func(r *OIDCAuthorizationRequest) { r.Prompt = "none" },
		"request_not_supported":     func(r *OIDCAuthorizationRequest) { r.RequestObject = true },
	} {
		req := valid
		mutate(&req)
		_, refusal := parseOIDCAuthorization(client, req)
		require.NotNil(t, refusal, want)
		require.Equal(t, want, refusal.Code)
	}
	for name, mutate := range map[string]func(*OIDCAuthorizationRequest){
		"plain challenge":        func(r *OIDCAuthorizationRequest) { r.CodeChallengeMethod = "plain" },
		"no challenge":           func(r *OIDCAuthorizationRequest) { r.CodeChallenge, r.CodeChallengeMethod = "", "" },
		"method only":            func(r *OIDCAuthorizationRequest) { r.CodeChallenge = "" },
		"malformed challenge":    func(r *OIDCAuthorizationRequest) { r.CodeChallenge = "short" },
		"none with another":      func(r *OIDCAuthorizationRequest) { r.Prompt = "none login" },
		"unknown prompt":         func(r *OIDCAuthorizationRequest) { r.Prompt = "create" },
		"negative max_age":       func(r *OIDCAuthorizationRequest) { r.MaxAge = "-1" },
		"non-numeric max_age":    func(r *OIDCAuthorizationRequest) { r.MaxAge = "soon" },
		"fragment response_mode": func(r *OIDCAuthorizationRequest) { r.ResponseMode = "fragment" },
		"oversized nonce":        func(r *OIDCAuthorizationRequest) { r.Nonce = string(make([]byte, maxOIDCNonceBytes+1)) },
	} {
		req := valid
		mutate(&req)
		_, refusal := parseOIDCAuthorization(client, req)
		require.NotNil(t, refusal, name)
		require.Equal(t, "invalid_request", refusal.Code, name)
	}
	login := valid
	login.Prompt, login.MaxAge = "login consent", "600"
	got, refusal = parseOIDCAuthorization(client, login)
	require.Nil(t, refusal)
	require.Zero(t, got.MaxAgeSec, "prompt=login asks for a sign-in after the request")
	require.True(t, got.ForceConsent)
}

func TestOIDCAuthorizationResponse_AlwaysNamesTheIssuer(t *testing.T) {
	target, err := OIDCAuthorizationResponse("https://app.example.test/cb?keep=1", "https://id.example.test", "st", "", oidcRefusal("access_denied", "no"))
	require.NoError(t, err)
	require.Equal(t, "https://app.example.test/cb?error=access_denied&error_description=no&iss=https%3A%2F%2Fid.example.test&keep=1&state=st", target)
	target, err = OIDCAuthorizationResponse("https://app.example.test/cb", "https://id.example.test", "", "the-code", nil)
	require.NoError(t, err)
	require.Equal(t, "https://app.example.test/cb?code=the-code&iss=https%3A%2F%2Fid.example.test", target)
}

func TestApplyOIDCAuthorizationMutation_ReuseRevokesOnceAndUnknownOperationsFail(t *testing.T) {
	cur := &OIDCAuthorization{ID: "a", Status: OIDCAuthorizationApproved, CodeHash: oidcDigest("c"), CodeExpiresAtMs: 10_000, CodeUsedAtMs: 5_000, Revision: 3}
	next, err := ApplyOIDCAuthorizationMutation(cur, OIDCAuthorizationMutation{Operation: OIDCMutationRedeem, AtMs: 6_000, CodeHash: oidcDigest("c")})
	require.ErrorIs(t, err, ErrOIDCCodeReused)
	require.EqualValues(t, 6_000, next.RevokedAtMs)
	_, err = ApplyOIDCAuthorizationMutation(next, OIDCAuthorizationMutation{Operation: OIDCMutationRedeem, AtMs: 7_000, CodeHash: oidcDigest("c")})
	require.ErrorIs(t, err, ErrOIDCCodeReused)
	_, err = ApplyOIDCAuthorizationMutation(cur, OIDCAuthorizationMutation{Operation: "rewind", AtMs: 1})
	require.ErrorIs(t, err, ErrOIDCGrant)
	_, err = ApplyOIDCAuthorizationMutation(cur, OIDCAuthorizationMutation{Operation: OIDCMutationRedeem, AtMs: 6_000, CodeHash: oidcDigest("other")})
	require.ErrorIs(t, err, ErrOIDCGrant, "another code never revokes this one")
}

func TestOIDCClientSettings_ProjectCeilingBoundsAccessTokens(t *testing.T) {
	s := OIDCClientSettings{Name: "Acme", RedirectURIs: []string{"https://app.example.test/cb"}, Scopes: []string{"openid"}, AccessTokenSeconds: 1800, IDTokenSeconds: 300}
	require.NoError(t, s.Validate(OIDCClientConfidential, 3600))
	require.ErrorIs(t, s.Validate(OIDCClientConfidential, 900), ErrInvalidArgument)
	require.Equal(t, int64(900), withClientDefaults(OIDCClientSettings{}, 900).AccessTokenSeconds)
	require.Equal(t, int64(DefaultOIDCIDTokenSeconds), withClientDefaults(OIDCClientSettings{}, 900).IDTokenSeconds)
}

// A client's name is read by humans on the sign-in page, so it is held to
// the rule every name shown to others is: a bidirectional override, a line
// break or a control character could make one application read as another.
func TestOIDCClientSettings_NameIsNormalizedText(t *testing.T) {
	base := OIDCClientSettings{RedirectURIs: []string{"https://app.example.test/cb"}, Scopes: []string{"openid"}, AccessTokenSeconds: 3600, IDTokenSeconds: 300}
	for name, value := range map[string]string{
		"bidi override":       "Acme \u202epaypal",
		"line separator":      "Acme\u2028Admin",
		"newline":             "Acme\nAdmin",
		"zero-width space":    "Ac\u200bme",
		"surrounding space":   " Acme ",
		"over 200 characters": strings.Repeat("é", 201),
	} {
		s := base
		s.Name = value
		require.ErrorIs(t, s.Validate(OIDCClientConfidential, 3600), ErrInvalidArgument, name)
	}
	s := base
	s.Name = strings.Repeat("é", 200)
	require.NoError(t, s.Validate(OIDCClientConfidential, 3600), "200 characters of two bytes each")
	s.Name = "شركة\u200cأكمي"
	require.NoError(t, s.Validate(OIDCClientConfidential, 3600), "a zero-width non-joiner is part of some scripts")
	require.Equal(t, "Acme", withClientDefaults(OIDCClientSettings{Name: "  Acme \t"}, 3600).Name, "the service trims what the caller typed")
}

func TestValidOIDCAuthorizationID(t *testing.T) {
	for range 100 {
		id := rand.Text()
		require.True(t, validOIDCAuthorizationID(id), "every id the provider mints: %s", id)
	}
	require.True(t, validOIDCAuthorizationID("ABCDEFGHIJKLMNOPQRSTUVWXYZ"))
	require.True(t, validOIDCAuthorizationID("234567ABCDEFGHIJKLMNOPQRST"))
	for _, id := range []string{"", "authz-1", "ABCDEFGHIJKLMNOPQRSTUVWXY", "ABCDEFGHIJKLMNOPQRSTUVWXYZA", "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXY1", "oidc_abcdefghijklmnopqrstu"} {
		require.False(t, validOIDCAuthorizationID(id), id)
	}
}

func TestProjectOIDCProviderConfig_Bounds(t *testing.T) {
	require.NoError(t, ProjectOIDCProviderConfig{}.validate())
	require.NoError(t, ProjectOIDCProviderConfig{Enabled: true, SignInMaxAgeSeconds: 60, MaxAccessTokenSeconds: 86400}.validate())
	require.ErrorIs(t, ProjectOIDCProviderConfig{SignInMaxAgeSeconds: 59}.validate(), ErrInvalidArgument)
	require.ErrorIs(t, ProjectOIDCProviderConfig{SignInMaxAgeSeconds: 3601}.validate(), ErrInvalidArgument)
	require.ErrorIs(t, ProjectOIDCProviderConfig{MaxAccessTokenSeconds: 59}.validate(), ErrInvalidArgument)
	require.ErrorIs(t, ProjectOIDCProviderConfig{MaxAccessTokenSeconds: 86401}.validate(), ErrInvalidArgument)
	_, err := ParseProjectConfig(`{"oidc_provider":{"enabled":true,"sign_in_max_age_seconds":5}}`)
	require.ErrorIs(t, err, ErrInvalidArgument, "the project parser holds the section to its bounds")
}
