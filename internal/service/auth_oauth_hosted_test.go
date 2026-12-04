package service

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/oauth"
	"github.com/elloloop/identity/pkg/passkeys"
)

// stateTokenFromAuthURL pulls the `state` query parameter (the signed
// hosted state token) out of the authorization URL the stub authorizer
// produced.
func stateTokenFromAuthURL(t *testing.T, authURL string) string {
	t.Helper()
	u, err := url.Parse(authURL)
	require.NoError(t, err)
	st := u.Query().Get("state")
	require.NotEmpty(t, st, "auth URL carried no state token")
	return st
}

func TestHostedOAuth_BeginCompleteRedeem(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestAuthService(t, repo)
	ctx := withProject("proj-1")

	begin, err := svc.BeginHostedOAuth(ctx, "google",
		"https://identity.test/oauth/callback/google", "https://app.test/finish", "csrf-123", "", "")
	require.NoError(t, err)
	require.NotEmpty(t, begin.AuthorizationURL)
	stateToken := stateTokenFromAuthURL(t, begin.AuthorizationURL)

	cb, err := svc.CompleteHostedOAuth(ctx, "google",
		fakeOAuthCode("hosted@example.com", "Hosted", "", "google"),
		stateToken, "", "1.2.3.4", "test-non-human-identity", []string{"csrf-123"})
	require.NoError(t, err)
	assert.Equal(t, "https://app.test/finish", cb.ReturnTo)
	require.NotEmpty(t, cb.Code)
	assert.False(t, PKCEBoundOAuthCode(cb.Code), "a code minted without a challenge must not look bound")

	redeemed, err := svc.RedeemOAuthCode(ctx, cb.Code, "", "1.2.3.4", "test-non-human-identity")
	require.NoError(t, err)
	require.NotNil(t, redeemed.User)
	assert.Equal(t, "hosted@example.com", redeemed.User.Email)
	assert.NotEmpty(t, redeemed.AccessToken)
	assert.NotEmpty(t, redeemed.RefreshToken)

	// Single-use: a replay is rejected.
	_, err = svc.RedeemOAuthCode(ctx, cb.Code, "", "1.2.3.4", "test-non-human-identity")
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrOAuthCodeInvalid))
}

// The RFC 7636 appendix B pair.
const (
	testAppCodeVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	testAppCodeChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

// completeHostedSignIn runs Begin and Complete for one sign-in whose app
// sent appCodeChallenge, and returns the one-time code.
func completeHostedSignIn(t *testing.T, svc *AuthService, appCodeChallenge string) string {
	t.Helper()
	ctx := withProject("proj-1")
	begin, err := svc.BeginHostedOAuth(ctx, "google",
		"https://identity.test/oauth/callback/google", "https://identity.test/auth/code?state=app-state", "csrf-123", appCodeChallenge, "")
	require.NoError(t, err)
	cb, err := svc.CompleteHostedOAuth(ctx, "google",
		fakeOAuthCode("bound@example.com", "Bound", "", "google"),
		stateTokenFromAuthURL(t, begin.AuthorizationURL), "", "1.2.3.4", "test-non-human-identity", []string{"csrf-123"})
	require.NoError(t, err)
	return cb.Code
}

// A code minted for a sign-in whose app sent a code_challenge redeems only
// with that challenge's verifier. A missing or wrong verifier spends nothing,
// so the app that holds the verifier still signs in.
func TestHostedOAuth_CodeBoundToTheAppsChallenge(t *testing.T) {
	svc := newTestAuthService(t, newFakeRepo())
	ctx := withProject("proj-1")
	code := completeHostedSignIn(t, svc, testAppCodeChallenge)
	assert.True(t, PKCEBoundOAuthCode(code), "a code minted with a challenge must look bound, got %q", code)

	for _, verifier := range []string{"", strings.Repeat("a", 43)} {
		_, err := svc.RedeemOAuthCode(ctx, code, verifier, "1.2.3.4", "test-non-human-identity")
		assert.True(t, errors.Is(err, ErrOAuthCodeInvalid), "verifier %q: got %v", verifier, err)
	}

	redeemed, err := svc.RedeemOAuthCode(ctx, code, testAppCodeVerifier, "1.2.3.4", "test-non-human-identity")
	require.NoError(t, err)
	assert.Equal(t, "bound@example.com", redeemed.User.Email)
	assert.NotEmpty(t, redeemed.AccessToken)

	_, err = svc.RedeemOAuthCode(ctx, code, testAppCodeVerifier, "1.2.3.4", "test-non-human-identity")
	assert.True(t, errors.Is(err, ErrOAuthCodeInvalid), "a replay with the right verifier: got %v", err)
}

// A verifier sent for a code bound to no challenge is refused (RFC 9700's
// downgrade check), and the code still redeems the way it was minted.
func TestHostedOAuth_UnboundCodeRefusesAVerifier(t *testing.T) {
	svc := newTestAuthService(t, newFakeRepo())
	ctx := withProject("proj-1")
	code := completeHostedSignIn(t, svc, "")

	_, err := svc.RedeemOAuthCode(ctx, code, testAppCodeVerifier, "1.2.3.4", "test-non-human-identity")
	assert.True(t, errors.Is(err, ErrOAuthCodeInvalid), "got %v", err)
	_, err = svc.RedeemOAuthCode(ctx, code, "", "1.2.3.4", "test-non-human-identity")
	require.NoError(t, err)
}

func TestRedeemOAuthCode_MalformedVerifier(t *testing.T) {
	svc := newTestAuthService(t, newFakeRepo())
	ctx := withProject("proj-1")
	code := completeHostedSignIn(t, svc, testAppCodeChallenge)
	for _, verifier := range []string{strings.Repeat("a", 42), strings.Repeat("a", 129), testAppCodeVerifier[:42] + "+"} {
		_, err := svc.RedeemOAuthCode(ctx, code, verifier, "1.2.3.4", "test-non-human-identity")
		assert.True(t, errors.Is(err, ErrInvalidArgument), "verifier %q: got %v", verifier, err)
	}
	_, err := svc.RedeemOAuthCode(ctx, code, testAppCodeVerifier, "1.2.3.4", "test-non-human-identity")
	require.NoError(t, err, "a malformed verifier must not spend the code")
}

func TestHostedOAuth_Begin_RejectsAMalformedChallenge(t *testing.T) {
	svc := newTestAuthService(t, newFakeRepo())
	for _, challenge := range []string{testAppCodeVerifier[:42], testAppCodeChallenge + "A", strings.Repeat("a", 42) + "="} {
		_, err := svc.BeginHostedOAuth(withProject("proj-1"), "google",
			"https://identity.test/cb", "https://app.test/", "csrf-123", challenge, "")
		assert.True(t, errors.Is(err, ErrInvalidArgument), "challenge %q: got %v", challenge, err)
	}
}

func TestPKCEBoundOAuthCode(t *testing.T) {
	random := strings.Repeat("0123456789abcdef", 4)
	for _, tc := range []struct {
		code string
		want bool
	}{
		{"pkce_" + random, true},
		{random, false},
		{"pkce_" + random[:63], false},
		{"pkce_" + random + "0", false},
		{"pkce_" + strings.ToUpper(random), false},
		{"PKCE_" + random, false},
		{"pkce_" + random[:63] + "g", false},
		{"", false},
	} {
		assert.Equal(t, tc.want, PKCEBoundOAuthCode(tc.code), "code %q", tc.code)
	}
}

func TestHostedOAuth_Begin_InputErrors(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestAuthService(t, repo)
	ctx := withProject("proj-1")

	_, err := svc.BeginHostedOAuth(ctx, "", "https://identity.test/cb", "https://app.test/", "csrf-123", "", "")
	assert.True(t, errors.Is(err, ErrInvalidArgument))

	_, err = svc.BeginHostedOAuth(ctx, "google", "", "https://app.test/", "csrf-123", "", "")
	assert.True(t, errors.Is(err, ErrInvalidArgument))

	_, err = svc.BeginHostedOAuth(ctx, "google", "https://identity.test/cb", "", "csrf-123", "", "")
	assert.True(t, errors.Is(err, ErrInvalidArgument))

	_, err = svc.BeginHostedOAuth(ctx, "google", "https://identity.test/cb", "https://app.test/", "", "", "")
	assert.True(t, errors.Is(err, ErrInvalidArgument))

	_, err = svc.BeginHostedOAuth(ctx, "unknown", "https://identity.test/cb", "https://app.test/", "csrf-123", "", "")
	assert.True(t, errors.Is(err, ErrInvalidArgument))
}

// BeginHostedOAuth requires a resolved project scope: the signed state token
// binds the flow to a project, so an unscoped request cannot start one.
func TestHostedOAuth_Begin_MissingScopeRejected(t *testing.T) {
	svc := newTestAuthService(t, newFakeRepo())

	_, err := svc.BeginHostedOAuth(context.Background(), "google",
		"https://identity.test/cb", "https://app.test/", "csrf-123", "", "")
	assert.True(t, errors.Is(err, ErrUnauthenticated))
}

func TestHostedOAuth_Begin_DisabledNoRegistry(t *testing.T) {
	svc := newTestAuthServiceNoOAuth(t, newFakeRepo())
	_, err := svc.BeginHostedOAuth(withProject("proj-1"), "google",
		"https://identity.test/cb", "https://app.test/", "csrf-123", "", "")
	assert.True(t, errors.Is(err, ErrOAuthDisabled))
}

func TestHostedOAuth_Complete_TamperedStateRejected(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestAuthService(t, repo)
	ctx := withProject("proj-1")

	begin, err := svc.BeginHostedOAuth(ctx, "google",
		"https://identity.test/oauth/callback/google", "https://app.test/finish", "csrf-123", "", "")
	require.NoError(t, err)
	stateToken := stateTokenFromAuthURL(t, begin.AuthorizationURL)

	// Flip the penultimate signature character to a guaranteed-different value —
	// verification must fail. (Overwriting the tail with a fixed literal was a
	// no-op when the token already ended in it; the penultimate base64url char
	// is always significant, unlike the final one which can carry padding bits.)
	tb := []byte(stateToken)
	i := len(tb) - 2
	if tb[i] == 'A' {
		tb[i] = 'B'
	} else {
		tb[i] = 'A'
	}
	tampered := string(tb)
	_, err = svc.CompleteHostedOAuth(ctx, "google",
		fakeOAuthCode("hosted@example.com", "Hosted", "", "google"),
		tampered, "", "", "", []string{"csrf-123"})
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrUnauthenticated))
}

func TestHostedOAuth_Complete_CSRFMismatchRejected(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestAuthService(t, repo)
	ctx := withProject("proj-1")

	begin, err := svc.BeginHostedOAuth(ctx, "google",
		"https://identity.test/oauth/callback/google", "https://app.test/finish", "csrf-123", "", "")
	require.NoError(t, err)
	stateToken := stateTokenFromAuthURL(t, begin.AuthorizationURL)

	_, err = svc.CompleteHostedOAuth(ctx, "google",
		fakeOAuthCode("hosted@example.com", "Hosted", "", "google"),
		stateToken, "", "", "", []string{"wrong-csrf-token"})
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrUnauthenticated))
}

func TestHostedOAuth_Complete_ProviderMismatchRejected(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestAuthService(t, repo)
	ctx := withProject("proj-1")

	begin, err := svc.BeginHostedOAuth(ctx, "google",
		"https://identity.test/oauth/callback/google", "https://app.test/finish", "csrf-123", "", "")
	require.NoError(t, err)
	stateToken := stateTokenFromAuthURL(t, begin.AuthorizationURL)

	// The token was minted for google but the callback path says github.
	_, err = svc.CompleteHostedOAuth(ctx, "github",
		fakeOAuthCode("hosted@example.com", "Hosted", "", "google"),
		stateToken, "", "", "", []string{"csrf-123"})
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrUnauthenticated))
}

// A project key prefixes the OAuth state and survives the round trip —
// including a key that itself contains the separator character.
func TestHostedOAuth_WithProjectKeyPrefix(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestAuthService(t, repo)
	ctx := withProject("proj-1")

	begin, err := svc.BeginHostedOAuth(ctx, "google",
		"https://identity.test/oauth/callback/google", "https://app.test/finish", "csrf-123", "", "proj:with:colon")
	require.NoError(t, err)

	stateToken := stateTokenFromAuthURL(t, begin.AuthorizationURL)
	require.True(t, strings.HasPrefix(stateToken, "proj:with:colon:"), "state %q must carry the project-key prefix", stateToken)

	cb, err := svc.CompleteHostedOAuth(ctx, "google",
		fakeOAuthCode("hosted@example.com", "Hosted", "", "google"),
		stateToken, "", "1.2.3.4", "test-non-human-identity", []string{"csrf-123"})
	require.NoError(t, err)
	require.NotEmpty(t, cb.Code)
}

// A state token minted for one project cannot complete a login in another:
// the signed project_id claim must match the callback request's scope.
func TestHostedOAuth_Complete_ProjectMismatchRejected(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestAuthService(t, repo)

	begin, err := svc.BeginHostedOAuth(withProject("proj-1"), "google",
		"https://identity.test/oauth/callback/google", "https://app.test/finish", "csrf-123", "", "proj-1")
	require.NoError(t, err)
	stateToken := stateTokenFromAuthURL(t, begin.AuthorizationURL)

	_, err = svc.CompleteHostedOAuth(withProject("proj-2"), "google",
		fakeOAuthCode("hosted@example.com", "Hosted", "", "google"),
		stateToken, "", "1.2.3.4", "test-non-human-identity", []string{"csrf-123"})
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrUnauthenticated))
	assert.Contains(t, err.Error(), "project mismatch")
}

// hubService builds a service whose default project is "default" so every
// other project id is genuinely non-default (unlike testConfig, whose empty
// DefaultProjectID makes every request resolve as the default project), with
// the env registry as the hub's providers.
func hubService(t *testing.T, repo *fakeRepo) *AuthService {
	t.Helper()
	return hubServiceWith(t, repo, defaultTestOAuthRegistry())
}

// hubServiceWith is hubService with registry as the hub's providers.
func hubServiceWith(t *testing.T, repo *fakeRepo, registry *oauth.Registry) *AuthService {
	t.Helper()
	cfg := testConfig()
	cfg.DefaultProjectID = "default"
	passkeysSvc, _ := passkeys.NewWebAuthnService(passkeys.Config{
		RPID: cfg.PasskeyRPID, RPName: cfg.PasskeyRPName, Origin: cfg.PasskeyOrigin,
	})
	return NewAuthServiceWithOAuth(
		repo, cfg, testKeyRing(t), passkeysSvc,
		audit.NewLogger(nil, "test", nil),
		testTotpKey(), testTotpRecoveryPepper(), email.NewLogOnly(zap.NewNop()), nil, zap.NewNop(),
		registry,
	)
}

// withHostProviders is a request for projectID, open to sign-ups, whose
// operator gave it the host's providers named: each one's source is
// host_default, with no client of the project's own.
func withHostProviders(projectID string, providers ...string) context.Context {
	return WithProjectScope(context.Background(), &ProjectScope{
		ProjectID: projectID,
		Access:    ProjectAccessConfig{Mode: AccessModeOpen},
		OAuth:     hostProviderConfig(providers...),
	})
}

// hostProviderConfig is the oauth section of a project whose source for each
// provider named is host_default.
func hostProviderConfig(providers ...string) ProjectOAuthConfig {
	var cfg ProjectOAuthConfig
	for _, provider := range providers {
		switch provider {
		case oauthProviderGoogle:
			cfg.Google = &ProjectOAuthGoogle{Source: IntegrationSourceHostDefault}
		case oauthProviderMicrosoft:
			cfg.Microsoft = &ProjectOAuthMicrosoft{Source: IntegrationSourceHostDefault}
		case oauthProviderGitHub:
			cfg.GitHub = &ProjectOAuthGitHub{Source: IntegrationSourceHostDefault}
		case oauthProviderApple:
			cfg.Apple = &ProjectOAuthApple{Source: IntegrationSourceHostDefault}
		case oauthProviderOIDC:
			cfg.OIDC = &ProjectOAuthOIDC{Source: IntegrationSourceHostDefault}
		}
	}
	return cfg
}

// The central-hub regression: a NON-DEFAULT project with no providers of its
// own completes the whole hosted flow — begin, callback, redeem — by using
// the host's provider when its source for it is host_default.
func TestHostedOAuth_HostDefault_NonDefaultProjectFullFlow(t *testing.T) {
	repo := newFakeRepo()
	svc := hubService(t, repo)
	ctx := withHostProviders("proj-hub", oauthProviderGoogle)

	begin, err := svc.BeginHostedOAuth(ctx, "google",
		"https://hub.test/oauth/callback/google", "https://app.test/finish", "csrf-123", "", "pk_hub")
	require.NoError(t, err, "begin must borrow the hub provider for a zero-config project")
	stateToken := stateTokenFromAuthURL(t, begin.AuthorizationURL)
	require.True(t, strings.HasPrefix(stateToken, "pk_hub:"))

	cb, err := svc.CompleteHostedOAuth(ctx, "google",
		fakeOAuthCode("hub-user@example.com", "Hub User", "", "google"),
		stateToken, "", "1.2.3.4", "test-non-human-identity", []string{"csrf-123"})
	require.NoError(t, err, "callback must borrow the hub provider for a zero-config project")
	require.NotEmpty(t, cb.Code)

	login, err := svc.RedeemOAuthCode(ctx, cb.Code, "", "1.2.3.4", "test-non-human-identity")
	require.NoError(t, err, "redeem must not report OAuth disabled for a hub-shared project")
	assert.Equal(t, "hub-user@example.com", login.User.Email)
}

// Without the operator's assignment the strict ADR-0010 isolation holds: a
// non-default project that has not been given the host's provider cannot use
// the hosted flow, whether it states nothing or says none.
func TestHostedOAuth_NoHostDefault_NonDefaultProjectDisabled(t *testing.T) {
	repo := newFakeRepo()
	svc := hubService(t, repo)
	chosenNone := WithProjectScope(context.Background(), &ProjectScope{
		ProjectID: "proj-hub",
		Access:    ProjectAccessConfig{Mode: AccessModeOpen},
		OAuth:     ProjectOAuthConfig{Google: &ProjectOAuthGoogle{Source: IntegrationSourceNone}},
	})

	for name, ctx := range map[string]context.Context{"no opt-in": withProject("proj-hub"), "source none": chosenNone} {
		_, err := svc.BeginHostedOAuth(ctx, "google",
			"https://hub.test/oauth/callback/google", "https://app.test/finish", "csrf-123", "", "pk_hub")
		assert.True(t, errors.Is(err, ErrOAuthDisabled), name)
	}
}

func TestRedeemOAuthCode_DisabledNoRegistry(t *testing.T) {
	svc := newTestAuthServiceNoOAuth(t, newFakeRepo())
	_, err := svc.RedeemOAuthCode(context.Background(), "any-code", "", "", "")
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrOAuthDisabled))
}

func TestRedeemOAuthCode_UnknownCode(t *testing.T) {
	svc := newTestAuthService(t, newFakeRepo())
	_, err := svc.RedeemOAuthCode(context.Background(), "nonexistent", "", "", "")
	assert.True(t, errors.Is(err, ErrOAuthCodeInvalid))
}

func TestRedeemOAuthCode_EmptyCode(t *testing.T) {
	svc := newTestAuthService(t, newFakeRepo())
	_, err := svc.RedeemOAuthCode(context.Background(), "", "", "", "")
	assert.True(t, errors.Is(err, ErrOAuthCodeInvalid))
}

// A sign-in refused after the state token verified names the refusal for the
// app at the verified return_to; a refusal over an account the provider did
// not prove reads like any failed exchange.
func TestHostedOAuth_Complete_RefusalCarriesErrorCode(t *testing.T) {
	for _, tc := range []struct {
		name  string
		seed  func(t *testing.T, repo *fakeRepo)
		code  string
		want  string
		cause error
	}{
		{
			name: "unverified address",
			seed: func(t *testing.T, repo *fakeRepo) {
				t.Helper()
				user := seedUser(repo, "unproven@example.com", "", StatusActive)
				require.NoError(t, repo.CreateOAuthIdentity(context.Background(), &OAuthIdentity{
					UserID: user.ID, Provider: "google", ProviderUserID: "sub-linker@example.com", CreatedAt: 1,
				}))
			},
			code:  fakeOAuthCode("linker@example.com", "Linker", "", "google"),
			want:  HostedOAuthErrorEmailNotVerified,
			cause: ErrEmailVerificationRequired,
		},
		{
			name: "deactivated account",
			seed: func(_ *testing.T, repo *fakeRepo) {
				seedUser(repo, "gone@example.com", "", StatusDeactivated).EmailVerified = true
			},
			code:  fakeOAuthCode("gone@example.com", "Gone", "", "google"),
			want:  HostedOAuthErrorAccountDisabled,
			cause: ErrAccountNotActive,
		},
		{
			name: "locked account",
			seed: func(_ *testing.T, repo *fakeRepo) {
				u := seedUser(repo, "locked@example.com", "", StatusActive)
				u.EmailVerified = true
				u.LockedUntil = time.Now().Add(time.Hour).UnixMilli()
			},
			code:  fakeOAuthCode("locked@example.com", "Locked", "", "google"),
			want:  HostedOAuthErrorAccountLocked,
			cause: ErrAccountLocked,
		},
		{
			name:  "provider did not verify its address",
			code:  "unverified|someone@example.com",
			want:  HostedOAuthErrorAccessDenied,
			cause: ErrUnauthenticated,
		},
		{
			name:  "failed exchange",
			code:  "err|bad-code",
			want:  HostedOAuthErrorAccessDenied,
			cause: ErrUnauthenticated,
		},
		{
			name: "another account the provider address does not prove",
			seed: func(_ *testing.T, repo *fakeRepo) {
				u := seedUser(repo, "owner@example.com", "", StatusDeactivated)
				u.EmailVerified = false
			},
			code:  fakeOAuthCode("owner+tag@example.com", "Tagged", "", "google"),
			want:  HostedOAuthErrorAccessDenied,
			cause: ErrUnauthenticated,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := newFakeRepo()
			svc := newTestAuthService(t, repo)
			svc.cfg.AuthRequireVerifiedEmail = true
			if tc.seed != nil {
				tc.seed(t, repo)
			}
			ctx := withProject("proj-1")

			begin, err := svc.BeginHostedOAuth(ctx, "google",
				"https://identity.test/oauth/callback/google", "https://app.test/finish", "csrf-123", "", "")
			require.NoError(t, err)

			_, err = svc.CompleteHostedOAuth(ctx, "google", tc.code,
				stateTokenFromAuthURL(t, begin.AuthorizationURL), "", "1.2.3.4", "test-non-human-identity", []string{"csrf-123"})
			var refusal *HostedOAuthRefusalError
			require.ErrorAs(t, err, &refusal)
			assert.Equal(t, tc.want, refusal.Code)
			assert.Equal(t, "https://app.test/finish", refusal.ReturnTo)
			assert.Equal(t, "csrf-123", refusal.CSRFToken)
			assert.ErrorIs(t, err, tc.cause)
		})
	}
}

// A failure before the state token verified has no trusted return_to, so it
// is never a refusal the callback could redirect with.
func TestHostedOAuth_Complete_UnverifiedStateIsNoRefusal(t *testing.T) {
	svc := newTestAuthService(t, newFakeRepo())
	_, err := svc.CompleteHostedOAuth(withProject("proj-1"), "google",
		fakeOAuthCode("hosted@example.com", "Hosted", "", "google"),
		"not-a-state-token", "", "", "", []string{"csrf-123"})
	var refusal *HostedOAuthRefusalError
	assert.False(t, errors.As(err, &refusal))
	assert.ErrorIs(t, err, ErrUnauthenticated)
}

func TestHostedOAuthErrorCode_UnexpectedFailureIsServerError(t *testing.T) {
	assert.Equal(t, HostedOAuthErrorServer, hostedOAuthErrorCode(errors.New("database unavailable")))
	assert.Equal(t, HostedOAuthErrorUnavailable, hostedOAuthErrorCode(ErrOAuthDisabled))
	assert.Equal(t, HostedOAuthErrorUnavailable, hostedOAuthErrorCode(fmt.Errorf("%w: sweep", ErrUnavailable)))
	assert.Equal(t, HostedOAuthErrorUnavailable, hostedOAuthErrorCode(ErrAssuranceUnavailable))
}

func TestHostedOAuth_ProviderMismatchLogOmitsProviderInput(t *testing.T) {
	svc := newTestAuthService(t, newFakeRepo())
	ctx := withProject("proj-1")
	begin, err := svc.BeginHostedOAuth(ctx, "google",
		"https://identity.test/oauth/callback/google", "https://app.test/finish", "csrf-123", "", "")
	require.NoError(t, err)
	core, logs := observer.New(zap.InfoLevel)
	svc.logger = zap.New(core)
	_, err = svc.CancelHostedOAuth(ctx, "other\nforged_log_entry", stateTokenFromAuthURL(t, begin.AuthorizationURL), []string{"csrf-123"})
	require.ErrorIs(t, err, ErrUnauthenticated)
	entries := logs.All()
	require.Len(t, entries, 1)
	assert.Equal(t, refusal.MsgRPC, entries[0].Message)
	fields := entries[0].ContextMap()
	assert.Equal(t, string(refusal.OAuthProviderMismatch), fields["reason"])
	assert.Equal(t, "google", fields["provider"], "the provider is the signed state's, never the request's")
	for key, v := range fields {
		assert.NotContains(t, fmt.Sprint(v), "forged_log_entry", "field %s", key)
	}
}
