package service

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/passkeys"
)

// refusalService builds a service with the default outbound policy (no
// operator allow range) and a logger whose output the test can read.
func refusalService(t *testing.T) (*AuthService, *observer.ObservedLogs) {
	t.Helper()
	cfg := testConfig()
	cfg.DefaultProjectID = "default"
	passkeysSvc, err := passkeys.NewWebAuthnService(passkeys.Config{
		RPID: cfg.PasskeyRPID, RPName: cfg.PasskeyRPName, Origin: cfg.PasskeyOrigin,
	})
	require.NoError(t, err)
	core, logs := observer.New(zap.WarnLevel)
	svc := NewAuthServiceWithOAuth(
		newFakeRepo(), cfg, testKeyRing(t), passkeysSvc,
		audit.NewLogger(nil, "test", nil),
		testTotpKey(), testTotpRecoveryPepper(), email.NewLogOnly(zap.NewNop()), nil, zap.New(core),
		envGoogleRegistry("env-google"),
	).WithProjectOAuthSecrets(resolverSecretsKey(), nil)
	return svc, logs
}

const metadataAddress = "169.254.169.254"

func metadataOIDCScope(t *testing.T) context.Context {
	t.Helper()
	return WithProjectScope(context.Background(), &ProjectScope{
		ProjectID: "other",
		Access:    ProjectAccessConfig{Mode: AccessModeOpen},
		OAuth: ProjectOAuthConfig{OIDC: &ProjectOAuthOIDC{
			ClientID:        "proj-oidc",
			ClientSecretEnc: encForProject(t, "proj-oidc-secret"),
			DiscoveryURL:    "https://" + metadataAddress + "/latest/meta-data/",
		}},
	})
}

// An unauthenticated caller starting a sign-in against a project whose
// provider endpoint resolves to an internal address must learn neither the
// address nor the URL; the detail goes to the server log.
func TestBeginOAuth_RefusedProviderEndpointIsGenericToTheCaller(t *testing.T) {
	for name, begin := range map[string]func(*AuthService, context.Context) error{
		"BeginOAuthLogin": func(svc *AuthService, ctx context.Context) error {
			_, err := svc.BeginOAuthLogin(ctx, "oidc", "https://app/cb")
			return err
		},
		"BeginHostedOAuth": func(svc *AuthService, ctx context.Context) error {
			_, err := svc.BeginHostedOAuth(ctx, "oidc", "https://auth.a.example/oauth/callback/oidc", "https://app.test/finish", "csrf-123", "", "")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			svc, logs := refusalService(t)
			err := begin(svc, metadataOIDCScope(t))

			require.Error(t, err)
			assert.ErrorIs(t, err, ErrUnavailable)
			assert.NotContains(t, err.Error(), metadataAddress)
			assert.NotContains(t, err.Error(), "meta-data")
			assert.NotContains(t, err.Error(), "refused")

			entries := logs.FilterMessage("oauth_provider_endpoint_refused").All()
			require.Len(t, entries, 1, "the refusal is logged once, on the server")
			assert.Contains(t, entries[0].ContextMap()["error"], metadataAddress, "the log keeps the address for the operator")
		})
	}
}

// The code-exchange path, where the project's token URL is on loopback, must
// not carry the address back either.
func TestOAuthLogin_RefusedTokenEndpointCarriesNoAddress(t *testing.T) {
	svc, _ := refusalService(t)
	srv, hits := countingServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"x"}`))
	})
	ctx := projectGitHubScopeAt(t, srv.URL+"/login/oauth/access_token")

	_, err := svc.OAuthLogin(ctx, OAuthLoginParams{
		Code: "code", Provider: "github", RedirectURI: "https://app/cb", IPAddr: "1.2.3.4", UserAgent: "test",
	})

	require.Error(t, err)
	assert.NotContains(t, err.Error(), "127.0.0.1")
	assert.Zero(t, hits.Load(), "the request must not reach the project's host")
}
