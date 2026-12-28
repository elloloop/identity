package app

import (
	"net/http"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/oauth"
)

// buildNativeOAuthVerifier constructs the verifier for NativeOAuthLogin
// (Google/Apple/Microsoft ID tokens from mobile SDKs), or returns nil when
// native login is disabled. A nil verifier leaves the RPC disabled
// (FailedPrecondition). The accepted audiences are resolved per-request from
// the project scope (env seed for the default project, config_json for others),
// so the verifier itself holds only the shared JWKS caches — no audiences are
// baked in at construction. It fetches the keys through client from where
// endpoints says, and holds a token's times against now.
func buildNativeOAuthVerifier(
	cfg *config.Config, client *http.Client, endpoints oauth.Endpoints, now func() time.Time, logger *zap.Logger,
) *oauth.NativeVerifier {
	if logger == nil {
		logger = zap.NewNop()
	}
	if !cfg.NativeOAuthEnabled {
		return nil
	}
	logger.Info(
		"native_oauth_enabled",
		zap.Int("default_project_google_audiences", len(cfg.NativeOAuthGoogleAudienceList())),
		zap.Int("default_project_apple_audiences", len(cfg.NativeOAuthAppleAudienceList())),
		zap.Int("default_project_microsoft_audiences", len(cfg.NativeOAuthMicrosoftAudienceList())),
	)
	return oauth.NewNativeVerifier(endpoints.OnNative(oauth.NativeVerifierConfig{HTTPClient: client, Now: now}))
}

// buildOAuthRegistry constructs an oauth.Registry from the gateway
// configuration: each provider envOAuthProviders lists, built by
// newEnvOAuthProvider to sign in through its env client. Every provider is
// called through client, at the addresses endpoints gives where the env names
// none, and the times in its tokens are held against now.
//
// The returned registry is never nil so the AuthService can call
// (*Registry).Len() unconditionally.
func buildOAuthRegistry(
	cfg *config.Config, client *http.Client, endpoints oauth.Endpoints, now func() time.Time, logger *zap.Logger,
) *oauth.Registry {
	if logger == nil {
		logger = zap.NewNop()
	}
	r := oauth.NewRegistry()
	for _, p := range envOAuthProviders(cfg) {
		if e, ok := newEnvOAuthProvider(cfg, client, endpoints, now, p); ok {
			r.Register(p.key, e)
		}
	}

	if r.Len() == 0 {
		logger.Warn(
			"oauth_disabled_no_providers_configured",
			zap.String("hint",
				"set GATEWAY_OAUTH_GOOGLE_CLIENT_ID/SECRET, GATEWAY_OAUTH_MICROSOFT_CLIENT_ID/SECRET, "+
					"GATEWAY_OAUTH_GITHUB_CLIENT_ID/SECRET, GATEWAY_OAUTH_X_CLIENT_ID/SECRET, "+
					"GATEWAY_OAUTH_APPLE_..., or "+
					"GATEWAY_OAUTH_OIDC_ENABLED + GATEWAY_OAUTH_OIDC_... to enable OAuth login"),
		)
	} else {
		logger.Info(
			"oauth_providers_enabled",
			zap.Strings("providers", r.Providers()),
		)
	}
	return r
}

// envOAuthProvider is one provider the env configures: the key it registers
// under, its kind, and the env client it signs in through.
type envOAuthProvider struct{ key, kind, clientID, clientSecret string }

// envOAuthProviders lists the providers the env configures. A provider is
// configured when its required env credentials are all set, so an operator
// disables one by leaving them unset: Apple requires the client id, team id,
// key id and private key, the others the client id and secret. The generic
// OIDC provider is listed when enabled, under its configured key, which
// cfg.Validate() then keeps from shadowing a built-in provider; its kind, not
// its key, says how it is built.
func envOAuthProviders(cfg *config.Config) []envOAuthProvider {
	var providers []envOAuthProvider
	add := func(configured bool, p envOAuthProvider) {
		if configured {
			providers = append(providers, p)
		}
	}
	add(cfg.GoogleClientID != "" && cfg.GoogleClientSecret != "",
		envOAuthProvider{"google", "google", cfg.GoogleClientID, cfg.GoogleClientSecret})
	add(cfg.MicrosoftClientID != "" && cfg.MicrosoftClientSecret != "",
		envOAuthProvider{"microsoft", "microsoft", cfg.MicrosoftClientID, cfg.MicrosoftClientSecret})
	add(cfg.GitHubClientID != "" && cfg.GitHubClientSecret != "",
		envOAuthProvider{"github", "github", cfg.GitHubClientID, cfg.GitHubClientSecret})
	add(cfg.XClientID != "" && cfg.XClientSecret != "",
		envOAuthProvider{"x", "x", cfg.XClientID, cfg.XClientSecret})
	add(cfg.AppleClientID != "" && cfg.AppleTeamID != "" && cfg.AppleKeyID != "" && cfg.ApplePrivateKey != "",
		envOAuthProvider{"apple", "apple", cfg.AppleClientID, ""})
	add(cfg.OIDCEnabled,
		envOAuthProvider{envOIDCKey(cfg), "oidc", cfg.OIDCClientID, cfg.OIDCClientSecret})
	return providers
}

// envOAuthProviderBuilder rebuilds the env provider registered under a key
// with another client of the provider, for a host override (ADR-0019) whose
// base is an env provider. It is reached as buildOAuthRegistry's are.
func envOAuthProviderBuilder(
	cfg *config.Config, client *http.Client, endpoints oauth.Endpoints, now func() time.Time,
) service.EnvOAuthProviderBuilder {
	return func(provider, clientID, clientSecret string) (oauth.Exchanger, bool) {
		for _, p := range envOAuthProviders(cfg) {
			if p.key == provider {
				p.clientID, p.clientSecret = clientID, clientSecret
				return newEnvOAuthProvider(cfg, client, endpoints, now, p)
			}
		}
		return nil, false
	}
}

// newEnvOAuthProvider builds p with every setting that is not p's own from the
// env, or reports false for a kind it does not know. An address the env names
// wins over the one endpoints gives. Apple has no client secret, so p's is
// ignored for it, and the generic OIDC provider is reached where its issuer
// says. GitHub and X hand out no token with times in it, so they need no clock.
func newEnvOAuthProvider(
	cfg *config.Config, client *http.Client, endpoints oauth.Endpoints, now func() time.Time, p envOAuthProvider,
) (oauth.Exchanger, bool) {
	switch p.kind {
	case "google":
		return oauth.NewGoogle(endpoints.OnGoogle(oauth.GoogleConfig{
			ClientID:         p.clientID,
			ClientSecret:     p.clientSecret,
			Prompt:           cfg.OAuthPrompt,
			AuthorizationURL: cfg.GoogleAuthorizationURL,
			TokenURL:         cfg.GoogleTokenURL,
			JWKSURL:          cfg.GoogleJWKSURL,
			DiscoveryURL:     cfg.GoogleDiscoveryURL,
			UserinfoURL:      cfg.GoogleUserinfoURL,
			Issuer:           cfg.GoogleIssuer,
			HTTPClient:       client,
			Now:              now,
		})), true
	case "microsoft":
		return oauth.NewMicrosoft(endpoints.OnMicrosoft(oauth.MicrosoftConfig{
			ClientID:       p.clientID,
			ClientSecret:   p.clientSecret,
			Prompt:         cfg.OAuthPrompt,
			TenantID:       cfg.MicrosoftTenantID,
			AllowedTenants: cfg.MicrosoftAllowedTenantList(),
			HTTPClient:     client,
			Now:            now,
		})), true
	case "github":
		return oauth.NewGitHub(endpoints.OnGitHub(oauth.GitHubConfig{
			ClientID:     p.clientID,
			ClientSecret: p.clientSecret,
			HTTPClient:   client,
		})), true
	case "x":
		return oauth.NewX(endpoints.OnX(oauth.XConfig{
			ClientID:     p.clientID,
			ClientSecret: p.clientSecret,
			AskAddress:   cfg.XAskAddress,
			HTTPClient:   client,
		})), true
	case "apple":
		return oauth.NewApple(endpoints.OnApple(oauth.AppleConfig{
			ClientID:   p.clientID,
			TeamID:     cfg.AppleTeamID,
			KeyID:      cfg.AppleKeyID,
			PrivateKey: cfg.ApplePrivateKey,
			HTTPClient: client,
			Now:        now,
		})), true
	case "oidc":
		// Generic, config-driven OIDC provider: an arbitrary
		// standards-compliant IdP (Okta, Auth0, Keycloak, a self-hosted
		// issuer) under its configured key.
		return oauth.NewOIDC(oauth.GenericOIDCConfig{
			ProviderKey:  p.key,
			IssuerURL:    cfg.OIDCIssuer,
			DiscoveryURL: cfg.OIDCDiscoveryURL,
			ClientID:     p.clientID,
			ClientSecret: p.clientSecret,
			Scopes:       cfg.OIDCScopeList(),
			HTTPClient:   client,
			Now:          now,
		}), true
	}
	return nil, false
}

// envOIDCKey is the key the env OIDC provider registers under: the same
// lowercased, trimmed form the service uses for lookups, so a config like
// PROVIDER_KEY="Okta" (or with stray whitespace) still resolves at login, even
// when a Config is constructed directly rather than via config.Load.
func envOIDCKey(cfg *config.Config) string {
	return strings.ToLower(strings.TrimSpace(cfg.OIDCProviderKey))
}
