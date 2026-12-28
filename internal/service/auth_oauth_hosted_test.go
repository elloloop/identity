package service

import (
	"context"
	"testing"

	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/oauth"
)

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
	return NewAuthServiceWithOAuth(
		repo, cfg, testKeyRing(t),
		audit.NewLogger(nil, "test", nil), nil, zap.NewNop(),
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
		case oauthProviderX:
			cfg.X = &ProjectOAuthX{Source: IntegrationSourceHostDefault}
		}
	}
	return cfg
}
