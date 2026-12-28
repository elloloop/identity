package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/identity"
)

// The hosted page starts a provider with a client for the page's own host on
// that host, needing no project key; every other provider starts where its
// base client is registered, as before.
func TestHostedUIOptions_HostClientStartsOnThePageHost(t *testing.T) {
	svc := hubService(t, newFakeRepo())
	svc.cfg.DefaultProjectAuthDomains = "auth.hub.test"
	scope := hostPolicyScope(&ProjectScope{
		EmailDelivery:     testHostMail,
		ProjectID:         "proj-own",
		PrimaryAuthDomain: hostA,
		OAuth: ProjectOAuthConfig{
			Google:    &ProjectOAuthGoogle{ClientID: "own-google"},
			Microsoft: &ProjectOAuthMicrosoft{Source: IntegrationSourceHostDefault},
			GitHub:    &ProjectOAuthGitHub{Source: IntegrationSourceHostDefault},
			Hosts: ProjectOAuthHosts{
				hostB: {
					oauthProviderGoogle:    {ClientID: "b-google", ClientSecretEnc: "enc"},
					oauthProviderMicrosoft: {ClientID: "b-microsoft", ClientSecretEnc: "enc"},
				},
			},
		},
	})
	ctx := offering(WithProjectScope(context.Background(), scope), identity.WayProvider)
	starts := func(pageOrigin string) map[string]HostedUIProvider {
		byKey := map[string]HostedUIProvider{}
		for _, p := range svc.HostedUIOptions(ctx, pageOrigin).OAuthProviders {
			byKey[p.Key] = p
		}
		return byKey
	}

	onB := starts("https://auth.b.example")
	assert.Equal(t, HostedUIProvider{Key: "google"}, onB["google"], "own provider with a host client starts on the page host")
	assert.Equal(t, HostedUIProvider{Key: "microsoft"}, onB["microsoft"], "borrowed provider with a host client starts on the page host, no key")
	assert.Equal(t, HostedUIProvider{Key: "github", StartOrigin: "https://auth.hub.test", NeedsProjectKey: true}, onB["github"],
		"a provider without a host client still starts on the hub")

	onA := starts("https://auth.a.example")
	assert.Equal(t, HostedUIProvider{Key: "google", StartOrigin: "https://auth.a.example"}, onA["google"])
	assert.Equal(t, HostedUIProvider{Key: "microsoft", StartOrigin: "https://auth.hub.test", NeedsProjectKey: true}, onA["microsoft"])

	// Only a provider the precedence already offers is listed: a host client
	// adds none.
	strictScope := *scope
	strictScope.OAuth.Microsoft, strictScope.OAuth.GitHub = nil, nil
	strictCtx := offering(WithProjectScope(context.Background(), &strictScope), identity.WayProvider)
	assert.Equal(t, []string{"google"}, providerKeys(svc.HostedUIOptions(strictCtx, "https://auth.b.example").OAuthProviders),
		"without source host_default microsoft has no base, and its host client must not list it")
}
