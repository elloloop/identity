package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/netguard"
	"github.com/elloloop/identity/pkg/oauth"
)

// countingServer stands in for a host a project pointed the server at; it
// reports how many requests reached it.
func countingServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func projectGitHubScopeAt(t *testing.T, tokenURL string) context.Context {
	t.Helper()
	return WithProjectScope(context.Background(), &ProjectScope{
		ProjectID: "other",
		OAuth: ProjectOAuthConfig{GitHub: &ProjectOAuthGitHub{
			ClientID:        "proj-github",
			ClientSecretEnc: encForProject(t, "proj-gh-secret"),
			TokenURL:        tokenURL,
		}},
	})
}

// A project's token URL is the project's to set, so by default the server
// refuses to call it when it is on loopback, and no request is made.
func TestOAuthResolver_ProjectProviderRefusesNonGlobalEndpoint(t *testing.T) {
	srv, hits := countingServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"x"}`))
	})
	r := newOAuthResolver(hostConfig("default"), oauth.NewRegistry(), nil).
		withSecrets(resolverSecretsKey(), nil)

	e, ok := r.exchangerFor(projectGitHubScopeAt(t, srv.URL+"/login/oauth/access_token"), "github", "")
	require.True(t, ok)
	_, err := e.Exchange(context.Background(), oauth.ExchangeParams{Code: "code", RedirectURI: "https://app/cb"})

	require.Error(t, err)
	assert.ErrorIs(t, err, netguard.ErrBlocked)
	assert.Zero(t, hits.Load(), "the request must not reach the project's host")
}

// The operator's allow range lets a self-hosted project use an internal
// provider.
func TestOAuthResolver_ProjectProviderReachesOperatorAllowedRange(t *testing.T) {
	srv, hits := countingServer(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "denied", http.StatusForbidden)
	})
	allow, err := netguard.ParseCIDRs("127.0.0.0/8")
	require.NoError(t, err)
	r := newOAuthResolver(hostConfig("default"), oauth.NewRegistry(), nil).
		withSecrets(resolverSecretsKey(), nil).
		withOutboundPolicy(netguard.NewPolicy(allow, nil))

	e, ok := r.exchangerFor(projectGitHubScopeAt(t, srv.URL+"/login/oauth/access_token"), "github", "")
	require.True(t, ok)
	_, err = e.Exchange(context.Background(), oauth.ExchangeParams{Code: "code", RedirectURI: "https://app/cb"})

	require.Error(t, err)
	assert.NotErrorIs(t, err, netguard.ErrBlocked)
	assert.EqualValues(t, 1, hits.Load(), "the request must reach the allowed host")
}

// A project's OIDC discovery document is fetched from a URL the project
// supplied, so a metadata-service address is refused before any request.
func TestOAuthResolver_ProjectOIDCRefusesMetadataDiscovery(t *testing.T) {
	r := newOAuthResolver(hostConfig("default"), oauth.NewRegistry(), nil).
		withSecrets(resolverSecretsKey(), nil)
	ctx := WithProjectScope(context.Background(), &ProjectScope{
		ProjectID: "other",
		OAuth: ProjectOAuthConfig{OIDC: &ProjectOAuthOIDC{
			ClientID:        "proj-oidc",
			ClientSecretEnc: encForProject(t, "proj-oidc-secret"),
			DiscoveryURL:    "https://169.254.169.254/latest/meta-data/",
		}},
	})

	e, ok := r.exchangerFor(ctx, "oidc", "")
	require.True(t, ok)
	authz, ok := e.(oauth.Authorizer)
	require.True(t, ok)
	_, err := authz.AuthorizationURL(context.Background(), "https://app/cb", "state", "challenge")

	require.Error(t, err)
	assert.ErrorIs(t, err, netguard.ErrBlocked)
}
