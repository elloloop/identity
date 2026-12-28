package appweb

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/store"
)

// What the engine is told of an app is what its registration holds, and nothing more is let than that.
func TestPartyIsTheApp(t *testing.T) {
	t.Parallel()
	registered := &apps.Registered{Client: store.OIDCClient{
		ID: "app-1", Type: store.ClientPublic, Scopes: []string{"openid", "email"}, IDTokenSeconds: 300,
		RedirectURIs:           []string{"https://app.example/back"},
		PostLogoutRedirectURIs: []string{"https://app.example/out"},
	}}
	p := party{app: registered}

	assert.Equal(t, "app-1", p.GetID())
	assert.Equal(t, []string{"https://app.example/back"}, p.RedirectURIs())
	assert.Equal(t, []string{"https://app.example/out"}, p.PostLogoutRedirectURIs())
	assert.Equal(t, []oidc.ResponseType{oidc.ResponseTypeCode}, p.ResponseTypes(), "no token is sent through a browser")
	assert.Equal(t, []oidc.GrantType{oidc.GrantTypeCode, oidc.GrantTypeRefreshToken}, p.GrantTypes())
	assert.Equal(t, apps.SignInPath, p.LoginURL("request-1"))
	assert.Equal(t, op.AccessTokenTypeBearer, p.AccessTokenType())
	assert.False(t, p.DevMode())
	assert.False(t, p.IDTokenUserinfoClaimsAssertion())
	assert.Zero(t, p.ClockSkew())
	assert.Equal(t, 5*time.Minute, p.IDTokenLifetime())
	assert.True(t, p.IsScopeAllowed("email"))
	assert.False(t, p.IsScopeAllowed("profile"))
	assert.False(t, p.IsScopeAllowed(""))
	assert.Nil(t, p.RestrictAdditionalAccessTokenScopes())
	assert.Nil(t, p.RestrictAdditionalIdTokenScopes())
}

func TestPartyShowsWhoItIsByItsKind(t *testing.T) {
	t.Parallel()
	public := party{app: &apps.Registered{Client: store.OIDCClient{Type: store.ClientPublic}}}
	assert.Equal(t, oidc.AuthMethodNone, public.AuthMethod())
	assert.Equal(t, op.ApplicationTypeNative, public.ApplicationType())

	secret := party{app: &apps.Registered{Client: store.OIDCClient{Type: store.ClientConfidential}}}
	assert.Equal(t, oidc.AuthMethodBasic, secret.AuthMethod())
	assert.Equal(t, op.ApplicationTypeWeb, secret.ApplicationType())
}
