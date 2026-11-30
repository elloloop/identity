package app

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/elloloop/identity/internal/service"
)

// A registered client reaches the protocol library as a public native client
// that proves nothing but its PKCE verifier: it takes the code flow only, may
// refresh when it registered to, asks for scopes only within what its
// resources allow, sends its user to the consent page, and is issued JWT
// access tokens and never an ID token.
func TestNativeOAuthClient_IsAPublicCodeFlowClientBoundByItsRegistration(t *testing.T) {
	client := nativeOAuthClient{client: &service.OAuthClient{
		ID: "desktop-client",
		Registration: service.OAuthClientRegistration{
			RedirectURIs: []string{"http://127.0.0.1/callback"},
			GrantTypes:   []string{service.OAuthGrantAuthorizationCode, service.OAuthGrantRefreshToken},
			Resources: []service.OAuthResourceBounds{
				{Resource: "https://files.example.test", Scopes: []string{"files:read", "files:write"}},
				{Resource: "https://notes.example.test", Scopes: []string{"notes:read"}},
			},
		},
	}}

	assert.Equal(t, "desktop-client", client.GetID())
	assert.Equal(t, []string{"http://127.0.0.1/callback"}, client.RedirectURIs())
	assert.Nil(t, client.PostLogoutRedirectURIs())
	assert.Equal(t, op.ApplicationTypeNative, client.ApplicationType())
	assert.Equal(t, oidc.AuthMethodNone, client.AuthMethod())
	assert.Equal(t, []oidc.ResponseType{oidc.ResponseTypeCode}, client.ResponseTypes())
	assert.Equal(t, []oidc.GrantType{oidc.GrantTypeCode, oidc.GrantTypeRefreshToken}, client.GrantTypes())
	assert.Equal(t, nonHumanIdentityDelegationConsentPath, client.LoginURL("any-auth-request"))
	assert.Equal(t, op.AccessTokenTypeJWT, client.AccessTokenType())
	assert.Zero(t, client.IDTokenLifetime())
	assert.False(t, client.DevMode())
	assert.False(t, client.IDTokenUserinfoClaimsAssertion())
	assert.Equal(t, time.Duration(0), client.ClockSkew())
	assert.Nil(t, client.RestrictAdditionalIdTokenScopes())
	assert.Nil(t, client.RestrictAdditionalAccessTokenScopes())

	for scope, want := range map[string]bool{"files:read": true, "files:write": true, "notes:read": true, "files:delete": false, "openid": false, "": false} {
		assert.Equal(t, want, client.IsScopeAllowed(scope), "scope %q", scope)
	}
}

// A client registered without a refresh grant is not offered one.
func TestNativeOAuthClient_GrantsOnlyWhatItRegisteredFor(t *testing.T) {
	client := nativeOAuthClient{client: &service.OAuthClient{Registration: service.OAuthClientRegistration{GrantTypes: []string{service.OAuthGrantAuthorizationCode}}}}
	assert.Equal(t, []oidc.GrantType{oidc.GrantTypeCode}, client.GrantTypes())
	assert.False(t, client.IsScopeAllowed("files:read"), "a client with no resources may ask for no scope")
}
