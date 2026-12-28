package appweb

import (
	"slices"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/elloloop/identity/internal/apps"
)

// party is an app as the engine sees one. next is where VerifyAuthRequest decided to send the browser.
type party struct {
	app  *apps.Registered
	next string
}

var _ op.Client = party{}

func (p party) GetID() string { return p.app.Client.ID }

func (p party) RedirectURIs() []string { return p.app.Client.RedirectURIs }

func (p party) PostLogoutRedirectURIs() []string { return p.app.Client.PostLogoutRedirectURIs }

func (p party) ResponseTypes() []oidc.ResponseType { return []oidc.ResponseType{oidc.ResponseTypeCode} }
func (p party) GrantTypes() []oidc.GrantType       { return grants }
func (p party) LoginURL(string) string             { return apps.SignInPath }

func (p party) AccessTokenType() op.AccessTokenType                          { return op.AccessTokenTypeBearer }
func (p party) DevMode() bool                                                { return false }
func (p party) IDTokenUserinfoClaimsAssertion() bool                         { return false }
func (p party) ClockSkew() time.Duration                                     { return 0 }
func (p party) IsScopeAllowed(scope string) bool                             { return slices.Contains(p.app.Client.Scopes, scope) }
func (p party) RestrictAdditionalAccessTokenScopes() func([]string) []string { return nil }

//nolint:revive // The engine's interface fixes this spelling.
func (p party) RestrictAdditionalIdTokenScopes() func([]string) []string { return nil }

// IDTokenLifetime is how long an id token of the app lasts.
func (p party) IDTokenLifetime() time.Duration {
	return time.Duration(p.app.Client.IDTokenSeconds) * time.Second
}

// ApplicationType lets the engine's own check of an address take each one that a registration may hold: https, or http
// on this machine, which the engine allows a web app only when it holds a secret. The address was compared before.
func (p party) ApplicationType() op.ApplicationType {
	if p.app.Client.Confidential() {
		return op.ApplicationTypeWeb
	}
	return op.ApplicationTypeNative
}

// AuthMethod is how the app shows who it is at the token endpoint.
func (p party) AuthMethod() oidc.AuthMethod {
	if p.app.Client.Confidential() {
		return oidc.AuthMethodBasic
	}
	return oidc.AuthMethodNone
}
