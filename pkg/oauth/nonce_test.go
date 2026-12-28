package oauth

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	nonceVerifier = "the-verifier-of-this-sign-in"
	nonceOther    = "the-verifier-of-another-sign-in"
)

// nonceProvider is a provider that gives every code a token with these claims, and the exchanger for it.
type nonceProvider func(t *testing.T, claims map[string]any) Exchanger

func nonceApple(t *testing.T, claims map[string]any) Exchanger {
	t.Helper()
	p := newProviderWithToken(t)
	p.gives(t, claims)
	return NewApple(AppleConfig{
		ClientID: providerClient, TeamID: "team-1", KeyID: "key-1", PrivateKey: generateTestECDSAKey(t),
		TokenURL: p.URL("/token"), JWKSURL: p.URL("/jwks"), Issuer: providerIssuer, Now: nowFunc(providerNow),
	})
}

func nonceOIDC(t *testing.T, claims map[string]any) Exchanger {
	t.Helper()
	fp, key := newGenericOIDCProvider(t)
	claims["iss"] = fp.srv.URL
	(&providerWithToken{fakeProvider: fp, key: key}).gives(t, claims)
	return NewOIDC(genericOIDCConfig(fp, providerNow))
}

// TestCodeOfAnotherSignIn holds the providers that may take no notice of PKCE to the nonce: a code that somebody got hold
// of opens nothing in a sign-in of their own, whatever the provider makes of the verifier. The one of these tests checks
// none.
func TestCodeOfAnotherSignIn(t *testing.T) {
	t.Parallel()
	ours, theirs := CodeChallengeS256(nonceVerifier), CodeChallengeS256(nonceOther)
	apple, oidc := nonceProvider(nonceApple), nonceProvider(nonceOIDC)
	for name, c := range map[string]struct {
		at       nonceProvider
		claims   map[string]any
		verifier string
		refused  bool
	}{
		"Apple, the same sign-in":     {at: apple, claims: map[string]any{"nonce": ours, "nonce_supported": true}, verifier: nonceVerifier},
		"Apple, another sign-in":      {at: apple, claims: map[string]any{"nonce": theirs, "nonce_supported": true}, verifier: nonceVerifier, refused: true},
		"Apple, the verifier itself":  {at: apple, claims: map[string]any{"nonce": nonceVerifier, "nonce_supported": true}, verifier: nonceVerifier, refused: true},
		"Apple, asked without one":    {at: apple, claims: map[string]any{"nonce_supported": true}, verifier: nonceVerifier, refused: true},
		"Apple, as a word":            {at: apple, claims: map[string]any{"nonce_supported": "true"}, verifier: nonceVerifier, refused: true},
		"Apple, where it writes none": {at: apple, claims: map[string]any{"nonce_supported": false}, verifier: nonceVerifier},
		"Apple, no verifier":          {at: apple, claims: map[string]any{"nonce": theirs, "nonce_supported": true}},
		"Apple, neither":              {at: apple, claims: map[string]any{"nonce_supported": true}},

		"OpenID Connect, the same sign-in":    {at: oidc, claims: map[string]any{"nonce": ours}, verifier: nonceVerifier},
		"OpenID Connect, another sign-in":     {at: oidc, claims: map[string]any{"nonce": theirs}, verifier: nonceVerifier, refused: true},
		"OpenID Connect, the verifier itself": {at: oidc, claims: map[string]any{"nonce": nonceVerifier}, verifier: nonceVerifier, refused: true},
		"OpenID Connect, it writes none":      {at: oidc, claims: map[string]any{}, verifier: nonceVerifier},
		"OpenID Connect, no verifier":         {at: oidc, claims: map[string]any{"nonce": theirs}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			id, err := c.at(t, c.claims).Exchange(t.Context(), ExchangeParams{
				Code: "code-1", RedirectURI: "https://app.example.com/callback", CodeVerifier: c.verifier, AllowUnverifiedEmail: true,
			})
			if c.refused {
				require.ErrorIs(t, err, ErrIdentityVerification)
				assert.Nil(t, id)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, providerAccount, id.ProviderUserID)
		})
	}
}

// TestPagesAskForANonce holds the page to what Exchange looks for: the challenge of the verifier that is brought back.
func TestPagesAskForANonce(t *testing.T) {
	t.Parallel()
	for name, at := range map[string]nonceProvider{"Apple": nonceApple, "OpenID Connect": nonceOIDC} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pages, has := at(t, map[string]any{}).(Authorizer)
			require.True(t, has)
			page, err := pages.AuthorizationURL(t.Context(), "https://app.example.com/callback", "state-1", CodeChallengeS256(nonceVerifier))
			require.NoError(t, err)
			address, err := url.Parse(page)
			require.NoError(t, err)
			assert.Equal(t, []string{CodeChallengeS256(nonceVerifier)}, address.Query()["nonce"])
			assert.NotContains(t, page, nonceVerifier, "the verifier goes to the provider with the code, and never through a browser")
		})
	}
}
