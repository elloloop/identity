package oauth

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const setupChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

// setupPage returns the address of a provider's sign-in page.
func setupPage(ctx context.Context, t *testing.T, ex Exchanger) (string, error) {
	t.Helper()
	page, ok := ex.(Authorizer)
	require.True(t, ok, "a provider that has no page to send anybody to")
	return page.AuthorizationURL(ctx, "https://app.example.com/back", "state", setupChallenge)
}

// Whoever set a provider up has to act on these, and the people who sign in cannot, so they are told apart from a code
// that was refused.
func TestProvidersWithoutAClient(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, ex := range map[string]Exchanger{
		"google":    NewGoogle(GoogleConfig{}),
		"apple":     NewApple(AppleConfig{}),
		"microsoft": NewMicrosoft(MicrosoftConfig{}),
		"github":    NewGitHub(GitHubConfig{}),
		"x":         NewX(XConfig{}),
		"oidc":      NewOIDC(GenericOIDCConfig{IssuerURL: "https://id.example.com"}),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := setupPage(ctx, t, ex)
			require.ErrorIs(t, err, ErrClientRefused)
			assert.ErrorIs(t, err, ErrCodeExchangeFailed)
			_, err = ex.Exchange(ctx, ExchangeParams{Code: "code", RedirectURI: "https://app.example.com/back", CodeVerifier: "v"})
			require.ErrorIs(t, err, ErrClientRefused)
			assert.ErrorIs(t, err, ErrCodeExchangeFailed)
		})
	}

	t.Run("apple with a key that cannot be read", func(t *testing.T) {
		t.Parallel()
		const key = "key-that-is-none"
		ex := NewApple(AppleConfig{ClientID: "c", TeamID: "t", KeyID: "k", PrivateKey: key})
		_, err := ex.Exchange(ctx, ExchangeParams{Code: "code", RedirectURI: "https://app.example.com/back"})
		require.ErrorIs(t, err, ErrClientRefused)
		assert.ErrorIs(t, err, ErrCodeExchangeFailed)
		assert.NotContains(t, err.Error(), key)
	})
}

func TestOIDCDescriptionsThatDoNotServe(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]map[string]any{
		"another issuer in it": {"issuer": "https://other.example.com"},
		"no page to sign in":   {"authorization_endpoint": nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newIssuerOfTest(t)
			p.describeWith(change)
			ex := NewOIDC(GenericOIDCConfig{IssuerURL: p.srv.URL, ClientID: "c", ClientSecret: "s", HTTPClient: p.srv.Client()})
			_, err := setupPage(t.Context(), t, ex)
			require.ErrorIs(t, err, ErrUnreachable)
			assert.ErrorIs(t, err, ErrCodeExchangeFailed)
		})
	}
}

func TestEndpoints(t *testing.T) {
	t.Parallel()
	here := func(name string) Endpoint {
		at := "https://" + name + ".example.com"
		return Endpoint{
			Authorization: at + "/page", Token: at + "/token", Keys: at + "/keys", User: at + "/user",
			UserMail: at + "/mail", Issuer: at,
		}
	}
	e := Endpoints{Google: here("g"), Apple: here("a"), Microsoft: here("m"), GitHub: here("h"), X: here("x")}

	assert.Equal(t, GoogleConfig{
		ClientID: "c", AuthorizationURL: e.Google.Authorization, TokenURL: e.Google.Token, JWKSURL: e.Google.Keys,
		Issuer: e.Google.Issuer,
	}, e.OnGoogle(GoogleConfig{ClientID: "c"}))
	assert.Equal(t, AppleConfig{
		ClientID: "c", AuthorizationURL: e.Apple.Authorization, TokenURL: e.Apple.Token, JWKSURL: e.Apple.Keys,
		Issuer: e.Apple.Issuer,
	}, e.OnApple(AppleConfig{ClientID: "c"}))
	assert.Equal(t, MicrosoftConfig{
		ClientID: "c", AuthorizationURL: e.Microsoft.Authorization, TokenURL: e.Microsoft.Token,
		JWKSURL: e.Microsoft.Keys, IssuerFormat: e.Microsoft.Issuer,
	}, e.OnMicrosoft(MicrosoftConfig{ClientID: "c"}))
	assert.Equal(t, GitHubConfig{
		ClientID: "c", AuthorizationURL: e.GitHub.Authorization, TokenURL: e.GitHub.Token, UserURL: e.GitHub.User,
		UserMailURL: e.GitHub.UserMail,
	}, e.OnGitHub(GitHubConfig{ClientID: "c"}))
	assert.Equal(t, XConfig{
		ClientID: "c", AuthorizationURL: e.X.Authorization, TokenURL: e.X.Token, UserURL: e.X.User,
	}, e.OnX(XConfig{ClientID: "c"}))

	own := GoogleConfig{AuthorizationURL: "a", TokenURL: "t", JWKSURL: "k", Issuer: "i"}
	assert.Equal(t, own, e.OnGoogle(own), "what a configuration names itself stays")
	assert.Equal(t, AppleConfig{}, Endpoints{}.OnApple(AppleConfig{}))
}

func TestApplePage(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ set, want string }{
		"its own":      {"", "https://appleid.apple.com/auth/authorize"},
		"another page": {"https://apple.example.com/page", "https://apple.example.com/page"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ex := NewApple(AppleConfig{ClientID: "c", AuthorizationURL: c.set, HTTPClient: http.DefaultClient})
			got, err := setupPage(t.Context(), t, ex)
			require.NoError(t, err)
			page, err := url.Parse(got)
			require.NoError(t, err)
			page.RawQuery = ""
			assert.Equal(t, c.want, page.String())
		})
	}
}
