package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/oauth"
)

// outsideTime is far from the machine's own time, so a token of then is good by the clock given and by no other.
var outsideTime = time.Date(2031, time.March, 4, 9, 0, 0, 0, time.UTC)

func outsideRegistry(cfg *config.Config) *oauth.Registry {
	return buildOAuthRegistry(cfg, http.DefaultClient, oauth.Endpoints{}, time.Now, zap.NewNop())
}

func outsideBuilder(cfg *config.Config) service.EnvOAuthProviderBuilder {
	return envOAuthProviderBuilder(cfg, http.DefaultClient, oauth.Endpoints{}, time.Now)
}

func outsideVerifier(cfg *config.Config) *oauth.NativeVerifier {
	return buildNativeOAuthVerifier(cfg, http.DefaultClient, oauth.Endpoints{}, time.Now, zap.NewNop())
}

// outsideWorld answers a call with the page at its address, and keeps which addresses were called.
type outsideWorld struct {
	pages map[string]string

	mu    sync.Mutex
	asked []string
}

func (w *outsideWorld) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		if err := r.Body.Close(); err != nil {
			return nil, err
		}
	}
	address := r.URL.Scheme + "://" + r.URL.Host + r.URL.Path
	w.mu.Lock()
	w.asked = append(w.asked, address)
	w.mu.Unlock()
	page, there := w.pages[address]
	if !there {
		return nil, fmt.Errorf("nobody is at %s", address)
	}
	return &http.Response{
		StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(page)), Request: r,
	}, nil
}

func (w *outsideWorld) client() *http.Client { return &http.Client{Transport: w} }

func (w *outsideWorld) called() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.asked)
}

// outsideKey signs the tokens of a provider.
type outsideKey struct{ private *rsa.PrivateKey }

func newOutsideKey(t *testing.T) outsideKey {
	t.Helper()
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return outsideKey{private: private}
}

// page is what the provider publishes its key as.
func (k outsideKey) page(t *testing.T) string {
	t.Helper()
	page, err := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "kid": "key-1", "alg": "RS256", "use": "sig",
		"n": base64.RawURLEncoding.EncodeToString(k.private.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.private.E)).Bytes()),
	}}})
	require.NoError(t, err)
	return string(page)
}

// token is about alice@acme.example, was signed at outsideTime and is good for five minutes.
func (k outsideKey) token(t *testing.T, issuer string) string {
	t.Helper()
	token := gojwt.NewWithClaims(gojwt.SigningMethodRS256, gojwt.MapClaims{
		"iss": issuer, "aud": "client-1", "sub": "person-1", "tid": "directory-1",
		"email": "alice@acme.example", "email_verified": true,
		"iat": outsideTime.Unix(), "exp": outsideTime.Add(5 * time.Minute).Unix(),
	})
	token.Header["kid"] = "key-1"
	signed, err := token.SignedString(k.private)
	require.NoError(t, err)
	return signed
}

// outsideProviders is a configuration in which every provider of the environment is set up.
func outsideProviders(t *testing.T) *config.Config {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(private)
	require.NoError(t, err)
	return &config.Config{
		GoogleClientID: "client-1", GoogleClientSecret: testCredential("google"),
		MicrosoftClientID: "client-1", MicrosoftClientSecret: testCredential("microsoft"),
		GitHubClientID: "client-1", GitHubClientSecret: testCredential("github"),
		XClientID: "client-1", XClientSecret: testCredential("x"),
		AppleClientID: "client-1", AppleTeamID: "team-1", AppleKeyID: "key-1",
		ApplePrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		OIDCEnabled:     true, OIDCProviderKey: "acme", OIDCIssuer: "https://login.acme.example",
		OIDCClientID: "client-1", OIDCClientSecret: testCredential("acme"),
	}
}

// outsideMakers are the two ways a provider of the environment is made.
func outsideMakers(
	cfg *config.Config, client *http.Client, endpoints oauth.Endpoints, now func() time.Time,
) map[string]func(provider string) (oauth.Exchanger, bool) {
	return map[string]func(string) (oauth.Exchanger, bool){
		"registry": buildOAuthRegistry(cfg, client, endpoints, now, zap.NewNop()).Get,
		"builder": func(provider string) (oauth.Exchanger, bool) {
			return envOAuthProviderBuilder(cfg, client, endpoints, now)(provider, "client-1", "secret-1")
		},
	}
}

func TestOAuthRegistryUsesTheEndpointsOfTheHost(t *testing.T) {
	t.Parallel()
	given := oauth.Endpoints{
		Google:    oauth.Endpoint{Authorization: "https://google.example.com/authorize", Token: "https://google.example.com/token"},
		Microsoft: oauth.Endpoint{Authorization: "https://microsoft.example.com/authorize", Token: "https://microsoft.example.com/token"},
		GitHub:    oauth.Endpoint{Authorization: "https://github.example.com/authorize", Token: "https://github.example.com/token"},
		X:         oauth.Endpoint{Authorization: "https://x.example.com/authorize", Token: "https://x.example.com/token"},
		Apple:     oauth.Endpoint{Authorization: "https://apple.example.com/authorize", Token: "https://apple.example.com/token"},
	}
	cfg := outsideProviders(t)
	own := *cfg
	own.GoogleAuthorizationURL = "https://google.acme.example/authorize"
	own.GoogleTokenURL = "https://google.acme.example/token"

	const discovery = "https://login.acme.example/.well-known/openid-configuration"
	described, err := json.Marshal(map[string]string{
		"issuer": "https://login.acme.example", "jwks_uri": "https://login.acme.example/keys",
		"authorization_endpoint": "https://login.acme.example/authorize", "token_endpoint": "https://login.acme.example/token",
	})
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		cfg       *config.Config
		endpoints oauth.Endpoints
		provider  string
		page      string
		calls     []string
	}{
		"google with an address given": {
			cfg, given, "google", "https://google.example.com/authorize", []string{"https://google.example.com/token"},
		},
		"google with none": {
			cfg,
			oauth.Endpoints{},
			"google", "https://accounts.google.com/o/oauth2/v2/auth",
			[]string{"https://oauth2.googleapis.com/token"},
		},
		"google with one of the environment": {
			&own, given, "google", "https://google.acme.example/authorize", []string{"https://google.acme.example/token"},
		},
		"microsoft with an address given": {
			cfg, given, "microsoft", "https://microsoft.example.com/authorize", []string{"https://microsoft.example.com/token"},
		},
		"microsoft with none": {
			cfg,
			oauth.Endpoints{},
			"microsoft", "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
			[]string{"https://login.microsoftonline.com/common/oauth2/v2.0/token"},
		},
		"github with an address given": {
			cfg, given, "github", "https://github.example.com/authorize", []string{"https://github.example.com/token"},
		},
		"github with none": {
			cfg,
			oauth.Endpoints{},
			"github", "https://github.com/login/oauth/authorize",
			[]string{"https://github.com/login/oauth/access_token"},
		},
		"x with an address given": {
			cfg, given, "x", "https://x.example.com/authorize", []string{"https://x.example.com/token"},
		},
		"x with none": {
			cfg, oauth.Endpoints{}, "x", "https://x.com/i/oauth2/authorize", []string{"https://api.x.com/2/oauth2/token"},
		},
		"apple with an address given": {
			cfg, given, "apple", "https://apple.example.com/authorize", []string{"https://apple.example.com/token"},
		},
		"apple with none": {
			cfg,
			oauth.Endpoints{},
			"apple", "https://appleid.apple.com/auth/authorize",
			[]string{"https://appleid.apple.com/auth/token"},
		},
		"a provider of the environment is where its issuer says": {
			cfg, given, "acme", "https://login.acme.example/authorize", []string{discovery, "https://login.acme.example/token"},
		},
	} {
		for _, made := range []string{"registry", "builder"} {
			t.Run(name+", "+made, func(t *testing.T) {
				t.Parallel()
				world := &outsideWorld{pages: map[string]string{discovery: string(described)}}
				provider, ok := outsideMakers(tc.cfg, world.client(), tc.endpoints, time.Now)[made](tc.provider)
				require.True(t, ok)

				address, err := provider.(oauth.Authorizer).AuthorizationURL(
					t.Context(), "https://app.example.com/callback", "state-1", "challenge-1")
				require.NoError(t, err)
				page, _, _ := strings.Cut(address, "?")
				assert.Equal(t, tc.page, page)

				_, err = provider.Exchange(t.Context(), oauth.ExchangeParams{
					Code: "code-1", CodeVerifier: "verifier-1", RedirectURI: "https://app.example.com/callback",
				})
				require.Error(t, err, "nobody answers where a code is redeemed")
				assert.Equal(t, tc.calls, world.called(), "every call goes through the client given")
			})
		}
	}
}

func TestOAuthRegistryReadsTheClockOfTheHost(t *testing.T) {
	t.Parallel()
	key := newOutsideKey(t)
	endpoints := oauth.Endpoints{Google: oauth.Endpoint{
		Token: "https://google.example.com/token", Keys: "https://google.example.com/keys", Issuer: "https://google.example.com",
	}}
	answer, err := json.Marshal(map[string]string{"id_token": key.token(t, "https://google.example.com")})
	require.NoError(t, err)
	pages := map[string]string{
		"https://google.example.com/token": string(answer), "https://google.example.com/keys": key.page(t),
	}
	cfg := outsideProviders(t)

	for name, tc := range map[string]struct {
		at      time.Time
		refused error
	}{
		"while the token is good": {at: outsideTime.Add(4 * time.Minute)},
		"when it is over":         {at: outsideTime.Add(6 * time.Minute), refused: oauth.ErrExpired},
	} {
		for _, made := range []string{"registry", "builder"} {
			t.Run(name+", "+made, func(t *testing.T) {
				t.Parallel()
				world := &outsideWorld{pages: pages}
				google, ok := outsideMakers(cfg, world.client(), endpoints, func() time.Time { return tc.at })[made]("google")
				require.True(t, ok)
				who, err := google.Exchange(t.Context(), oauth.ExchangeParams{Code: "code-1"})
				if tc.refused != nil {
					require.ErrorIs(t, err, tc.refused)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, "alice@acme.example", who.Email)
			})
		}
	}
}

func TestNativeVerifierUsesTheEndpointsOfTheHost(t *testing.T) {
	t.Parallel()
	key := newOutsideKey(t)
	given := oauth.Endpoints{
		Google:    oauth.Endpoint{Keys: "https://google.example.com/keys", Issuer: "https://google.example.com"},
		Apple:     oauth.Endpoint{Keys: "https://apple.example.com/keys", Issuer: "https://apple.example.com"},
		Microsoft: oauth.Endpoint{Keys: "https://microsoft.example.com/keys"},
	}
	const microsoftIssuer = "https://login.microsoftonline.com/directory-1/v2.0"

	for name, tc := range map[string]struct {
		endpoints              oauth.Endpoints
		provider, keys, issuer string
		at                     time.Time
		refused                error
	}{
		"google with an address given": {
			given, "google", "https://google.example.com/keys", "https://google.example.com", outsideTime, nil,
		},
		"google with none": {
			oauth.Endpoints{}, "google", "https://www.googleapis.com/oauth2/v3/certs", "https://accounts.google.com", outsideTime, nil,
		},
		"apple with an address given": {
			given, "apple", "https://apple.example.com/keys", "https://apple.example.com", outsideTime, nil,
		},
		"apple with none": {
			oauth.Endpoints{}, "apple", "https://appleid.apple.com/auth/keys", "https://appleid.apple.com", outsideTime, nil,
		},
		"microsoft with an address given": {
			given, "microsoft", "https://microsoft.example.com/keys", microsoftIssuer, outsideTime, nil,
		},
		"microsoft with none": {
			oauth.Endpoints{}, "microsoft", "https://login.microsoftonline.com/common/discovery/v2.0/keys", microsoftIssuer, outsideTime, nil,
		},
		"an issuer that is another's": {
			given, "google", "https://google.example.com/keys", "https://accounts.google.com", outsideTime, oauth.ErrIdentityVerification,
		},
		"a token that is over by the clock given": {
			given, "google", "https://google.example.com/keys", "https://google.example.com",
			outsideTime.Add(6 * time.Minute), oauth.ErrExpired,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			world := &outsideWorld{pages: map[string]string{tc.keys: key.page(t)}}
			verifier := buildNativeOAuthVerifier(&config.Config{NativeOAuthEnabled: true}, world.client(), tc.endpoints,
				func() time.Time { return tc.at }, zap.NewNop())
			require.NotNil(t, verifier)

			who, err := verifier.Verify(t.Context(), oauth.NativeVerifyParams{
				Provider: tc.provider, IDToken: key.token(t, tc.issuer), Audiences: []string{"client-1"}, AllowUnverifiedEmail: true,
			})
			assert.Equal(t, []string{tc.keys}, world.called(), "its keys are read there, through the client given")
			if tc.refused != nil {
				require.ErrorIs(t, err, tc.refused)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "person-1", who.Identity.ProviderUserID)
		})
	}
}
