package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/oauth"
)

// testProviderPage is a provider at addresses of its own. It answers every
// call of a server's client and notes the hosts that were called.
type testProviderPage struct {
	key   jwk.Key
	token string
	hosts []string
}

func (p *testProviderPage) RoundTrip(r *http.Request) (*http.Response, error) {
	p.hosts = append(p.hosts, r.URL.Host)
	var answer any = map[string]string{"access_token": "at", "token_type": "Bearer", "id_token": p.token}
	if strings.HasSuffix(r.URL.Path, "/keys") {
		public, err := p.key.PublicKey()
		if err != nil {
			return nil, err
		}
		keys := jwk.NewSet()
		if err := keys.AddKey(public); err != nil {
			return nil, err
		}
		answer = keys
	}
	body, err := json.Marshal(answer)
	if err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(string(body))), Request: r,
	}, nil
}

// A project's own client of a provider reads the clock of the service, goes
// out by its client, and reaches the provider where the server was told.
func TestProjectProvidersUseWhatTheServerDoes(t *testing.T) {
	const issuer = "https://provider.example"
	now := time.Date(2031, 3, 4, 5, 6, 7, 0, time.UTC)
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	page := &testProviderPage{}
	page.key, err = jwk.FromRaw(private)
	require.NoError(t, err)
	require.NoError(t, page.key.Set(jwk.KeyIDKey, "k1"))
	require.NoError(t, page.key.Set(jwk.AlgorithmKey, jwa.RS256))
	token := func(at time.Time) string {
		tok, err := jwt.NewBuilder().Issuer(issuer).Audience([]string{"own-google"}).Subject("s1").
			IssuedAt(at).Expiration(at.Add(time.Hour)).
			Claim("email", "alice@acme.example").Claim("email_verified", true).Build()
		require.NoError(t, err)
		signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256, page.key))
		require.NoError(t, err)
		return string(signed)
	}

	svc := newTestAuthService(t, newFakeRepo()).
		WithProjectOAuthSecrets(resolverSecretsKey(), nil).
		WithClock(func() time.Time { return now }).
		WithOutboundClient(&http.Client{Transport: page}).
		WithProviderEndpoints(oauth.Endpoints{Google: oauth.Endpoint{Token: issuer + "/token", Keys: issuer + "/keys", Issuer: issuer}})
	exchanger, ok := svc.OAuthResolver().ExchangerFor(projectGoogleScope(t, "other", "own-google"), "google", "")
	require.True(t, ok)
	redeem := func(at time.Time) error {
		page.token = token(at)
		_, err := exchanger.Exchange(t.Context(), oauth.ExchangeParams{Code: "c", RedirectURI: "https://app.example.com/cb", CodeVerifier: strings.Repeat("v", 43)})
		return err
	}

	require.NoError(t, redeem(now))
	assert.Equal(t, []string{"provider.example", "provider.example"}, page.hosts)
	require.ErrorIs(t, redeem(time.Now()), oauth.ErrExpired, "the machine's clock is not asked")
}

// Every provider a project can configure goes out by the server's client.
func TestProjectProvidersNeverGoRoundTheClient(t *testing.T) {
	stopped := errors.New("stopped")
	var called int
	client := &http.Client{Transport: roundTrips(func(*http.Request) (*http.Response, error) {
		called++
		return nil, stopped
	})}
	r := newOAuthResolver(hostConfig("default"), oauth.NewRegistry(), nil).withSecrets(resolverSecretsKey(), nil)
	r.outbound = client
	secret := encForProject(t, "s")

	for provider, own := range map[string]ProjectOAuthConfig{
		"google":    {Google: &ProjectOAuthGoogle{ClientID: "own", ClientSecretEnc: secret}},
		"microsoft": {Microsoft: &ProjectOAuthMicrosoft{ClientID: "own", ClientSecretEnc: secret}},
		"apple":     {Apple: &ProjectOAuthApple{ClientID: "own", TeamID: "T", KeyID: "K", PrivateKeyEnc: encForProject(t, testApplePrivateKey(t))}},
		"github":    {GitHub: &ProjectOAuthGitHub{ClientID: "own", ClientSecretEnc: secret}},
		"oidc":      {OIDC: &ProjectOAuthOIDC{ClientID: "own", ClientSecretEnc: secret, Issuer: "https://provider.example"}},
		"x":         {X: &ProjectOAuthX{ClientID: "own", ClientSecretEnc: secret}},
	} {
		t.Run(provider, func(t *testing.T) {
			called = 0
			ctx := WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{EmailDelivery: testHostMail, ProjectID: "other", OAuth: own}))
			exchanger, ok := r.ExchangerFor(ctx, provider, "")
			require.True(t, ok)
			_, err := exchanger.Exchange(t.Context(), oauth.ExchangeParams{Code: "c", RedirectURI: "https://app.example.com/cb", CodeVerifier: strings.Repeat("v", 43)})
			require.ErrorIs(t, err, oauth.ErrUnreachable)
			assert.Equal(t, 1, called)
		})
	}
}

// roundTrips is a transport made of one function.
type roundTrips func(*http.Request) (*http.Response, error)

func (f roundTrips) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// testApplePrivateKey is a key as Apple hands one out, for no account.
func testApplePrivateKey(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}
