package oauth

import (
	"context"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	providerIssuer  = "https://provider.example"
	providerClient  = "client-1"
	providerAccount = "account-1"
)

// providerNow is the moment the tokens of these tests are made for.
var providerNow = time.Date(2026, 5, 3, 12, 0, 0, 0, time.UTC)

// providerWithToken is a provider that gives one ID token for every code.
type providerWithToken struct {
	*fakeProvider
	key *testKey
}

func newProviderWithToken(t *testing.T) *providerWithToken {
	t.Helper()
	p := &providerWithToken{fakeProvider: newFakeProvider(t), key: newTestKey(t, "provider-key")}
	p.jwksHandler = rawHandler(http.StatusOK, "application/json", p.key.JWKJSON)
	return p
}

// token is a valid ID token with these claims beside, or in place of, those every token has.
func (p *providerWithToken) token(t *testing.T, claims map[string]any) string {
	t.Helper()
	all := map[string]any{
		"iss": providerIssuer, "sub": providerAccount, "aud": providerClient,
		"iat": providerNow.Unix(), "exp": providerNow.Add(5 * time.Minute).Unix(),
	}
	maps.Copy(all, claims)
	return p.key.signIDToken(t, all)
}

// gives sets the claims of the token that comes for a code.
func (p *providerWithToken) gives(t *testing.T, claims map[string]any) {
	t.Helper()
	p.tokenHandler = jsonHandler(map[string]any{"id_token": p.token(t, claims), "access_token": "access-1"})
}

// providerRedeems sends a code through an exchanger.
func providerRedeems(exchanger Exchanger, allowUnverified bool) (*Identity, error) {
	return exchanger.Exchange(context.Background(), ExchangeParams{
		Code: "code-1", RedirectURI: "https://app.example.com/callback", AllowUnverifiedEmail: allowUnverified,
	})
}

// providerAnswer is one answer of a provider, and what becomes of the address in it.
type providerAnswer struct {
	name     string
	claims   map[string]any
	email    string
	verified bool
	// refused is the error of a caller that did not set AllowUnverifiedEmail. Nil where the provider vouches for the
	// address, which is the same for both callers.
	refused error
}

// holds asks once with AllowUnverifiedEmail and once without.
func (a providerAnswer) holds(t *testing.T, ask func(allowUnverified bool) (*Identity, error)) {
	t.Helper()
	id, err := ask(true)
	require.NoError(t, err)
	assert.Equal(t, providerAccount, id.ProviderUserID)
	assert.Equal(t, a.email, id.Email)
	assert.Equal(t, a.verified, id.EmailVerified)

	id, err = ask(false)
	if a.refused == nil {
		require.NoError(t, err)
		assert.Equal(t, a.email, id.Email)
		assert.True(t, id.EmailVerified)
		return
	}
	require.ErrorIs(t, err, a.refused)
	assert.Nil(t, id)
	assert.NotContains(t, strings.ToLower(err.Error()), "alice", "an error is logged, so it names no address")
}

func TestRefuseUnvouched(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		allowed bool
		email   string
		vouched bool
		want    error
	}{
		"vouched for":                 {email: "alice@acme.example", vouched: true},
		"not vouched for":             {email: "alice@acme.example", want: ErrEmailNotVerified},
		"none":                        {want: ErrIdentityVerification},
		"not vouched for and allowed": {email: "alice@acme.example", allowed: true},
		"none and allowed":            {allowed: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := refuseUnvouched(c.allowed, c.email, c.vouched)
			if c.want == nil {
				assert.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, c.want)
			assert.NotContains(t, err.Error(), "alice")
		})
	}
}
