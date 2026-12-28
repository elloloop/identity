package oauth

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/netguard"
)

const (
	issuerClient   = "client-1"
	issuerSecret   = "the-secret-of-client-1"
	issuerNonce    = "the-nonce-of-this-sign-in"
	issuerCode     = "the-code-of-this-sign-in"
	issuerVerifier = "the-verifier-of-this-sign-in"
	issuerReturn   = "https://app.example.com/signed-in"
)

// issuerClock is a clock the test moves.
type issuerClock struct{ ns atomic.Int64 }

func newIssuerClock() *issuerClock {
	c := &issuerClock{}
	c.ns.Store(time.Date(2026, time.March, 4, 10, 20, 0, 0, time.UTC).UnixNano())
	return c
}

func (c *issuerClock) now() time.Time { return time.Unix(0, c.ns.Load()).UTC() }

func (c *issuerClock) pass(d time.Duration) { c.ns.Add(int64(d)) }

// issuerOfTest is an issuer the test runs. describe answers for its description, and described counts how often that was
// read.
type issuerOfTest struct {
	*fakeProvider
	t         *testing.T
	key       *ecTestKey
	describe  http.HandlerFunc
	described atomic.Int32
}

func newIssuerOfTest(t *testing.T) *issuerOfTest {
	t.Helper()
	p := &issuerOfTest{fakeProvider: newFakeProvider(t), t: t, key: newECTestKey(t, "key-1")}
	p.describe = jsonHandler(p.description())
	p.mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		p.described.Add(1)
		p.describe(w, r)
	})
	p.jwksHandler = rawHandler(http.StatusOK, "application/json", p.key.jwksRaw)
	return p
}

func (p *issuerOfTest) description() map[string]any {
	return map[string]any{
		"issuer":                 p.srv.URL,
		"authorization_endpoint": p.URL("/authorize"),
		"token_endpoint":         p.URL("/token"),
		"jwks_uri":               p.URL("/jwks"),
	}
}

// describeWith answers with a description in which fields are other than they should be. A nil one is left out.
func (p *issuerOfTest) describeWith(fields map[string]any) {
	doc := p.description()
	for name, value := range fields {
		if value == nil {
			delete(doc, name)
			continue
		}
		doc[name] = value
	}
	p.describe = jsonHandler(doc)
}

// claims are those of a token that is right in everything.
func (p *issuerOfTest) claims(now time.Time) map[string]any {
	return map[string]any{
		"iss": p.srv.URL, "sub": "person-1", "aud": issuerClient, "nonce": issuerNonce,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "email": "alice@acme.example",
	}
}

// issuers is an Issuers that may ask the test's own machine.
func (p *issuerOfTest) issuers(clock *issuerClock) *Issuers {
	return NewIssuers(IssuersConfig{
		HTTPClient: p.srv.Client(), CheckURL: func(string) error { return nil }, Now: clock.now,
	})
}

func issuerParams() ExchangeParams {
	return ExchangeParams{Code: issuerCode, RedirectURI: issuerReturn, CodeVerifier: issuerVerifier}
}

// issuerWith is a claim that is another, or left out where it is nil.
func issuerWith(claims map[string]any, name string, value any) map[string]any {
	other := cloneClaims(claims)
	if value == nil {
		delete(other, name)
		return other
	}
	other[name] = value
	return other
}

// issuerSignedBySecret signs claims as somebody would who has no key of the issuer's but knows the secret.
func issuerSignedBySecret(t *testing.T, claims map[string]any, secret []byte) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	headers := jws.NewHeaders()
	require.NoError(t, headers.Set(jws.KeyIDKey, "key-1"))
	signed, err := jws.Sign(payload, jws.WithKey(jwa.HS256, secret, jws.WithProtectedHeaders(headers)))
	require.NoError(t, err)
	return string(signed)
}

// issuerUnsigned is a token that says of itself that nobody signed it.
func issuerUnsigned(t *testing.T, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	part := base64.RawURLEncoding.EncodeToString
	return part([]byte(`{"alg":"none","kid":"key-1"}`)) + "." + part(payload) + "."
}

func TestNewIssuers(t *testing.T) {
	t.Parallel()

	t.Run("the defaults", func(t *testing.T) {
		t.Parallel()
		before := time.Now()
		s := NewIssuers(IssuersConfig{})
		assert.Equal(t, time.Hour, s.cfg.DescriptionTTL)
		assert.Equal(t, time.Hour, s.cfg.KeysTTL)
		assert.False(t, s.cfg.Now().Before(before))
		assert.NoError(t, s.cfg.CheckURL("https://issuer.example.com"))
		assert.Error(t, s.cfg.CheckURL("http://issuer.example.com"))
	})

	t.Run("by default a machine inside the network is not asked", func(t *testing.T) {
		t.Parallel()
		p := newIssuerOfTest(t)
		err := NewIssuers(IssuersConfig{CheckURL: func(string) error { return nil }}).Reach(context.Background(), p.srv.URL)
		require.ErrorIs(t, err, netguard.ErrBlocked)
		assert.ErrorIs(t, err, ErrUnreachable)
		assert.Zero(t, p.described.Load())
	})

	t.Run("what is given stays", func(t *testing.T) {
		t.Parallel()
		client, refused, clock := &http.Client{}, errors.New("refused"), newIssuerClock()
		s := NewIssuers(IssuersConfig{
			HTTPClient: client, CheckURL: func(string) error { return refused },
			DescriptionTTL: time.Minute, KeysTTL: 2 * time.Minute, Now: clock.now,
		})
		assert.Same(t, client, s.cfg.HTTPClient)
		assert.Equal(t, refused, s.cfg.CheckURL("https://issuer.example.com"))
		assert.Equal(t, time.Minute, s.cfg.DescriptionTTL)
		assert.Equal(t, 2*time.Minute, s.cfg.KeysTTL)
		assert.Equal(t, clock.now(), s.cfg.Now())
	})
}

func TestIssuersPage(t *testing.T) {
	t.Parallel()
	query := url.Values{"client_id": {issuerClient}, "scope": {"openid email"}, "state": {"a&b=c"}}

	t.Run("the query", func(t *testing.T) {
		t.Parallel()
		p := newIssuerOfTest(t)
		page, err := p.issuers(newIssuerClock()).Page(context.Background(), p.srv.URL, query)
		require.NoError(t, err)
		got, err := url.Parse(page)
		require.NoError(t, err)
		assert.Equal(t, "/authorize", got.Path)
		assert.Equal(t, query, got.Query())
	})

	t.Run("an address that has one", func(t *testing.T) {
		t.Parallel()
		p := newIssuerOfTest(t)
		p.describeWith(map[string]any{"authorization_endpoint": p.URL("/authorize?brand=blue&state=theirs")})
		page, err := p.issuers(newIssuerClock()).Page(context.Background(), p.srv.URL, query)
		require.NoError(t, err)
		got, err := url.Parse(page)
		require.NoError(t, err)
		assert.Equal(t, "blue", got.Query().Get("brand"))
		assert.Equal(t, []string{"a&b=c"}, got.Query()["state"], "ours is the one that comes back")
	})

	t.Run("no such field", func(t *testing.T) {
		t.Parallel()
		p := newIssuerOfTest(t)
		p.describeWith(map[string]any{"authorization_endpoint": nil})
		page, err := p.issuers(newIssuerClock()).Page(context.Background(), p.srv.URL, query)
		require.ErrorIs(t, err, ErrUnreachable)
		assert.Empty(t, page)
	})

	t.Run("a description that cannot be read", func(t *testing.T) {
		t.Parallel()
		p := newIssuerOfTest(t)
		p.describe = rawHandler(http.StatusInternalServerError, "text/plain", nil)
		page, err := p.issuers(newIssuerClock()).Page(context.Background(), p.srv.URL, query)
		require.ErrorIs(t, err, ErrUnreachable)
		assert.Empty(t, page)
	})
}

func TestIssuersRedeem(t *testing.T) {
	t.Parallel()

	t.Run("right", func(t *testing.T) {
		t.Parallel()
		p, clock := newIssuerOfTest(t), newIssuerClock()
		claims := p.claims(clock.now())
		claims["groups"] = []string{"sales", "support"}
		claims["badge"] = json.Number("12345678901234567890")
		token := p.key.signIDToken(t, claims)
		var sent url.Values
		p.tokenHandler = func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			sent = r.PostForm
			jsonHandler(map[string]any{"id_token": token, "expires_in": "3600"})(w, r)
		}

		got, err := p.issuers(clock).Redeem(context.Background(), p.srv.URL, issuerClient, issuerSecret, issuerNonce, issuerParams())
		require.NoError(t, err)
		assert.Equal(t, map[string]any{
			"iss": p.srv.URL, "sub": "person-1", "aud": []any{issuerClient}, "nonce": issuerNonce,
			"iat":   json.Number(strconv.FormatInt(clock.now().Unix(), 10)),
			"exp":   json.Number(strconv.FormatInt(clock.now().Add(time.Hour).Unix(), 10)),
			"email": "alice@acme.example", "groups": []any{"sales", "support"},
			"badge": json.Number("12345678901234567890"),
		}, got)
		assert.Equal(t, url.Values{
			"grant_type": {"authorization_code"}, "code": {issuerCode}, "code_verifier": {issuerVerifier},
			"redirect_uri": {issuerReturn}, "client_id": {issuerClient}, "client_secret": {issuerSecret},
		}, sent)
	})

	idToken := func(token string) http.HandlerFunc { return jsonHandler(map[string]any{"id_token": token}) }
	refused := []struct {
		name string
		// answer is what the issuer's token endpoint says to a code that is asked for at now.
		answer func(p *issuerOfTest, now time.Time) http.HandlerFunc
		is     []error
		isNot  []error
	}{
		{
			name: "a nonce that is another",
			answer: func(p *issuerOfTest, now time.Time) http.HandlerFunc {
				return idToken(p.key.signIDToken(p.t, issuerWith(p.claims(now), "nonce", "of-another-sign-in")))
			},
			is: []error{ErrIdentityVerification},
		},
		{
			name: "no nonce in the token",
			answer: func(p *issuerOfTest, now time.Time) http.HandlerFunc {
				return idToken(p.key.signIDToken(p.t, issuerWith(p.claims(now), "nonce", nil)))
			},
			is: []error{ErrIdentityVerification},
		},
		{
			name: "a key that is not published",
			answer: func(p *issuerOfTest, now time.Time) http.HandlerFunc {
				return idToken(newECTestKey(p.t, "key-2").signIDToken(p.t, p.claims(now)))
			},
			is: []error{ErrIdentityVerification}, isNot: []error{ErrUnreachable},
		},
		{
			name: "another's key under the name of a published one",
			answer: func(p *issuerOfTest, now time.Time) http.HandlerFunc {
				return idToken(newECTestKey(p.t, "key-1").signIDToken(p.t, p.claims(now)))
			},
			is: []error{ErrIdentityVerification}, isNot: []error{ErrUnreachable},
		},
		{
			name: "a client the provider refuses",
			answer: func(*issuerOfTest, time.Time) http.HandlerFunc {
				return rawHandler(http.StatusUnauthorized, "application/json", []byte(`{"error":"invalid_client"}`))
			},
			is: []error{ErrCodeExchangeFailed, ErrClientRefused}, isNot: []error{ErrUnreachable},
		},
		{
			name: "a code it does not know",
			answer: func(*issuerOfTest, time.Time) http.HandlerFunc {
				return rawHandler(http.StatusBadRequest, "application/json", []byte(`{"error":"invalid_grant"}`))
			},
			is: []error{ErrCodeExchangeFailed}, isNot: []error{ErrClientRefused, ErrUnreachable},
		},
		{
			name: "a 503",
			answer: func(*issuerOfTest, time.Time) http.HandlerFunc {
				return rawHandler(http.StatusServiceUnavailable, "text/html", []byte("<p>back soon</p>"))
			},
			is: []error{ErrCodeExchangeFailed, ErrUnreachable}, isNot: []error{ErrClientRefused},
		},
		{
			name: "a token that ran out",
			answer: func(p *issuerOfTest, now time.Time) http.HandlerFunc {
				return idToken(p.key.signIDToken(p.t, issuerWith(p.claims(now), "exp", now.Add(-time.Second).Unix())))
			},
			is: []error{ErrIdentityVerification, ErrExpired},
		},
		{
			name: "a token signed with the client's secret",
			answer: func(p *issuerOfTest, now time.Time) http.HandlerFunc {
				return idToken(issuerSignedBySecret(p.t, p.claims(now), []byte(issuerSecret)))
			},
			is: []error{ErrIdentityVerification},
		},
		{
			name: "one that is not signed",
			answer: func(p *issuerOfTest, now time.Time) http.HandlerFunc {
				return idToken(issuerUnsigned(p.t, p.claims(now)))
			},
			is: []error{ErrIdentityVerification},
		},
		{
			name: "a token for another client",
			answer: func(p *issuerOfTest, now time.Time) http.HandlerFunc {
				return idToken(p.key.signIDToken(p.t, issuerWith(p.claims(now), "aud", "client-2")))
			},
			is: []error{ErrIdentityVerification},
		},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, clock := newIssuerOfTest(t), newIssuerClock()
			p.tokenHandler = tc.answer(p, clock.now())
			claims, err := p.issuers(clock).Redeem(context.Background(), p.srv.URL, issuerClient, issuerSecret, issuerNonce, issuerParams())
			require.Error(t, err)
			assert.Nil(t, claims)
			for _, kind := range tc.is {
				assert.ErrorIs(t, err, kind)
			}
			for _, kind := range tc.isNot {
				assert.NotErrorIs(t, err, kind)
			}
		})
	}

	unasked := []struct {
		name   string
		nonce  string
		params ExchangeParams
	}{
		{name: "the caller has no nonce", nonce: "", params: issuerParams()},
		{name: "the caller has no verifier", nonce: issuerNonce, params: ExchangeParams{Code: issuerCode, RedirectURI: issuerReturn}},
		{name: "the caller has no code", nonce: issuerNonce, params: ExchangeParams{RedirectURI: issuerReturn, CodeVerifier: issuerVerifier}},
	}
	for _, tc := range unasked {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := newIssuerOfTest(t)
			claims, err := p.issuers(newIssuerClock()).Redeem(context.Background(), p.srv.URL, issuerClient, issuerSecret, tc.nonce, tc.params)
			require.Error(t, err)
			assert.Nil(t, claims)
			assert.Zero(t, p.described.Load())
			assert.Zero(t, p.tokenCalls.Load())
		})
	}
}

func TestIssuersRedeemErrorsSayNothing(t *testing.T) {
	t.Parallel()
	const written = "words-of-the-provider"
	echo := `"` + written + " " + issuerCode + " " + issuerSecret + `"`
	cases := []struct {
		name   string
		answer func(p *issuerOfTest, now time.Time) http.HandlerFunc
	}{
		{"an error with a description", func(*issuerOfTest, time.Time) http.HandlerFunc {
			return rawHandler(http.StatusBadRequest, "application/json", []byte(`{"error":"invalid_grant","error_description":`+echo+`}`))
		}},
		{"an error code nobody knows", func(*issuerOfTest, time.Time) http.HandlerFunc {
			return rawHandler(http.StatusBadRequest, "application/json", []byte(`{"error":`+echo+`}`))
		}},
		{"a client that is refused", func(*issuerOfTest, time.Time) http.HandlerFunc {
			return rawHandler(http.StatusUnauthorized, "application/json", []byte(`{"error":"invalid_client","error_description":`+echo+`}`))
		}},
		{"trouble of its own", func(*issuerOfTest, time.Time) http.HandlerFunc {
			return rawHandler(http.StatusInternalServerError, "text/plain", []byte(echo))
		}},
		{"a page in the place of an answer", func(*issuerOfTest, time.Time) http.HandlerFunc {
			return rawHandler(http.StatusOK, "text/html", []byte(written+issuerCode))
		}},
		{"a token that is none", func(*issuerOfTest, time.Time) http.HandlerFunc {
			return jsonHandler(map[string]any{"id_token": written + "." + issuerCode + ".x"})
		}},
		{"a token with a key nobody has", func(p *issuerOfTest, now time.Time) http.HandlerFunc {
			return jsonHandler(map[string]any{"id_token": newECTestKey(p.t, written).signIDToken(p.t, p.claims(now))})
		}},
		{"a token of another issuer", func(p *issuerOfTest, now time.Time) http.HandlerFunc {
			return jsonHandler(map[string]any{"id_token": p.key.signIDToken(p.t, issuerWith(p.claims(now), "iss", "https://"+written))})
		}},
		{"a token with another nonce", func(p *issuerOfTest, now time.Time) http.HandlerFunc {
			return jsonHandler(map[string]any{"id_token": p.key.signIDToken(p.t, issuerWith(p.claims(now), "nonce", written))})
		}},
		{"a token whose subject is a list", func(p *issuerOfTest, now time.Time) http.HandlerFunc {
			payload, err := json.Marshal(issuerWith(p.claims(now), "sub", []string{written}))
			require.NoError(p.t, err)
			signed, err := jws.Sign(payload, jws.WithKey(jwa.ES256, p.key.priv))
			require.NoError(p.t, err)
			return jsonHandler(map[string]any{"id_token": string(signed)})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, clock := newIssuerOfTest(t), newIssuerClock()
			p.tokenHandler = tc.answer(p, clock.now())
			_, err := p.issuers(clock).Redeem(context.Background(), p.srv.URL, issuerClient, issuerSecret, issuerNonce, issuerParams())
			require.Error(t, err)
			for _, secret := range []string{written, issuerCode, issuerSecret, issuerNonce, issuerVerifier, "alice@acme.example"} {
				assert.NotContains(t, err.Error(), secret)
			}
		})
	}
}

func TestIssuersReach(t *testing.T) {
	t.Parallel()
	const (
		symmetric = `{"keys":[{"kty":"oct","kid":"a","k":"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"}]}`
		edwards   = `{"keys":[{"kty":"OKP","kid":"a","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`
	)
	keys := func(body string) http.HandlerFunc {
		return rawHandler(http.StatusOK, "application/json", []byte(body))
	}
	cases := []struct {
		name  string
		spoil func(p *issuerOfTest)
		fine  bool
	}{
		{name: "fine", spoil: func(*issuerOfTest) {}, fine: true},
		{name: "no description", spoil: func(p *issuerOfTest) { p.describe = http.NotFound }},
		{name: "another issuer in it", spoil: func(p *issuerOfTest) {
			p.describeWith(map[string]any{"issuer": "https://other.example.com"})
		}},
		{name: "its keys cannot be read", spoil: func(p *issuerOfTest) { p.jwksHandler = http.NotFound }},
		{name: "no keys", spoil: func(p *issuerOfTest) { p.jwksHandler = keys(`{"keys":[]}`) }},
		{name: "only a key that is a secret", spoil: func(p *issuerOfTest) { p.jwksHandler = keys(symmetric) }},
		{name: "only a key for a kind that is not taken", spoil: func(p *issuerOfTest) { p.jwksHandler = keys(edwards) }},
		{name: "only a key to hide things with", spoil: func(p *issuerOfTest) {
			p.jwksHandler = keys(issuerKeyWith(p, "use", "enc"))
		}},
		{name: "a key that does not say what it is for", spoil: func(p *issuerOfTest) {
			p.jwksHandler = keys(issuerKeyWith(p, "alg", nil))
		}, fine: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := newIssuerOfTest(t)
			tc.spoil(p)
			err := p.issuers(newIssuerClock()).Reach(context.Background(), p.srv.URL)
			if tc.fine {
				assert.NoError(t, err)
				return
			}
			assert.ErrorIs(t, err, ErrUnreachable)
		})
	}

	t.Run("what is kept is not used, and what was read takes its place", func(t *testing.T) {
		t.Parallel()
		p, ctx := newIssuerOfTest(t), context.Background()
		s := p.issuers(newIssuerClock())
		require.NoError(t, s.Reach(ctx, p.srv.URL))

		p.describeWith(map[string]any{"authorization_endpoint": p.URL("/moved")})
		require.NoError(t, s.Reach(ctx, p.srv.URL))
		page, err := s.Page(ctx, p.srv.URL, nil)
		require.NoError(t, err)
		assert.Equal(t, p.URL("/moved"), page)

		good := p.jwksHandler
		p.jwksHandler = http.NotFound
		assert.ErrorIs(t, s.Reach(ctx, p.srv.URL), ErrUnreachable, "the keys")
		p.jwksHandler, p.describe = good, http.NotFound
		assert.ErrorIs(t, s.Reach(ctx, p.srv.URL), ErrUnreachable, "the description")
		_, err = s.Page(ctx, p.srv.URL, nil)
		assert.NoError(t, err, "a check that fails takes nothing away from those who sign in")
	})
}

// issuerKeyWith is the issuer's set of keys with one field of its key another, or left out.
func issuerKeyWith(p *issuerOfTest, field string, value any) string {
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	_ = json.Unmarshal(p.key.jwksRaw, &set)
	set.Keys[0] = issuerWith(set.Keys[0], field, value)
	body, _ := json.Marshal(set)
	return string(body)
}

func TestIssuersEntry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("kept", func(t *testing.T) {
		t.Parallel()
		p, clock := newIssuerOfTest(t), newIssuerClock()
		s := p.issuers(clock)
		first, err := s.entry(ctx, p.srv.URL, false)
		require.NoError(t, err)
		clock.pass(time.Hour - time.Second)
		second, err := s.entry(ctx, p.srv.URL, false)
		require.NoError(t, err)
		assert.Same(t, first, second)
		assert.EqualValues(t, 1, p.described.Load())
	})

	t.Run("too old", func(t *testing.T) {
		t.Parallel()
		p, clock := newIssuerOfTest(t), newIssuerClock()
		s := p.issuers(clock)
		first, err := s.entry(ctx, p.srv.URL, false)
		require.NoError(t, err)
		clock.pass(time.Hour)
		p.describeWith(map[string]any{"token_endpoint": p.URL("/token-2")})
		second, err := s.entry(ctx, p.srv.URL, false)
		require.NoError(t, err)
		assert.Equal(t, p.URL("/token-2"), second.doc.TokenEndpoint)
		assert.Same(t, first.keys, second.keys, "the keys are where they were")
		clock.pass(time.Hour)
		p.describeWith(map[string]any{"jwks_uri": p.URL("/jwks-2")})
		third, err := s.entry(ctx, p.srv.URL, false)
		require.NoError(t, err)
		assert.NotSame(t, second.keys, third.keys, "the keys moved")
		assert.EqualValues(t, 3, p.described.Load())
	})

	t.Run("the read fails and the old one serves, for a day only", func(t *testing.T) {
		t.Parallel()
		p, clock := newIssuerOfTest(t), newIssuerClock()
		s := p.issuers(clock)
		first, err := s.entry(ctx, p.srv.URL, false)
		require.NoError(t, err)
		p.describe = http.NotFound
		clock.pass(24*time.Hour - time.Second)
		old, err := s.entry(ctx, p.srv.URL, false)
		require.NoError(t, err)
		assert.Same(t, first, old)
		clock.pass(time.Second)
		gone, err := s.entry(ctx, p.srv.URL, false)
		require.ErrorIs(t, err, ErrUnreachable)
		assert.Nil(t, gone)
	})

	t.Run("a description that turned into another issuer's is not kept", func(t *testing.T) {
		t.Parallel()
		p, clock := newIssuerOfTest(t), newIssuerClock()
		s := p.issuers(clock)
		first, err := s.entry(ctx, p.srv.URL, false)
		require.NoError(t, err)
		clock.pass(2 * time.Hour)
		p.describeWith(map[string]any{"issuer": "https://other.example.com", "token_endpoint": "https://other.example.com/token"})
		second, err := s.entry(ctx, p.srv.URL, false)
		require.NoError(t, err)
		assert.Same(t, first, second)
	})

	t.Run("fresh never uses the kept one", func(t *testing.T) {
		t.Parallel()
		p := newIssuerOfTest(t)
		s := p.issuers(newIssuerClock())
		first, err := s.entry(ctx, p.srv.URL, false)
		require.NoError(t, err)
		second, err := s.entry(ctx, p.srv.URL, true)
		require.NoError(t, err)
		assert.NotSame(t, first, second)
		assert.EqualValues(t, 2, p.described.Load())
		p.describe = http.NotFound
		_, err = s.entry(ctx, p.srv.URL, true)
		assert.ErrorIs(t, err, ErrUnreachable)
	})

	t.Run("two at once", func(t *testing.T) {
		t.Parallel()
		p := newIssuerOfTest(t)
		s := p.issuers(newIssuerClock())
		asked, answer := make(chan struct{}, 2), make(chan struct{})
		describe := p.describe
		p.describe = func(w http.ResponseWriter, r *http.Request) {
			asked <- struct{}{}
			<-answer
			describe(w, r)
		}
		type outcome struct {
			entry *issuerEntry
			err   error
		}
		outcomes := make(chan outcome, 2)
		for range 2 {
			go func() {
				e, err := s.entry(ctx, p.srv.URL, false)
				outcomes <- outcome{e, err}
			}()
		}
		<-asked
		close(answer)
		first, second := <-outcomes, <-outcomes
		require.NoError(t, first.err)
		require.NoError(t, second.err)
		assert.Same(t, first.entry, second.entry)
		assert.EqualValues(t, 1, p.described.Load())
	})

	t.Run("one who goes away takes nobody with them", func(t *testing.T) {
		t.Parallel()
		p := newIssuerOfTest(t)
		s := p.issuers(newIssuerClock())
		asked, describe := make(chan struct{}, 1), p.describe
		p.describe = func(w http.ResponseWriter, r *http.Request) {
			if p.described.Load() == 1 {
				asked <- struct{}{}
				<-r.Context().Done()
				return
			}
			describe(w, r)
		}
		leaving, leave := context.WithCancel(ctx)
		defer leave()
		left, stayed := make(chan error, 1), make(chan error, 1)
		go func() {
			_, err := s.entry(leaving, p.srv.URL, false)
			left <- err
		}()
		<-asked
		go func() {
			_, err := s.entry(ctx, p.srv.URL, false)
			stayed <- err
		}()
		leave()
		assert.ErrorIs(t, <-left, context.Canceled)
		assert.NoError(t, <-stayed)
	})

	t.Run("one who waits can go away", func(t *testing.T) {
		t.Parallel()
		p := newIssuerOfTest(t)
		s := p.issuers(newIssuerClock())
		_, reading, first := s.look(p.srv.URL)
		require.True(t, first)
		require.NotNil(t, reading)
		leaving, leave := context.WithCancel(ctx)
		leave()
		_, err := s.entry(leaving, p.srv.URL, false)
		assert.ErrorIs(t, err, context.Canceled)
		assert.Zero(t, p.described.Load())
	})

	t.Run("more than are kept", func(t *testing.T) {
		t.Parallel()
		p, clock := newIssuerOfTest(t), newIssuerClock()
		s := p.issuers(clock)
		for i := range mostIssuers {
			s.of[fmt.Sprintf("https://%d.example.com", i)] = &issuerEntry{readAt: clock.now().Add(-time.Duration(i) * time.Second)}
		}
		_, err := s.entry(ctx, p.srv.URL, false)
		require.NoError(t, err)
		assert.Len(t, s.of, mostIssuers)
		assert.Contains(t, s.of, p.srv.URL)
		assert.NotContains(t, s.of, fmt.Sprintf("https://%d.example.com", mostIssuers-1), "the one read longest ago")
	})

	t.Run("an address inside the network is not asked", func(t *testing.T) {
		t.Parallel()
		p, inside := newIssuerOfTest(t), errors.New("inside the network")
		s := NewIssuers(IssuersConfig{HTTPClient: p.srv.Client(), CheckURL: func(string) error { return inside }})
		_, err := s.entry(ctx, p.srv.URL, false)
		require.ErrorIs(t, err, ErrUnreachable)
		assert.ErrorIs(t, err, inside)
		assert.Zero(t, p.described.Load())
	})

	t.Run("an issuer with a slash at its end", func(t *testing.T) {
		t.Parallel()
		p := newIssuerOfTest(t)
		p.describeWith(map[string]any{"issuer": p.srv.URL + "/"})
		e, err := p.issuers(newIssuerClock()).entry(ctx, p.srv.URL+"/", false)
		require.NoError(t, err)
		assert.Equal(t, p.srv.URL+"/", e.doc.Issuer)
	})
}

func TestCheckDescription(t *testing.T) {
	t.Parallel()
	const issuer = "https://issuer.example.com"
	inside := errors.New("inside the network")
	check := func(address string) error {
		if address == "https://10.0.0.1/keys" {
			return inside
		}
		return netguard.ValidateHTTPSURL(address, "address")
	}
	cases := []struct {
		name   string
		change func(*oidcDiscoveryDocument)
		says   []string
		is     error
	}{
		{name: "right", change: func(*oidcDiscoveryDocument) {}},
		{
			name: "another issuer", change: func(d *oidcDiscoveryDocument) { d.Issuer = "https://other.example.com" },
			says: []string{issuer, "https://other.example.com"},
		},
		{name: "a slash more at the end", change: func(d *oidcDiscoveryDocument) { d.Issuer += "/" }, says: []string{issuer + "/"}},
		{name: "no issuer", change: func(d *oidcDiscoveryDocument) { d.Issuer = "" }, says: []string{issuer}},
		{
			name: "http", change: func(d *oidcDiscoveryDocument) { d.TokenEndpoint = "http://issuer.example.com/token" },
			says: []string{"token_endpoint"},
		},
		{
			name: "a page that is a script", change: func(d *oidcDiscoveryDocument) { d.AuthorizationEndpoint = "javascript:alert(1)" },
			says: []string{"authorization_endpoint"},
		},
		{
			name: "an address inside the network", change: func(d *oidcDiscoveryDocument) { d.JWKSURI = "https://10.0.0.1/keys" },
			says: []string{"jwks_uri"}, is: inside,
		},
		{name: "no page", change: func(d *oidcDiscoveryDocument) { d.AuthorizationEndpoint = "" }, says: []string{"authorization_endpoint"}},
		{name: "no token address", change: func(d *oidcDiscoveryDocument) { d.TokenEndpoint = "" }, says: []string{"token_endpoint"}},
		{name: "no keys", change: func(d *oidcDiscoveryDocument) { d.JWKSURI = "" }, says: []string{"jwks_uri"}},
		{name: "a user info address is not looked at", change: func(d *oidcDiscoveryDocument) { d.UserinfoEndpoint = "http://10.0.0.1" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			doc := &oidcDiscoveryDocument{
				Issuer:                issuer,
				AuthorizationEndpoint: issuer + "/authorize",
				TokenEndpoint:         issuer + "/token",
				JWKSURI:               issuer + "/keys",
			}
			tc.change(doc)
			err := checkDescription(issuer, doc, check)
			if tc.says == nil {
				assert.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrUnreachable)
			for _, words := range tc.says {
				assert.ErrorContains(t, err, words)
			}
			if tc.is != nil {
				assert.ErrorIs(t, err, tc.is)
			}
		})
	}
}

func TestIssuersVerified(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	known := func(t *testing.T, p *issuerOfTest, clock *issuerClock) (*Issuers, *issuerEntry) {
		t.Helper()
		s := p.issuers(clock)
		e, err := s.entry(ctx, p.srv.URL, false)
		require.NoError(t, err)
		return s, e
	}

	t.Run("right", func(t *testing.T) {
		t.Parallel()
		p, clock := newIssuerOfTest(t), newIssuerClock()
		s, e := known(t, p, clock)
		tok, payload, err := s.verified(ctx, e, p.key.signIDToken(t, p.claims(clock.now())))
		require.NoError(t, err)
		assert.Equal(t, "person-1", tok.Subject())
		assert.Contains(t, string(payload), "alice@acme.example")
	})

	t.Run("a new key", func(t *testing.T) {
		t.Parallel()
		p, clock := newIssuerOfTest(t), newIssuerClock()
		s, e := known(t, p, clock)
		_, _, err := s.verified(ctx, e, p.key.signIDToken(t, p.claims(clock.now())))
		require.NoError(t, err)
		next := newECTestKey(t, "key-2")
		p.jwksHandler = rawHandler(http.StatusOK, "application/json", next.jwksRaw)
		token := next.signIDToken(t, p.claims(clock.now()))
		outcomes := make(chan error, 10)
		for range cap(outcomes) {
			go func() {
				_, _, err := s.verified(ctx, e, token)
				outcomes <- err
			}()
		}
		for range cap(outcomes) {
			assert.NoError(t, <-outcomes)
		}
		assert.EqualValues(t, 2, p.jwksCalls.Load(), "all of them found it in one read")
	})

	t.Run("a key nobody has, twenty times, asks the provider once", func(t *testing.T) {
		t.Parallel()
		p, clock := newIssuerOfTest(t), newIssuerClock()
		s, e := known(t, p, clock)
		_, _, err := s.verified(ctx, e, p.key.signIDToken(t, p.claims(clock.now())))
		require.NoError(t, err)
		stray := newECTestKey(t, "key-of-nobody").signIDToken(t, p.claims(clock.now()))
		for range 20 {
			_, _, err := s.verified(ctx, e, stray)
			require.ErrorIs(t, err, ErrIdentityVerification)
		}
		assert.EqualValues(t, 2, p.jwksCalls.Load())
		clock.pass(time.Minute)
		_, _, err = s.verified(ctx, e, stray)
		require.ErrorIs(t, err, ErrIdentityVerification)
		assert.EqualValues(t, 3, p.jwksCalls.Load(), "after a minute it may be asked again")
	})

	t.Run("the keys cannot be read", func(t *testing.T) {
		t.Parallel()
		p, clock := newIssuerOfTest(t), newIssuerClock()
		s, e := known(t, p, clock)
		p.jwksHandler = http.NotFound
		_, _, err := s.verified(ctx, e, p.key.signIDToken(t, p.claims(clock.now())))
		require.ErrorIs(t, err, ErrUnreachable)
		assert.NotErrorIs(t, err, ErrIdentityVerification)
	})

	t.Run("the keys cannot be read again", func(t *testing.T) {
		t.Parallel()
		p, clock := newIssuerOfTest(t), newIssuerClock()
		s, e := known(t, p, clock)
		good := p.key.signIDToken(t, p.claims(clock.now()))
		_, _, err := s.verified(ctx, e, good)
		require.NoError(t, err)
		p.jwksHandler = http.NotFound
		_, _, err = s.verified(ctx, e, newECTestKey(t, "key-2").signIDToken(t, p.claims(clock.now())))
		require.ErrorIs(t, err, ErrUnreachable)
		_, _, err = s.verified(ctx, e, good)
		assert.NoError(t, err, "the keys that were known still are")
	})

	t.Run("HS256 with the public key as its secret", func(t *testing.T) {
		t.Parallel()
		p, clock := newIssuerOfTest(t), newIssuerClock()
		s, e := known(t, p, clock)
		public, err := x509.MarshalPKIXPublicKey(p.key.priv.Public())
		require.NoError(t, err)
		_, _, err = s.verified(ctx, e, issuerSignedBySecret(t, p.claims(clock.now()), public))
		assert.ErrorIs(t, err, ErrIdentityVerification)
	})
}

func TestCheckIDToken(t *testing.T) {
	t.Parallel()
	const issuer = "https://issuer.example.com"
	now := time.Date(2026, time.March, 4, 10, 20, 0, 0, time.UTC)
	right := map[string]any{
		jwt.IssuerKey: issuer, jwt.SubjectKey: "person-1", jwt.AudienceKey: []string{issuerClient},
		jwt.IssuedAtKey: now.Unix(), jwt.ExpirationKey: now.Add(time.Hour).Unix(),
	}
	cases := []struct {
		name    string
		claims  map[string]any
		fine    bool
		expired bool
	}{
		{name: "right", claims: right, fine: true},
		{name: "another issuer", claims: issuerWith(right, "iss", "https://other.example.com")},
		{name: "a slash more in the issuer", claims: issuerWith(right, "iss", issuer+"/")},
		{name: "no issuer", claims: issuerWith(right, "iss", nil)},
		{name: "another audience", claims: issuerWith(right, "aud", []string{"client-2"})},
		{name: "no audience", claims: issuerWith(right, "aud", nil)},
		{name: "a second audience without azp", claims: issuerWith(right, "aud", []string{issuerClient, "client-2"})},
		{name: "a second audience with ours", claims: issuerWith(issuerWith(right, "aud", []string{issuerClient, "client-2"}), "azp", issuerClient), fine: true},
		{name: "an azp that is another's", claims: issuerWith(right, "azp", "client-2")},
		{name: "an azp that is ours", claims: issuerWith(right, "azp", issuerClient), fine: true},
		{name: "an azp that is empty", claims: issuerWith(right, "azp", "")},
		{name: "an azp that is no text", claims: issuerWith(right, "azp", []any{issuerClient})},
		{name: "no end", claims: issuerWith(right, "exp", nil)},
		{name: "over by a second", claims: issuerWith(right, "exp", now.Add(-time.Second).Unix()), expired: true},
		{name: "over just now", claims: issuerWith(right, "exp", now.Unix()), expired: true},
		{name: "a second left", claims: issuerWith(right, "exp", now.Add(time.Second).Unix()), fine: true},
		{name: "no time it was made", claims: issuerWith(right, "iat", nil)},
		{name: "made a minute ahead", claims: issuerWith(right, "iat", now.Add(time.Minute).Unix()), fine: true},
		{name: "made three minutes ahead", claims: issuerWith(right, "iat", now.Add(3*time.Minute).Unix())},
		{name: "valid in a minute", claims: issuerWith(right, "nbf", now.Add(time.Minute).Unix()), fine: true},
		{name: "valid in three minutes", claims: issuerWith(right, "nbf", now.Add(3*time.Minute).Unix())},
		{name: "about nobody", claims: issuerWith(right, "sub", nil)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tok := jwt.New()
			for name, value := range tc.claims {
				require.NoError(t, tok.Set(name, value))
			}
			err := checkIDToken(tok, issuer, issuerClient, now)
			if tc.fine {
				assert.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrIdentityVerification)
			assert.Equal(t, tc.expired, errors.Is(err, ErrExpired))
		})
	}

	t.Run("a provider that names no issuer vouches for nobody", func(t *testing.T) {
		t.Parallel()
		tok := jwt.New()
		for name, value := range issuerWith(right, "iss", nil) {
			require.NoError(t, tok.Set(name, value))
		}
		assert.ErrorIs(t, checkIDToken(tok, "", issuerClient, now), ErrIdentityVerification)
	})
}
