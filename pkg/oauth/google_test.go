package oauth

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGoogle_AuthorizationURL_Prompt(t *testing.T) {
	t.Parallel()

	az, ok := NewGoogle(GoogleConfig{
		ClientID:         "google-client-id",
		Prompt:           "select_account",
		AuthorizationURL: "https://accounts.example.test/authorize",
	}).(Authorizer)
	if !ok {
		t.Fatal("google exchanger does not implement Authorizer")
	}

	got, err := az.AuthorizationURL(context.Background(), "https://app.test/callback", "state-abc", "challenge-xyz")
	if err != nil {
		t.Fatalf("AuthorizationURL: %v", err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatalf("parse %q: %v", got, err)
	}
	if p := u.Query().Get("prompt"); p != "select_account" {
		t.Errorf("prompt = %q, want %q; url=%s", p, "select_account", got)
	}

	// Empty Prompt omits the param entirely (falls back to the provider default).
	az2, _ := NewGoogle(GoogleConfig{
		ClientID:         "google-client-id",
		AuthorizationURL: "https://accounts.example.test/authorize",
	}).(Authorizer)
	got2, err := az2.AuthorizationURL(context.Background(), "https://app.test/callback", "s", "c")
	if err != nil {
		t.Fatalf("AuthorizationURL(empty prompt): %v", err)
	}
	u2, err := url.Parse(got2)
	if err != nil {
		t.Fatalf("parse %q: %v", got2, err)
	}
	if u2.Query().Has("prompt") {
		t.Errorf("expected no prompt param when Prompt empty; url=%s", got2)
	}
}

func TestGoogle_ExchangeSuccess(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 5, 3, 12, 0, 0, 0, time.UTC)
	key := newTestKey(t, "kid-A")
	fp := newFakeProvider(t)

	const clientID = "google-client-id"

	idToken := key.signIDToken(t, map[string]any{
		"iss":            "https://accounts.test",
		"sub":            "google-sub-1",
		"aud":            clientID,
		"iat":            now.Unix(),
		"exp":            now.Add(5 * time.Minute).Unix(),
		"email":          "user@example.com",
		"email_verified": true,
		"name":           "Test User",
		"picture":        "https://pic/u.png",
	})

	fp.tokenHandler = jsonHandler(map[string]any{
		"id_token":     idToken,
		"access_token": "discardable",
		"token_type":   "Bearer",
		"expires_in":   3600,
	})
	fp.jwksHandler = rawHandler(http.StatusOK, "application/json", key.JWKJSON)

	exch := NewGoogle(GoogleConfig{
		ClientID:     clientID,
		ClientSecret: "secret",
		TokenURL:     fp.URL("/token"),
		JWKSURL:      fp.URL("/jwks"),
		Issuer:       "https://accounts.test",
		Now:          nowFunc(now),
	})

	id, err := exch.Exchange(context.Background(), ExchangeParams{Code: "the-code", RedirectURI: "https://app/cb"})
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if id.Email != "user@example.com" {
		t.Errorf("email = %q", id.Email)
	}
	if id.ProviderUserID != "google-sub-1" {
		t.Errorf("provider id = %q", id.ProviderUserID)
	}
	if !id.EmailVerified {
		t.Error("email_verified must be true")
	}
	if id.Provider != "google" {
		t.Errorf("provider = %q", id.Provider)
	}
}

func TestGoogle_TokenEndpointError(t *testing.T) {
	t.Parallel()
	fp := newFakeProvider(t)
	fp.tokenHandler = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
	}
	exch := NewGoogle(GoogleConfig{
		ClientID:     "x",
		ClientSecret: "y", // #nosec G101 -- dummy test value.
		TokenURL:     fp.URL("/token"),
		JWKSURL:      fp.URL("/jwks"),
	})
	_, err := exch.Exchange(context.Background(), ExchangeParams{Code: "bad", RedirectURI: "https://x"})
	if err == nil || !errors.Is(err, ErrCodeExchangeFailed) {
		t.Fatalf("want ErrCodeExchangeFailed, got %v", err)
	}
}

func TestGoogle_NetworkError(t *testing.T) {
	t.Parallel()
	// #nosec G101 -- dummy OAuth config for a network-error test.
	exch := NewGoogle(GoogleConfig{
		ClientID:     "x",
		ClientSecret: "y",
		TokenURL:     "http://127.0.0.1:1/", // closed port
		JWKSURL:      "http://127.0.0.1:1/",
		HTTPClient:   &http.Client{Timeout: 50 * time.Millisecond},
	})
	_, err := exch.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://x"})
	if err == nil || !errors.Is(err, ErrCodeExchangeFailed) {
		t.Fatalf("want ErrCodeExchangeFailed, got %v", err)
	}
}

func TestGoogle_BadSignature(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 5, 3, 12, 0, 0, 0, time.UTC)

	signing := newTestKey(t, "kid-attacker")
	servingJWKS := newTestKey(t, "kid-server") // a different keypair

	idToken := signing.signIDToken(t, map[string]any{
		"iss":            "https://accounts.test",
		"sub":            "victim",
		"aud":            "client-id",
		"iat":            now.Unix(),
		"exp":            now.Add(5 * time.Minute).Unix(),
		"email":          "v@example.com",
		"email_verified": true,
	})

	fp := newFakeProvider(t)
	fp.tokenHandler = jsonHandler(map[string]any{"id_token": idToken})
	fp.jwksHandler = rawHandler(http.StatusOK, "application/json", servingJWKS.JWKJSON)

	exch := NewGoogle(GoogleConfig{
		ClientID:     "client-id",
		ClientSecret: "y",
		TokenURL:     fp.URL("/token"),
		JWKSURL:      fp.URL("/jwks"),
		Issuer:       "https://accounts.test",
		Now:          nowFunc(now),
	})
	_, err := exch.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://x"})
	if err == nil || !errors.Is(err, ErrIdentityVerification) {
		t.Fatalf("want ErrIdentityVerification, got %v", err)
	}
}

func TestGoogle_BadIssuer(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 5, 3, 12, 0, 0, 0, time.UTC)
	key := newTestKey(t, "kid-A")
	fp := newFakeProvider(t)
	idToken := key.signIDToken(t, map[string]any{
		"iss":            "https://evil.example",
		"sub":            "x",
		"aud":            "client-id",
		"iat":            now.Unix(),
		"exp":            now.Add(5 * time.Minute).Unix(),
		"email":          "v@example.com",
		"email_verified": true,
	})
	fp.tokenHandler = jsonHandler(map[string]any{"id_token": idToken})
	fp.jwksHandler = rawHandler(http.StatusOK, "application/json", key.JWKJSON)

	exch := NewGoogle(GoogleConfig{
		ClientID:     "client-id",
		ClientSecret: "y",
		TokenURL:     fp.URL("/token"),
		JWKSURL:      fp.URL("/jwks"),
		Issuer:       "https://accounts.test",
		Now:          nowFunc(now),
	})
	_, err := exch.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://x"})
	if err == nil || !errors.Is(err, ErrIdentityVerification) {
		t.Fatalf("want ErrIdentityVerification, got %v", err)
	}
}

func TestGoogle_BadAudience(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 5, 3, 12, 0, 0, 0, time.UTC)
	key := newTestKey(t, "kid-A")
	fp := newFakeProvider(t)
	idToken := key.signIDToken(t, map[string]any{
		"iss":            "https://accounts.test",
		"sub":            "x",
		"aud":            "different-audience",
		"iat":            now.Unix(),
		"exp":            now.Add(5 * time.Minute).Unix(),
		"email":          "v@example.com",
		"email_verified": true,
	})
	fp.tokenHandler = jsonHandler(map[string]any{"id_token": idToken})
	fp.jwksHandler = rawHandler(http.StatusOK, "application/json", key.JWKJSON)

	exch := NewGoogle(GoogleConfig{
		ClientID:     "client-id",
		ClientSecret: "y",
		TokenURL:     fp.URL("/token"),
		JWKSURL:      fp.URL("/jwks"),
		Issuer:       "https://accounts.test",
		Now:          nowFunc(now),
	})
	_, err := exch.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://x"})
	if err == nil || !errors.Is(err, ErrIdentityVerification) {
		t.Fatalf("want ErrIdentityVerification, got %v", err)
	}
}

func TestGoogle_ExpiredToken(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 5, 3, 12, 0, 0, 0, time.UTC)
	key := newTestKey(t, "kid-A")
	fp := newFakeProvider(t)
	idToken := key.signIDToken(t, map[string]any{
		"iss":            "https://accounts.test",
		"sub":            "x",
		"aud":            "client-id",
		"iat":            now.Add(-2 * time.Hour).Unix(),
		"exp":            now.Add(-1 * time.Hour).Unix(),
		"email":          "v@example.com",
		"email_verified": true,
	})
	fp.tokenHandler = jsonHandler(map[string]any{"id_token": idToken})
	fp.jwksHandler = rawHandler(http.StatusOK, "application/json", key.JWKJSON)

	exch := NewGoogle(GoogleConfig{
		ClientID:     "client-id",
		ClientSecret: "y",
		TokenURL:     fp.URL("/token"),
		JWKSURL:      fp.URL("/jwks"),
		Issuer:       "https://accounts.test",
		Now:          nowFunc(now),
	})
	_, err := exch.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://x"})
	if err == nil || !errors.Is(err, ErrIdentityVerification) {
		t.Fatalf("want ErrIdentityVerification, got %v", err)
	}
	if !strings.Contains(err.Error(), "expired") {
		t.Logf("unexpected error message: %v", err)
	}
}

func TestGoogle_EmailNotVerified(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 5, 3, 12, 0, 0, 0, time.UTC)
	key := newTestKey(t, "kid-A")
	fp := newFakeProvider(t)
	idToken := key.signIDToken(t, map[string]any{
		"iss":            "https://accounts.test",
		"sub":            "x",
		"aud":            "client-id",
		"iat":            now.Unix(),
		"exp":            now.Add(5 * time.Minute).Unix(),
		"email":          "u@example.com",
		"email_verified": false,
	})
	fp.tokenHandler = jsonHandler(map[string]any{"id_token": idToken})
	fp.jwksHandler = rawHandler(http.StatusOK, "application/json", key.JWKJSON)

	exch := NewGoogle(GoogleConfig{
		ClientID:     "client-id",
		ClientSecret: "y",
		TokenURL:     fp.URL("/token"),
		JWKSURL:      fp.URL("/jwks"),
		Issuer:       "https://accounts.test",
		Now:          nowFunc(now),
	})
	_, err := exch.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://x"})
	if err == nil || !errors.Is(err, ErrEmailNotVerified) {
		t.Fatalf("want ErrEmailNotVerified, got %v", err)
	}
}

func TestGoogle_JWKSCaching(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 5, 3, 12, 0, 0, 0, time.UTC)
	key := newTestKey(t, "kid-A")
	fp := newFakeProvider(t)
	fp.jwksHandler = rawHandler(http.StatusOK, "application/json", key.JWKJSON)

	const clientID = "client-id"
	makeToken := func() string {
		return key.signIDToken(t, map[string]any{
			"iss":            "https://accounts.test",
			"sub":            "u",
			"aud":            clientID,
			"iat":            now.Unix(),
			"exp":            now.Add(5 * time.Minute).Unix(),
			"email":          "u@example.com",
			"email_verified": true,
		})
	}
	fp.tokenHandler = func(w http.ResponseWriter, r *http.Request) {
		jsonHandler(map[string]any{"id_token": makeToken()})(w, r)
	}

	exch := NewGoogle(GoogleConfig{
		ClientID:     clientID,
		ClientSecret: "y",
		TokenURL:     fp.URL("/token"),
		JWKSURL:      fp.URL("/jwks"),
		Issuer:       "https://accounts.test",
		Now:          nowFunc(now),
		JWKSCacheTTL: time.Hour,
	})

	// Two successful exchanges should hit JWKS only once.
	for i := 0; i < 2; i++ {
		if _, err := exch.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://x"}); err != nil {
			t.Fatalf("exchange %d: %v", i, err)
		}
	}
	if got := fp.jwksCalls.Load(); got != 1 {
		t.Errorf("jwks fetched %d times, want 1", got)
	}
}

func googleOfTest(p *providerWithToken, change func(*GoogleConfig)) Exchanger {
	cfg := GoogleConfig{
		ClientID: providerClient, ClientSecret: "secret-1", Issuer: providerIssuer,
		TokenURL: p.URL("/token"), JWKSURL: p.URL("/jwks"), Now: nowFunc(providerNow),
	}
	if change != nil {
		change(&cfg)
	}
	return NewGoogle(cfg)
}

func TestGoogleExchangeAllowUnverified(t *testing.T) {
	t.Parallel()
	for _, c := range []providerAnswer{
		{
			name: "verified", claims: map[string]any{"email": " Alice@Acme.example", "email_verified": true},
			email: "alice@acme.example", verified: true,
		},
		{
			name: "not verified", claims: map[string]any{"email": "alice@acme.example", "email_verified": false},
			email: "alice@acme.example", refused: ErrEmailNotVerified,
		},
		{
			name: "without a flag", claims: map[string]any{"email": "alice@acme.example"},
			email: "alice@acme.example", refused: ErrEmailNotVerified,
		},
		{name: "no address", claims: nil, refused: ErrIdentityVerification},
		{name: "a flag without an address", claims: map[string]any{"email_verified": true}, refused: ErrIdentityVerification},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			p := newProviderWithToken(t)
			p.gives(t, c.claims)
			google := googleOfTest(p, nil)
			c.holds(t, func(allow bool) (*Identity, error) { return providerRedeems(google, allow) })
		})
	}
}

func TestGoogleExchangeOrganisation(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ token, userInfo, want string }{
		"in the token":             {token: " Acme.example ", want: "acme.example"},
		"none":                     {},
		"only in the user info":    {userInfo: "acme.example"},
		"another in the user info": {token: "acme.example", userInfo: "beta.example", want: "acme.example"},
		"not that of the address":  {token: "beta.example", want: "beta.example"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newProviderWithToken(t)
			claims := map[string]any{"email": "alice@acme.example", "email_verified": true}
			if c.token != "" {
				claims["hd"] = c.token
			}
			p.gives(t, claims)
			p.userHandler = jsonHandler(map[string]any{"sub": providerAccount, "hd": c.userInfo})
			google := googleOfTest(p, func(cfg *GoogleConfig) { cfg.UserinfoURL = p.URL("/user") })

			id, err := providerRedeems(google, false)
			require.NoError(t, err)
			assert.Equal(t, c.want, id.OrganisationDomain)
		})
	}
}

func TestGoogleExchangeUserInfoAddress(t *testing.T) {
	t.Parallel()
	const alice = "alice@acme.example"
	for name, c := range map[string]struct {
		token    map[string]any
		userInfo http.HandlerFunc
		email    string
		verified bool
	}{
		"its own flag": {
			userInfo: jsonHandler(map[string]any{"sub": providerAccount, "email": "Alice@Acme.example", "email_verified": true}),
			email:    alice, verified: true,
		},
		"its own flag says no": {
			token:    map[string]any{"email_verified": true},
			userInfo: jsonHandler(map[string]any{"sub": providerAccount, "email": alice, "email_verified": false}),
			email:    alice,
		},
		"without a flag, whatever the token says": {
			token:    map[string]any{"email_verified": true},
			userInfo: jsonHandler(map[string]any{"sub": providerAccount, "email": alice}),
			email:    alice,
		},
		"another account": {
			userInfo: jsonHandler(map[string]any{"sub": "account-2", "email": alice, "email_verified": true, "name": "Alice"}),
		},
		"no account named": {
			userInfo: jsonHandler(map[string]any{"email": alice, "email_verified": true, "name": "Alice"}),
		},
		"down": {userInfo: rawHandler(503, "text/plain", nil)},
		"beside an address in the token": {
			token:    map[string]any{"email": "a@beta.example", "email_verified": false},
			userInfo: jsonHandler(map[string]any{"sub": providerAccount, "email": alice, "email_verified": true}),
			email:    "a@beta.example",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newProviderWithToken(t)
			p.gives(t, c.token)
			p.userHandler = c.userInfo
			google := googleOfTest(p, func(cfg *GoogleConfig) { cfg.UserinfoURL = p.URL("/user") })

			id, err := providerRedeems(google, true)
			require.NoError(t, err)
			assert.Equal(t, &Identity{
				ProviderUserID: providerAccount, Provider: "google", Email: c.email, EmailVerified: c.verified,
			}, id)
		})
	}

	t.Run("down, for a caller who needs an address that is vouched for", func(t *testing.T) {
		t.Parallel()
		p := newProviderWithToken(t)
		p.gives(t, map[string]any{"email": alice, "email_verified": true})
		p.userHandler = rawHandler(503, "text/plain", nil)
		google := googleOfTest(p, func(cfg *GoogleConfig) { cfg.UserinfoURL = p.URL("/user") })
		_, err := providerRedeems(google, false)
		require.ErrorIs(t, err, ErrIdentityVerification)
	})
}

// Run with -race: the description names other keys than the exchanger was made with, for every one of these sign-ins.
func TestGoogleExchangeAtOnce(t *testing.T) {
	t.Parallel()
	p := newProviderWithToken(t)
	p.mux.HandleFunc("/description", oidcDiscoveryHandler(p.fakeProvider))
	p.mux.HandleFunc("/userinfo", jsonHandler(map[string]any{"sub": providerAccount, "name": "Alice"}))
	p.gives(t, map[string]any{"email": "alice@acme.example", "email_verified": true})
	google := googleOfTest(p, func(cfg *GoogleConfig) {
		cfg.DiscoveryURL = p.URL("/description")
		cfg.JWKSURL = p.URL("/other-keys")
	})

	const people = 20
	ids, errs := make([]*Identity, people), make([]error, people)
	start := make(chan struct{})
	var all sync.WaitGroup
	for i := range people {
		all.Go(func() {
			<-start
			ids[i], errs[i] = providerRedeems(google, false)
		})
	}
	close(start)
	all.Wait()

	for i := range people {
		require.NoError(t, errs[i])
		assert.Equal(t, "alice@acme.example", ids[i].Email)
		assert.Equal(t, "Alice", ids[i].Name)
	}
}
