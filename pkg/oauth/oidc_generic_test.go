package oauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func oidcDiscoveryHandler(fp *fakeProvider) http.HandlerFunc {
	return jsonHandler(map[string]any{
		"issuer":                 fp.srv.URL,
		"authorization_endpoint": fp.URL("/authorize"),
		"token_endpoint":         fp.URL("/token"),
		"jwks_uri":               fp.URL("/jwks"),
		"userinfo_endpoint":      fp.URL("/userinfo"),
	})
}

func newGenericOIDCProvider(t *testing.T) (*fakeProvider, *testKey) {
	t.Helper()
	fp := newFakeProvider(t)
	key := newTestKey(t, "oidc-kid")
	fp.mux.HandleFunc("/.well-known/openid-configuration", oidcDiscoveryHandler(fp))
	fp.mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {})
	fp.jwksHandler = rawHandler(http.StatusOK, "application/json", key.JWKJSON)
	return fp, key
}

func genericOIDCConfig(fp *fakeProvider, now time.Time) GenericOIDCConfig {
	return GenericOIDCConfig{
		ProviderKey:  "okta",
		IssuerURL:    fp.srv.URL,
		ClientID:     "client-1",
		ClientSecret: "secret-1",
		HTTPClient:   fp.srv.Client(),
		Now:          nowFunc(now),
	}
}

func TestGenericOIDC_Exchange_HappyPath(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	fp, key := newGenericOIDCProvider(t)
	idToken := key.signIDToken(t, map[string]any{
		"iss": fp.srv.URL, "sub": "okta-sub", "aud": "client-1",
		"email": "Worker@Corp.com", "email_verified": true, "name": "Worker Bee",
		"exp": now.Add(time.Hour), "iat": now,
	})
	fp.tokenHandler = jsonHandler(map[string]any{"id_token": idToken})

	ex := NewOIDC(genericOIDCConfig(fp, now))
	id, err := ex.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://app/cb"})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if id.Provider != "okta" || id.Email != "worker@corp.com" || id.Name != "Worker Bee" {
		t.Errorf("got %+v", id)
	}
	if id.ProviderUserID != "okta-sub" || !id.EmailVerified {
		t.Errorf("got %+v", id)
	}
}

func TestGenericOIDC_Exchange_EmailVerifiedFromUserinfo(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	fp, key := newGenericOIDCProvider(t)
	idToken := key.signIDToken(t, map[string]any{
		"iss": fp.srv.URL, "sub": "s", "aud": "client-1",
		"exp": now.Add(time.Hour), "iat": now,
	})
	fp.tokenHandler = jsonHandler(map[string]any{"id_token": idToken, "access_token": "at"})
	verified := true
	fp.mux.HandleFunc("/userinfo", jsonHandler(oidcUserInfo{
		Sub: "s", Email: "u@corp.com", EmailVerified: &verified, Name: "U",
	}))

	ex := NewOIDC(genericOIDCConfig(fp, now))
	id, err := ex.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://app/cb"})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if id.Email != "u@corp.com" || !id.EmailVerified || id.Name != "U" {
		t.Errorf("got %+v", id)
	}
}

func TestGenericOIDC_Exchange_RejectsUnverifiedEmail(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	fp, key := newGenericOIDCProvider(t)
	idToken := key.signIDToken(t, map[string]any{
		"iss": fp.srv.URL, "sub": "s", "aud": "client-1",
		"email": "u@corp.com", "email_verified": false,
		"exp": now.Add(time.Hour), "iat": now,
	})
	fp.tokenHandler = jsonHandler(map[string]any{"id_token": idToken})

	ex := NewOIDC(genericOIDCConfig(fp, now))
	_, err := ex.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://app/cb"})
	if !errors.Is(err, ErrEmailNotVerified) {
		t.Fatalf("want ErrEmailNotVerified, got %v", err)
	}
}

func TestGenericOIDC_Exchange_MissingDiscovery(t *testing.T) {
	// Discovery endpoint returns 404 → ErrCodeExchangeFailed.
	fp := newFakeProvider(t)
	cfg := GenericOIDCConfig{
		ProviderKey:  "okta",
		DiscoveryURL: fp.URL("/.well-known/openid-configuration"),
		ClientID:     "client-1",
		ClientSecret: "secret-1",
		HTTPClient:   fp.srv.Client(),
		Now:          nowFunc(time.Now()),
	}
	ex := NewOIDC(cfg)
	_, err := ex.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://app/cb"})
	if !errors.Is(err, ErrCodeExchangeFailed) {
		t.Fatalf("want ErrCodeExchangeFailed, got %v", err)
	}
}

func TestGenericOIDC_AuthorizationURL(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	fp, _ := newGenericOIDCProvider(t)
	ex := NewOIDC(GenericOIDCConfig{
		ProviderKey:  "okta",
		IssuerURL:    fp.srv.URL,
		ClientID:     "client-1",
		ClientSecret: "secret-1",
		Scopes:       []string{"email", "profile", "groups"},
		HTTPClient:   fp.srv.Client(),
		Now:          nowFunc(now),
	}).(Authorizer)
	u, err := ex.AuthorizationURL(context.Background(), "https://app/cb", "state", "challenge")
	if err != nil {
		t.Fatalf("auth url: %v", err)
	}
	if !strings.Contains(u, "/authorize") {
		t.Errorf("wrong endpoint: %s", u)
	}
	if !strings.Contains(u, "openid") {
		t.Errorf("openid scope not ensured: %s", u)
	}
}

func TestGenericOIDC_AuthorizationURL_NoClientID(t *testing.T) {
	ex := NewOIDC(GenericOIDCConfig{ProviderKey: "okta", DiscoveryURL: "https://x/disco"}).(Authorizer)
	if _, err := ex.AuthorizationURL(context.Background(), "https://app/cb", "s", "c"); !errors.Is(err, ErrCodeExchangeFailed) {
		t.Fatalf("want ErrCodeExchangeFailed, got %v", err)
	}
}

func TestGenericOIDC_Exchange_MissingCodeAndCreds(t *testing.T) {
	ex := NewOIDC(GenericOIDCConfig{ProviderKey: "okta", IssuerURL: "https://x", ClientID: "c", ClientSecret: "s"})
	if _, err := ex.Exchange(context.Background(), ExchangeParams{RedirectURI: "https://app/cb"}); !errors.Is(err, ErrCodeExchangeFailed) {
		t.Fatalf("missing code: want ErrCodeExchangeFailed, got %v", err)
	}
	exNoCreds := NewOIDC(GenericOIDCConfig{ProviderKey: "okta", IssuerURL: "https://x"})
	if _, err := exNoCreds.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://app/cb"}); !errors.Is(err, ErrCodeExchangeFailed) {
		t.Fatalf("missing creds: want ErrCodeExchangeFailed, got %v", err)
	}
}

func TestGenericOIDC_Exchange_ProviderTokenError(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	fp, _ := newGenericOIDCProvider(t)
	fp.tokenHandler = jsonHandler(map[string]any{"error": "invalid_grant"})
	ex := NewOIDC(genericOIDCConfig(fp, now))
	if _, err := ex.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://app/cb"}); !errors.Is(err, ErrCodeExchangeFailed) {
		t.Fatalf("want ErrCodeExchangeFailed, got %v", err)
	}
}

func TestGenericOIDC_Exchange_NoIDToken(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	fp, _ := newGenericOIDCProvider(t)
	fp.tokenHandler = jsonHandler(map[string]any{"access_token": "at"})
	ex := NewOIDC(genericOIDCConfig(fp, now))
	if _, err := ex.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://app/cb"}); !errors.Is(err, ErrCodeExchangeFailed) {
		t.Fatalf("want ErrCodeExchangeFailed, got %v", err)
	}
}

func TestGenericOIDC_Exchange_BadSignature(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	fp, _ := newGenericOIDCProvider(t)
	// Sign with a different key that reuses the served kid so kid lookup
	// succeeds but signature verification fails.
	attacker := newTestKey(t, "oidc-kid")
	idToken := attacker.signIDToken(t, map[string]any{
		"iss": fp.srv.URL, "sub": "s", "aud": "client-1",
		"email": "e@corp.com", "email_verified": true,
		"exp": now.Add(time.Hour), "iat": now,
	})
	fp.tokenHandler = jsonHandler(map[string]any{"id_token": idToken})
	ex := NewOIDC(genericOIDCConfig(fp, now))
	if _, err := ex.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://app/cb"}); !errors.Is(err, ErrIdentityVerification) {
		t.Fatalf("want ErrIdentityVerification, got %v", err)
	}
}

func TestGenericOIDC_Exchange_ClaimRejections(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	cases := map[string]map[string]any{
		"bad issuer":   {"iss": "https://evil", "sub": "s", "aud": "client-1", "email": "e@c.com", "email_verified": true, "exp": now.Add(time.Hour), "iat": now},
		"bad audience": {"iss": "ISSUER", "sub": "s", "aud": "other", "email": "e@c.com", "email_verified": true, "exp": now.Add(time.Hour), "iat": now},
		"expired":      {"iss": "ISSUER", "sub": "s", "aud": "client-1", "email": "e@c.com", "email_verified": true, "exp": now.Add(-time.Hour), "iat": now.Add(-2 * time.Hour)},
		"missing sub":  {"iss": "ISSUER", "aud": "client-1", "email": "e@c.com", "email_verified": true, "exp": now.Add(time.Hour), "iat": now},
	}
	for name, claims := range cases {
		t.Run(name, func(t *testing.T) {
			fp, key := newGenericOIDCProvider(t)
			if claims["iss"] == "ISSUER" {
				claims["iss"] = fp.srv.URL
			}
			idToken := key.signIDToken(t, claims)
			fp.tokenHandler = jsonHandler(map[string]any{"id_token": idToken})
			ex := NewOIDC(genericOIDCConfig(fp, now))
			if _, err := ex.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://app/cb"}); !errors.Is(err, ErrIdentityVerification) {
				t.Fatalf("want ErrIdentityVerification, got %v", err)
			}
		})
	}
}

func TestGenericOIDC_Exchange_MissingEmail(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	fp, key := newGenericOIDCProvider(t)
	idToken := key.signIDToken(t, map[string]any{
		"iss": fp.srv.URL, "sub": "s", "aud": "client-1",
		"email_verified": true, "exp": now.Add(time.Hour), "iat": now,
	})
	fp.tokenHandler = jsonHandler(map[string]any{"id_token": idToken})
	ex := NewOIDC(genericOIDCConfig(fp, now))
	if _, err := ex.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://app/cb"}); !errors.Is(err, ErrIdentityVerification) {
		t.Fatalf("want ErrIdentityVerification, got %v", err)
	}
}

func TestGenericOIDC_ProviderKeyDefaultsToOIDC(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	fp, key := newGenericOIDCProvider(t)
	idToken := key.signIDToken(t, map[string]any{
		"iss": fp.srv.URL, "sub": "s", "aud": "client-1",
		"email": "e@corp.com", "email_verified": true,
		"exp": now.Add(time.Hour), "iat": now,
	})
	fp.tokenHandler = jsonHandler(map[string]any{"id_token": idToken})
	// No ProviderKey set → defaults to "oidc".
	ex := NewOIDC(GenericOIDCConfig{
		IssuerURL:    fp.srv.URL,
		ClientID:     "client-1",
		ClientSecret: "secret-1",
		HTTPClient:   fp.srv.Client(),
		Now:          nowFunc(now),
	})
	id, err := ex.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://app/cb"})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if id.Provider != "oidc" {
		t.Errorf("default provider key = %q, want oidc", id.Provider)
	}
}

// ecTestKey is a P-256 key plus its matching JWK Set, used to sign
// ES256 id_tokens and serve an EC JWKS.
type ecTestKey struct {
	priv    *ecdsa.PrivateKey
	kid     string
	jwksRaw []byte
}

func newECTestKey(t *testing.T, kid string) *ecTestKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa generate: %v", err)
	}
	pub, err := jwk.FromRaw(priv.Public())
	if err != nil {
		t.Fatalf("jwk from raw: %v", err)
	}
	_ = pub.Set(jwk.KeyIDKey, kid)
	_ = pub.Set(jwk.AlgorithmKey, jwa.ES256)
	set := jwk.NewSet()
	if err := set.AddKey(pub); err != nil {
		t.Fatalf("add key: %v", err)
	}
	raw, err := json.Marshal(set)
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}
	return &ecTestKey{priv: priv, kid: kid, jwksRaw: raw}
}

func (k *ecTestKey) signIDToken(t *testing.T, claims map[string]any) string {
	t.Helper()
	tok := jwt.New()
	for kk, vv := range claims {
		switch kk {
		case "iss":
			_ = tok.Set(jwt.IssuerKey, vv)
		case "sub":
			_ = tok.Set(jwt.SubjectKey, vv)
		case "aud":
			_ = tok.Set(jwt.AudienceKey, vv)
		case "exp":
			_ = tok.Set(jwt.ExpirationKey, vv)
		case "iat":
			_ = tok.Set(jwt.IssuedAtKey, vv)
		default:
			_ = tok.Set(kk, vv)
		}
	}
	signKey, err := jwk.FromRaw(k.priv)
	if err != nil {
		t.Fatalf("priv jwk: %v", err)
	}
	_ = signKey.Set(jwk.KeyIDKey, k.kid)
	_ = signKey.Set(jwk.AlgorithmKey, jwa.ES256)
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256, signKey))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return string(signed)
}

// TestGenericOIDC_Exchange_ES256 proves the provider accepts an
// ES256-signed id_token (not only RS256), exercising the broadened
// asymmetric-algorithm allow-list.
func TestGenericOIDC_Exchange_ES256(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	fp := newFakeProvider(t)
	key := newECTestKey(t, "oidc-ec-kid")
	fp.mux.HandleFunc("/.well-known/openid-configuration", oidcDiscoveryHandler(fp))
	fp.jwksHandler = rawHandler(http.StatusOK, "application/json", key.jwksRaw)
	idToken := key.signIDToken(t, map[string]any{
		"iss": fp.srv.URL, "sub": "ec-sub", "aud": "client-1",
		"email": "ec@corp.com", "email_verified": true, "name": "EC User",
		"exp": now.Add(time.Hour), "iat": now,
	})
	fp.tokenHandler = jsonHandler(map[string]any{"id_token": idToken})

	ex := NewOIDC(genericOIDCConfig(fp, now))
	id, err := ex.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://app/cb"})
	if err != nil {
		t.Fatalf("ES256 exchange: %v", err)
	}
	if id.Email != "ec@corp.com" || id.ProviderUserID != "ec-sub" || !id.EmailVerified {
		t.Errorf("got %+v", id)
	}
}

// TestGenericOIDC_Exchange_Concurrent runs many Exchange calls against a
// single shared exchanger so `go test -race` covers the lazy
// discovery/JWKS initialization for data races.
func TestGenericOIDC_Exchange_Concurrent(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	fp, key := newGenericOIDCProvider(t)
	idToken := key.signIDToken(t, map[string]any{
		"iss": fp.srv.URL, "sub": "s", "aud": "client-1",
		"email": "e@corp.com", "email_verified": true,
		"exp": now.Add(time.Hour), "iat": now,
	})
	fp.tokenHandler = jsonHandler(map[string]any{"id_token": idToken})

	ex := NewOIDC(genericOIDCConfig(fp, now))
	const goroutines = 24
	var wg sync.WaitGroup
	errs := make(chan error, goroutines)
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := ex.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://app/cb"})
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("concurrent exchange: %v", err)
		}
	}
}

// TestGenericOIDC_DiscoveryCached asserts the discovery document is
// fetched once and reused across AuthorizationURL + repeated Exchange
// calls (within the cache TTL).
func TestGenericOIDC_DiscoveryCached(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	fp := newFakeProvider(t)
	key := newTestKey(t, "oidc-kid")
	var discoveryCalls atomic.Int32
	disco := oidcDiscoveryHandler(fp)
	fp.mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		discoveryCalls.Add(1)
		disco(w, r)
	})
	fp.mux.HandleFunc("/authorize", func(http.ResponseWriter, *http.Request) {})
	fp.jwksHandler = rawHandler(http.StatusOK, "application/json", key.JWKJSON)
	idToken := key.signIDToken(t, map[string]any{
		"iss": fp.srv.URL, "sub": "s", "aud": "client-1",
		"email": "e@corp.com", "email_verified": true,
		"exp": now.Add(time.Hour), "iat": now,
	})
	fp.tokenHandler = jsonHandler(map[string]any{"id_token": idToken})

	ex := NewOIDC(genericOIDCConfig(fp, now))
	if _, err := ex.(Authorizer).AuthorizationURL(context.Background(), "https://app/cb", "state", "challenge"); err != nil {
		t.Fatalf("auth url: %v", err)
	}
	for i := 0; i < 3; i++ {
		if _, err := ex.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://app/cb"}); err != nil {
			t.Fatalf("exchange %d: %v", i, err)
		}
	}
	if n := discoveryCalls.Load(); n != 1 {
		t.Errorf("discovery fetched %d times, want 1 (cached)", n)
	}
}

// TestGenericOIDC_Exchange_UserinfoSubMismatch enforces OIDC Core 5.3.2:
// a userinfo response whose sub differs from the id_token sub is rejected.
func TestGenericOIDC_Exchange_UserinfoSubMismatch(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	fp, key := newGenericOIDCProvider(t)
	idToken := key.signIDToken(t, map[string]any{
		"iss": fp.srv.URL, "sub": "real-sub", "aud": "client-1",
		"exp": now.Add(time.Hour), "iat": now,
	})
	fp.tokenHandler = jsonHandler(map[string]any{"id_token": idToken, "access_token": "at"})
	verified := true
	fp.mux.HandleFunc("/userinfo", jsonHandler(oidcUserInfo{
		Sub: "other-sub", Email: "e@corp.com", EmailVerified: &verified,
	}))

	ex := NewOIDC(genericOIDCConfig(fp, now))
	if _, err := ex.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://app/cb"}); !errors.Is(err, ErrIdentityVerification) {
		t.Fatalf("want ErrIdentityVerification, got %v", err)
	}
}

// TestGenericOIDC_DiscoveryIssuerMismatch enforces OIDC Discovery 4.3:
// a discovery document whose issuer differs from the configured issuer is
// rejected before any token exchange.
func TestGenericOIDC_DiscoveryIssuerMismatch(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	fp := newFakeProvider(t)
	key := newTestKey(t, "oidc-kid")
	fp.mux.HandleFunc("/.well-known/openid-configuration", jsonHandler(map[string]any{
		"issuer":                 "https://impostor.example",
		"authorization_endpoint": fp.URL("/authorize"),
		"token_endpoint":         fp.URL("/token"),
		"jwks_uri":               fp.URL("/jwks"),
		"userinfo_endpoint":      fp.URL("/userinfo"),
	}))
	fp.jwksHandler = rawHandler(http.StatusOK, "application/json", key.JWKJSON)
	fp.tokenHandler = jsonHandler(map[string]any{"id_token": "x"})

	ex := NewOIDC(genericOIDCConfig(fp, now))
	if _, err := ex.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://app/cb"}); !errors.Is(err, ErrCodeExchangeFailed) {
		t.Fatalf("want ErrCodeExchangeFailed, got %v", err)
	}
}

// TestGenericOIDC_Exchange_DivergentEmailNotVerified is the core
// regression for the email/verified-coupling blocker: an id_token with an
// UNVERIFIED address must never be marked verified because userinfo reports
// a DIFFERENT address as verified (same sub only proves same user, not same
// address). The result must be rejected, not a verified a@x.com.
func TestGenericOIDC_Exchange_DivergentEmailNotVerified(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)

	run := func(t *testing.T, idTokenName string) {
		t.Helper()
		fp, key := newGenericOIDCProvider(t)
		claims := map[string]any{
			"iss": fp.srv.URL, "sub": "user-1", "aud": "client-1",
			"email": "a@x.com", "email_verified": false,
			"exp": now.Add(time.Hour), "iat": now,
		}
		if idTokenName != "" {
			claims["name"] = idTokenName
		}
		idToken := key.signIDToken(t, claims)
		fp.tokenHandler = jsonHandler(map[string]any{"id_token": idToken, "access_token": "at"})
		verified := true
		fp.mux.HandleFunc("/userinfo", jsonHandler(oidcUserInfo{
			Sub: "user-1", Email: "b@y.com", EmailVerified: &verified, Name: "User One",
		}))

		ex := NewOIDC(genericOIDCConfig(fp, now))
		id, err := ex.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://app/cb"})
		if !errors.Is(err, ErrEmailNotVerified) {
			t.Fatalf("want ErrEmailNotVerified (a@x.com must not be verified via b@y.com), got id=%+v err=%v", id, err)
		}
	}

	// Without a name in the id_token, userinfo is fetched (and must not be
	// allowed to flip the verified flag for the id_token's address).
	t.Run("userinfo fetched", func(t *testing.T) { run(t, "") })
	// With a name present, userinfo is skipped entirely — still rejected.
	t.Run("userinfo skipped", func(t *testing.T) { run(t, "Has Name") })
}

// TestGenericOIDC_Exchange_MultiAudienceAzp enforces OIDC Core 3.1.3.7:
// a multi-audience id_token is accepted only when azp == client_id.
func TestGenericOIDC_Exchange_MultiAudienceAzp(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	base := map[string]any{
		"sub": "s", "aud": []string{"client-1", "other-app"},
		"email": "e@corp.com", "email_verified": true, "name": "N",
		"exp": now.Add(time.Hour), "iat": now,
	}

	t.Run("correct azp accepted", func(t *testing.T) {
		fp, key := newGenericOIDCProvider(t)
		claims := cloneClaims(base)
		claims["iss"] = fp.srv.URL
		claims["azp"] = "client-1"
		fp.tokenHandler = jsonHandler(map[string]any{"id_token": key.signIDToken(t, claims)})
		ex := NewOIDC(genericOIDCConfig(fp, now))
		if _, err := ex.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://app/cb"}); err != nil {
			t.Fatalf("multi-aud token with correct azp should succeed: %v", err)
		}
	})

	for _, tc := range []struct {
		name string
		azp  any
	}{
		{"missing azp", nil},
		{"wrong azp", "other-app"},
	} {
		t.Run(tc.name+" rejected", func(t *testing.T) {
			fp, key := newGenericOIDCProvider(t)
			claims := cloneClaims(base)
			claims["iss"] = fp.srv.URL
			if tc.azp != nil {
				claims["azp"] = tc.azp
			}
			fp.tokenHandler = jsonHandler(map[string]any{"id_token": key.signIDToken(t, claims)})
			ex := NewOIDC(genericOIDCConfig(fp, now))
			if _, err := ex.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://app/cb"}); !errors.Is(err, ErrIdentityVerification) {
				t.Fatalf("want ErrIdentityVerification, got %v", err)
			}
		})
	}
}

func cloneClaims(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// TestGenericOIDC_Exchange_MissingExpOrIat rejects id_tokens that omit the
// REQUIRED exp / iat claims.
func TestGenericOIDC_Exchange_MissingExpOrIat(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	for _, drop := range []string{"exp", "iat"} {
		t.Run("missing "+drop, func(t *testing.T) {
			fp, key := newGenericOIDCProvider(t)
			claims := map[string]any{
				"iss": fp.srv.URL, "sub": "s", "aud": "client-1",
				"email": "e@corp.com", "email_verified": true,
				"exp": now.Add(time.Hour), "iat": now,
			}
			delete(claims, drop)
			fp.tokenHandler = jsonHandler(map[string]any{"id_token": key.signIDToken(t, claims)})
			ex := NewOIDC(genericOIDCConfig(fp, now))
			if _, err := ex.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://app/cb"}); !errors.Is(err, ErrIdentityVerification) {
				t.Fatalf("want ErrIdentityVerification, got %v", err)
			}
		})
	}
}

// TestGenericOIDC_Exchange_UserinfoFailureNonFatal proves that once the
// id_token has established a verified email, a failing userinfo fetch (here
// a 500 while looking up the display name) does not fail the login.
func TestGenericOIDC_Exchange_UserinfoFailureNonFatal(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	fp, key := newGenericOIDCProvider(t)
	// Verified email but no name → userinfo is fetched for the name only.
	idToken := key.signIDToken(t, map[string]any{
		"iss": fp.srv.URL, "sub": "s", "aud": "client-1",
		"email": "e@corp.com", "email_verified": true,
		"exp": now.Add(time.Hour), "iat": now,
	})
	fp.tokenHandler = jsonHandler(map[string]any{"id_token": idToken, "access_token": "at"})
	fp.mux.HandleFunc("/userinfo", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})

	ex := NewOIDC(genericOIDCConfig(fp, now))
	id, err := ex.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://app/cb"})
	if err != nil {
		t.Fatalf("userinfo failure should be non-fatal once email is verified: %v", err)
	}
	if id.Email != "e@corp.com" || !id.EmailVerified {
		t.Errorf("got %+v", id)
	}
}

// TestGenericOIDC_Exchange_SkipsUserinfoWhenComplete asserts userinfo is
// not fetched when the id_token already yields a verified email and a name.
func TestGenericOIDC_Exchange_SkipsUserinfoWhenComplete(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	fp, key := newGenericOIDCProvider(t)
	idToken := key.signIDToken(t, map[string]any{
		"iss": fp.srv.URL, "sub": "s", "aud": "client-1",
		"email": "e@corp.com", "email_verified": true, "name": "Full Name",
		"exp": now.Add(time.Hour), "iat": now,
	})
	fp.tokenHandler = jsonHandler(map[string]any{"id_token": idToken, "access_token": "at"})
	var userinfoCalls atomic.Int32
	fp.mux.HandleFunc("/userinfo", func(w http.ResponseWriter, _ *http.Request) {
		userinfoCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	})

	ex := NewOIDC(genericOIDCConfig(fp, now))
	if _, err := ex.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://app/cb"}); err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if n := userinfoCalls.Load(); n != 0 {
		t.Errorf("userinfo fetched %d times, want 0 (id_token already complete)", n)
	}
}

// TestOIDCVerifyIDTokenIsCheckIDToken holds the hosted exchanger to the checks every ID token goes through.
func TestOIDCVerifyIDTokenIsCheckIDToken(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_700_000_000, 0)
	cases := []struct {
		name    string
		change  map[string]any
		fine    bool
		expired bool
	}{
		{name: "right", change: map[string]any{}, fine: true},
		{name: "an azp that is ours", change: map[string]any{"azp": "client-1"}, fine: true},
		{name: "an azp that is another's with one audience", change: map[string]any{"azp": "client-2"}},
		{name: "not valid yet", change: map[string]any{jwt.NotBeforeKey: now.Add(3 * time.Minute)}},
		{name: "over", change: map[string]any{"exp": now}, expired: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fp, key := newGenericOIDCProvider(t)
			claims := map[string]any{
				"iss": fp.srv.URL, "sub": "s", "aud": "client-1",
				"email": "alice@acme.example", "email_verified": true, "name": "Alice",
				"exp": now.Add(time.Hour), "iat": now,
			}
			for name, value := range tc.change {
				claims[name] = value
			}
			fp.tokenHandler = jsonHandler(map[string]any{"id_token": key.signIDToken(t, claims)})
			id, err := NewOIDC(genericOIDCConfig(fp, now)).Exchange(context.Background(),
				ExchangeParams{Code: "code", RedirectURI: "https://app.example.com/cb"})
			if tc.fine {
				require.NoError(t, err)
				assert.Equal(t, "s", id.ProviderUserID)
				return
			}
			require.ErrorIs(t, err, ErrIdentityVerification)
			assert.Equal(t, tc.expired, errors.Is(err, ErrExpired))
		})
	}
}

func TestOIDCExchangeAllowUnverified(t *testing.T) {
	t.Parallel()
	down := rawHandler(503, "text/plain", nil)
	nothing := jsonHandler(map[string]any{"sub": providerAccount})
	for _, c := range []struct {
		providerAnswer
		userInfo http.HandlerFunc
	}{
		{providerAnswer{
			name: "verified", claims: map[string]any{"email": "Alice@Acme.example", "email_verified": true},
			email: "alice@acme.example", verified: true,
		}, down},
		{providerAnswer{
			name: "no flag", claims: map[string]any{"email": "alice@acme.example"},
			email: "alice@acme.example", refused: ErrEmailNotVerified,
		}, nothing},
		{providerAnswer{
			name: "false", claims: map[string]any{"email": "alice@acme.example", "email_verified": false},
			email: "alice@acme.example", refused: ErrEmailNotVerified,
		}, nothing},
		{providerAnswer{name: "no address", refused: ErrIdentityVerification}, nothing},
		{providerAnswer{name: "no address and the user info is down", refused: ErrIdentityVerification}, down},
		{
			// It could be anybody's, so nothing in it is taken.
			providerAnswer{name: "the user info does not say whom it is about", refused: ErrIdentityVerification},
			jsonHandler(map[string]any{"email": "alice@acme.example", "email_verified": true}),
		},
		{
			providerAnswer{name: "verified by the user info", email: "alice@acme.example", verified: true},
			jsonHandler(map[string]any{"sub": providerAccount, "email": "alice@acme.example", "email_verified": true}),
		},
		{
			providerAnswer{name: "an address of the user info without a flag", email: "alice@acme.example", refused: ErrEmailNotVerified},
			jsonHandler(map[string]any{"sub": providerAccount, "email": "alice@acme.example"}),
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			fp, key := newGenericOIDCProvider(t)
			fp.mux.HandleFunc("/userinfo", c.userInfo)
			p := &providerWithToken{fakeProvider: fp, key: key}
			claims := map[string]any{"iss": fp.srv.URL}
			maps.Copy(claims, c.claims)
			p.gives(t, claims)
			exchanger := NewOIDC(genericOIDCConfig(fp, providerNow))
			c.holds(t, func(allow bool) (*Identity, error) {
				id, err := providerRedeems(exchanger, allow)
				if err == nil {
					assert.Empty(t, id.OrganisationDomain)
				}
				return id, err
			})
		})
	}
}
