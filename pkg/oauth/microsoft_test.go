package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const msTenantID = "tenant-uuid"

func TestMicrosoft_AuthorizationURL_Prompt(t *testing.T) {
	t.Parallel()

	az, ok := NewMicrosoft(MicrosoftConfig{
		ClientID:         "ms-client-id",
		Prompt:           "select_account",
		AuthorizationURL: "https://login.example.test/authorize",
	}).(Authorizer)
	if !ok {
		t.Fatal("microsoft exchanger does not implement Authorizer")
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
	az2, _ := NewMicrosoft(MicrosoftConfig{
		ClientID:         "ms-client-id",
		AuthorizationURL: "https://login.example.test/authorize",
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

func msIssuer() string {
	return "https://login.test/" + msTenantID + "/v2.0"
}

func TestMicrosoft_ExchangeSuccess(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 5, 3, 12, 0, 0, 0, time.UTC)
	key := newTestKey(t, "kid-MS")
	fp := newFakeProvider(t)

	const clientID = "ms-client-id"
	idToken := key.signIDToken(t, map[string]any{
		"iss":                msIssuer(),
		"sub":                "ms-sub-1",
		"oid":                "ms-oid-1",
		"tid":                msTenantID,
		"aud":                clientID,
		"iat":                now.Unix(),
		"exp":                now.Add(5 * time.Minute).Unix(),
		"preferred_username": "alice@contoso.com",
		"name":               "Alice",
		"xms_edov":           true,
	})
	fp.tokenHandler = jsonHandler(map[string]any{"id_token": idToken})
	fp.jwksHandler = rawHandler(http.StatusOK, "application/json", key.JWKJSON)

	exch := NewMicrosoft(MicrosoftConfig{
		ClientID:     clientID,
		ClientSecret: "secret",
		TokenURL:     fp.URL("/token"),
		JWKSURL:      fp.URL("/jwks"),
		IssuerFormat: "https://login.test/%s/v2.0",
		Now:          nowFunc(now),
	})
	id, err := exch.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://app/cb"})
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if id.Email != "alice@contoso.com" {
		t.Errorf("email = %q", id.Email)
	}
	if id.ProviderUserID != "ms-oid-1" {
		t.Errorf("provider id = %q", id.ProviderUserID)
	}
	if id.Provider != "microsoft" {
		t.Errorf("provider = %q", id.Provider)
	}
}

func TestMicrosoft_EmailFromUPNFallback(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 5, 3, 12, 0, 0, 0, time.UTC)
	key := newTestKey(t, "kid-MS")
	fp := newFakeProvider(t)

	const clientID = "ms-client-id"
	idToken := key.signIDToken(t, map[string]any{
		"iss":      msIssuer(),
		"sub":      "s",
		"oid":      "o",
		"tid":      msTenantID,
		"aud":      clientID,
		"iat":      now.Unix(),
		"exp":      now.Add(5 * time.Minute).Unix(),
		"upn":      "bob@contoso.com",
		"xms_edov": true,
	})
	fp.tokenHandler = jsonHandler(map[string]any{"id_token": idToken})
	fp.jwksHandler = rawHandler(http.StatusOK, "application/json", key.JWKJSON)

	exch := NewMicrosoft(MicrosoftConfig{
		ClientID:     clientID,
		ClientSecret: "x",
		TokenURL:     fp.URL("/token"),
		JWKSURL:      fp.URL("/jwks"),
		IssuerFormat: "https://login.test/%s/v2.0",
		Now:          nowFunc(now),
	})
	id, err := exch.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://x"})
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if id.Email != "bob@contoso.com" {
		t.Errorf("email = %q", id.Email)
	}
}

func TestMicrosoft_BadIssuer(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 5, 3, 12, 0, 0, 0, time.UTC)
	key := newTestKey(t, "kid-MS")
	fp := newFakeProvider(t)
	idToken := key.signIDToken(t, map[string]any{
		"iss":                "https://evil/v2.0",
		"sub":                "s",
		"oid":                "o",
		"tid":                msTenantID,
		"aud":                "client-id",
		"iat":                now.Unix(),
		"exp":                now.Add(5 * time.Minute).Unix(),
		"preferred_username": "u@x",
	})
	fp.tokenHandler = jsonHandler(map[string]any{"id_token": idToken})
	fp.jwksHandler = rawHandler(http.StatusOK, "application/json", key.JWKJSON)

	exch := NewMicrosoft(MicrosoftConfig{
		ClientID:     "client-id",
		ClientSecret: "x",
		TokenURL:     fp.URL("/token"),
		JWKSURL:      fp.URL("/jwks"),
		IssuerFormat: "https://login.test/%s/v2.0",
		Now:          nowFunc(now),
	})
	_, err := exch.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://x"})
	if err == nil || !errors.Is(err, ErrIdentityVerification) {
		t.Fatalf("want ErrIdentityVerification, got %v", err)
	}
}

func TestMicrosoft_BadAudience(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 5, 3, 12, 0, 0, 0, time.UTC)
	key := newTestKey(t, "kid-MS")
	fp := newFakeProvider(t)
	idToken := key.signIDToken(t, map[string]any{
		"iss":                msIssuer(),
		"sub":                "s",
		"oid":                "o",
		"tid":                msTenantID,
		"aud":                "different-audience",
		"iat":                now.Unix(),
		"exp":                now.Add(5 * time.Minute).Unix(),
		"preferred_username": "u@x",
	})
	fp.tokenHandler = jsonHandler(map[string]any{"id_token": idToken})
	fp.jwksHandler = rawHandler(http.StatusOK, "application/json", key.JWKJSON)

	exch := NewMicrosoft(MicrosoftConfig{
		ClientID:     "client-id",
		ClientSecret: "x",
		TokenURL:     fp.URL("/token"),
		JWKSURL:      fp.URL("/jwks"),
		IssuerFormat: "https://login.test/%s/v2.0",
		Now:          nowFunc(now),
	})
	_, err := exch.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://x"})
	if err == nil || !errors.Is(err, ErrIdentityVerification) {
		t.Fatalf("want ErrIdentityVerification, got %v", err)
	}
}

func TestMicrosoft_ExpiredToken(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 5, 3, 12, 0, 0, 0, time.UTC)
	key := newTestKey(t, "kid-MS")
	fp := newFakeProvider(t)
	idToken := key.signIDToken(t, map[string]any{
		"iss":                msIssuer(),
		"sub":                "s",
		"oid":                "o",
		"tid":                msTenantID,
		"aud":                "client-id",
		"iat":                now.Add(-2 * time.Hour).Unix(),
		"exp":                now.Add(-1 * time.Hour).Unix(),
		"preferred_username": "u@x",
	})
	fp.tokenHandler = jsonHandler(map[string]any{"id_token": idToken})
	fp.jwksHandler = rawHandler(http.StatusOK, "application/json", key.JWKJSON)

	exch := NewMicrosoft(MicrosoftConfig{
		ClientID:     "client-id",
		ClientSecret: "x",
		TokenURL:     fp.URL("/token"),
		JWKSURL:      fp.URL("/jwks"),
		IssuerFormat: "https://login.test/%s/v2.0",
		Now:          nowFunc(now),
	})
	_, err := exch.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://x"})
	if err == nil || !errors.Is(err, ErrIdentityVerification) {
		t.Fatalf("want ErrIdentityVerification, got %v", err)
	}
}

func TestMicrosoft_VerifiedEmailFalse(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 5, 3, 12, 0, 0, 0, time.UTC)
	key := newTestKey(t, "kid-MS")
	fp := newFakeProvider(t)
	idToken := key.signIDToken(t, map[string]any{
		"iss":                msIssuer(),
		"sub":                "s",
		"oid":                "o",
		"tid":                msTenantID,
		"aud":                "client-id",
		"iat":                now.Unix(),
		"exp":                now.Add(5 * time.Minute).Unix(),
		"preferred_username": "u@x.com",
		"verified_email":     false,
	})
	fp.tokenHandler = jsonHandler(map[string]any{"id_token": idToken})
	fp.jwksHandler = rawHandler(http.StatusOK, "application/json", key.JWKJSON)

	exch := NewMicrosoft(MicrosoftConfig{
		ClientID:     "client-id",
		ClientSecret: "x",
		TokenURL:     fp.URL("/token"),
		JWKSURL:      fp.URL("/jwks"),
		IssuerFormat: "https://login.test/%s/v2.0",
		Now:          nowFunc(now),
	})
	_, err := exch.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://x"})
	if err == nil || !errors.Is(err, ErrEmailNotVerified) {
		t.Fatalf("want ErrEmailNotVerified, got %v", err)
	}
}

// msExchangeWith mints a Microsoft id_token from claims and runs Exchange
// against an exchanger built from cfgMut (applied over the shared test defaults).
// It returns the resulting Identity and error so a caller asserts the nOAuth
// email-trust outcome.
func msExchangeWith(t *testing.T, claims map[string]any, cfgMut func(*MicrosoftConfig)) (*Identity, error) {
	t.Helper()
	now := time.Date(2026, 5, 3, 12, 0, 0, 0, time.UTC)
	key := newTestKey(t, "kid-MS")
	fp := newFakeProvider(t)
	const clientID = "ms-client-id"
	base := map[string]any{
		"iss": msIssuer(), "sub": "s", "oid": "o", "tid": msTenantID,
		"aud": clientID, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"preferred_username": "victim@contoso.com",
	}
	for k, v := range claims {
		base[k] = v
	}
	fp.tokenHandler = jsonHandler(map[string]any{"id_token": key.signIDToken(t, base)})
	fp.jwksHandler = rawHandler(http.StatusOK, "application/json", key.JWKJSON)

	cfg := MicrosoftConfig{
		ClientID:     clientID,
		ClientSecret: "secret",
		TokenURL:     fp.URL("/token"),
		JWKSURL:      fp.URL("/jwks"),
		IssuerFormat: "https://login.test/%s/v2.0",
		Now:          nowFunc(now),
	}
	if cfgMut != nil {
		cfgMut(&cfg)
	}
	return NewMicrosoft(cfg).Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://app/cb"})
}

// TestMicrosoft_NOAuth_EmailTrust is the hardening matrix: a multi-tenant token
// (no tenant pin) is trusted only when it proves email-domain-owner verification
// (xms_edov==true); pinning the tenant (single id or allow-list) trusts it
// regardless. A non-standard verified_email==true is NOT trusted on its own,
// though an explicit verified_email==false still hard-rejects.
func TestMicrosoft_NOAuth_EmailTrust(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		claims  map[string]any
		cfgMut  func(*MicrosoftConfig)
		wantErr error // nil = success
	}{
		{"xms_edov bool true", map[string]any{"xms_edov": true}, nil, nil},
		{"xms_edov string true", map[string]any{"xms_edov": "true"}, nil, nil},
		{"xms_edov string false", map[string]any{"xms_edov": "false"}, nil, ErrEmailNotVerified},
		{"xms_edov bool false", map[string]any{"xms_edov": false}, nil, ErrEmailNotVerified},
		{"xms_edov absent, no pin", map[string]any{}, nil, ErrEmailNotVerified},
		{"verified_email true is NOT trusted alone", map[string]any{"verified_email": true}, nil, ErrEmailNotVerified},
		{"verified_email false hard-rejects despite xms_edov", map[string]any{"verified_email": false, "xms_edov": true}, nil, ErrEmailNotVerified},
		{
			"tenant pinned trusts without xms_edov",
			map[string]any{},
			func(c *MicrosoftConfig) { c.TenantID = msTenantID },
			nil,
		},
		{
			// The token tid is msTenantID; a differently-cased pin still matches
			// (Azure tids are GUIDs, compared case-insensitively).
			"tenant pin case-insensitive",
			map[string]any{},
			func(c *MicrosoftConfig) { c.TenantID = "TENANT-UUID" },
			nil,
		},
		{
			"allow-list case-insensitive match",
			map[string]any{},
			func(c *MicrosoftConfig) { c.AllowedTenants = []string{"TENANT-UUID"} },
			nil,
		},
		{
			"tenant pin mismatch rejected",
			map[string]any{},
			func(c *MicrosoftConfig) { c.TenantID = "other-tenant" },
			ErrIdentityVerification,
		},
		{
			"allow-list match trusts without xms_edov",
			map[string]any{},
			func(c *MicrosoftConfig) { c.AllowedTenants = []string{"someone-else", msTenantID} },
			nil,
		},
		{
			"allow-list miss rejected",
			map[string]any{},
			func(c *MicrosoftConfig) { c.AllowedTenants = []string{"someone-else"} },
			ErrIdentityVerification,
		},
		{
			// Union semantics: both configured, tid equals tenant_id → accepted.
			"both set, tid matches tenant_id",
			map[string]any{},
			func(c *MicrosoftConfig) {
				c.TenantID = msTenantID
				c.AllowedTenants = []string{"someone-else"}
			},
			nil,
		},
		{
			// Union semantics: both configured, tid is in allow-list (not tenant_id) → accepted.
			"both set, tid matches allow-list",
			map[string]any{},
			func(c *MicrosoftConfig) {
				c.TenantID = "other-tenant"
				c.AllowedTenants = []string{msTenantID}
			},
			nil,
		},
		{
			// Union semantics: both configured, tid matches neither → rejected.
			"both set, tid matches neither",
			map[string]any{},
			func(c *MicrosoftConfig) {
				c.TenantID = "other-tenant"
				c.AllowedTenants = []string{"someone-else"}
			},
			ErrIdentityVerification,
		},
		{
			"meta tenant_id common is not a pin",
			map[string]any{},
			func(c *MicrosoftConfig) { c.TenantID = "common" },
			ErrEmailNotVerified,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			id, err := msExchangeWith(t, tc.claims, tc.cfgMut)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("want success, got %v", err)
				}
				if id.Email != "victim@contoso.com" || !id.EmailVerified {
					t.Fatalf("bad identity: %+v", id)
				}
				return
			}
			if err == nil || !errors.Is(err, tc.wantErr) {
				t.Fatalf("want %v, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestMicrosoft_TokenEndpoint400(t *testing.T) {
	t.Parallel()
	fp := newFakeProvider(t)
	fp.tokenHandler = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}
	exch := NewMicrosoft(MicrosoftConfig{
		ClientID:     "x",
		ClientSecret: "y",
		TokenURL:     fp.URL("/token"),
		JWKSURL:      fp.URL("/jwks"),
		IssuerFormat: "https://login.test/%s/v2.0",
	})
	_, err := exch.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://x"})
	if err == nil || !errors.Is(err, ErrCodeExchangeFailed) {
		t.Fatalf("want ErrCodeExchangeFailed, got %v", err)
	}
}

// microsoftAnswers is what Exchange makes of a token with these claims. The directory is msTenantID unless they name
// another.
func microsoftAnswers(t *testing.T, claims map[string]any, change func(*MicrosoftConfig)) func(allowUnverified bool) (*Identity, error) {
	t.Helper()
	p := newProviderWithToken(t)
	p.gives(t, microsoftClaims(claims))
	cfg := MicrosoftConfig{
		ClientID: providerClient, ClientSecret: "secret-1", IssuerFormat: "https://login.test/%s/v2.0",
		TokenURL: p.URL("/token"), JWKSURL: p.URL("/jwks"), Now: nowFunc(providerNow),
	}
	if change != nil {
		change(&cfg)
	}
	microsoft := NewMicrosoft(cfg)
	return func(allow bool) (*Identity, error) { return providerRedeems(microsoft, allow) }
}

// microsoftClaims completes claims with the directory and the issuer that belongs to it.
func microsoftClaims(claims map[string]any) map[string]any {
	all := map[string]any{"tid": msTenantID, "oid": providerAccount, "sub": "of-this-app-alone"}
	maps.Copy(all, claims)
	all["iss"] = fmt.Sprintf("https://login.test/%s/v2.0", all["tid"])
	return all
}

// microsoftUnverified are the answers whose address no directory vouches for, the same for the page and for the kit.
func microsoftUnverified() []providerAnswer {
	return []providerAnswer{
		{
			name: "proved by the directory", claims: map[string]any{"email": "Alice@Acme.example", "xms_edov": true},
			email: "alice@acme.example", verified: true,
		},
		{
			name: "not proved by the directory", claims: map[string]any{"email": "alice@acme.example"},
			email: "alice@acme.example", refused: ErrEmailNotVerified,
		},
		{
			name: "the token's own word for it", claims: map[string]any{"email": "alice@acme.example", "verified_email": true},
			email: "alice@acme.example", refused: ErrEmailNotVerified,
		},
		{
			name:   "verified_email false beside a proved domain",
			claims: map[string]any{"email": "alice@acme.example", "verified_email": false, "xms_edov": true},
			email:  "alice@acme.example", refused: ErrEmailNotVerified,
		},
		{name: "no address", claims: nil, refused: ErrIdentityVerification},
		{
			name: "a sign-in name that is no address", claims: map[string]any{"preferred_username": "alice", "xms_edov": true},
			refused: ErrIdentityVerification,
		},
	}
}

func TestMicrosoftExchangeAllowUnverified(t *testing.T) {
	t.Parallel()
	for _, c := range microsoftUnverified() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			c.holds(t, microsoftAnswers(t, c.claims, nil))
		})
	}
}

// microsoftOrganisation is one answer of a directory and the domain it proves.
type microsoftOrganisation struct {
	name   string
	claims map[string]any
	pinned bool
	want   string
}

// microsoftOrganisations are the same for the page and for the kit.
func microsoftOrganisations() []microsoftOrganisation {
	return []microsoftOrganisation{
		{name: "proved", claims: map[string]any{"email": "Alice@Acme.example", "xms_edov": true}, want: "acme.example"},
		{name: "proved, as a word", claims: map[string]any{"email": "alice@acme.example", "xms_edov": "true"}, want: "acme.example"},
		{name: "not proved", claims: map[string]any{"email": "alice@acme.example", "xms_edov": false}},
		{name: "nothing said of it", claims: map[string]any{"email": "alice@acme.example"}},
		{name: "pinned only", claims: map[string]any{"email": "alice@acme.example"}, pinned: true},
		{name: "pinned and proved", claims: map[string]any{"email": "alice@acme.example", "xms_edov": true}, pinned: true, want: "acme.example"},
		{name: "a private account", claims: map[string]any{
			"tid": microsoftPrivateTenant, "email": "alice@acme.example", "xms_edov": true,
		}},
		{name: "a private account, in capitals", claims: map[string]any{
			"tid": strings.ToUpper(microsoftPrivateTenant), "email": "alice@acme.example", "xms_edov": true,
		}},
		{name: "proved, and the address is not", claims: map[string]any{
			"email": "alice@acme.example", "xms_edov": true, "verified_email": false,
		}},
		{name: "no address", claims: map[string]any{"xms_edov": true}},
		{name: "signed in with the directory, by its issuer", claims: map[string]any{
			"email": "alice@acme.example", "xms_edov": true, "idp": fmt.Sprintf("https://login.test/%s/v2.0", msTenantID),
		}, want: "acme.example"},
		{name: "signed in with the directory, by its other name", claims: map[string]any{
			"email": "alice@acme.example", "xms_edov": true, "idp": "https://sts.windows.net/" + msTenantID + "/",
		}, want: "acme.example"},
		// Whoever opened the directory asked these in. Microsoft vouches for their addresses, and the directory runs none
		// of the accounts.
		{name: "a guest with a private account", claims: map[string]any{
			"email": "alice@acme.example", "xms_edov": true, "idp": "https://sts.windows.net/" + microsoftPrivateTenant + "/",
		}},
		{name: "a guest with a private account, by its short name", claims: map[string]any{
			"email": "alice@acme.example", "xms_edov": true, "idp": "live.com",
		}},
		{name: "a guest from Google", claims: map[string]any{
			"email": "alice@acme.example", "xms_edov": true, "idp": "google.com",
		}},
		{name: "a guest with a code by mail", claims: map[string]any{
			"email": "alice@acme.example", "xms_edov": true, "idp": "mail",
		}},
		{name: "a guest from another directory", claims: map[string]any{
			"email": "alice@acme.example", "xms_edov": true, "idp": "https://sts.windows.net/00000000-0000-0000-0000-00000000beta/",
		}},
		{name: "a guest in a directory the project pinned", claims: map[string]any{
			"email": "alice@acme.example", "xms_edov": true, "idp": "live.com",
		}, pinned: true},
	}
}

func TestMicrosoftExchangeOrganisation(t *testing.T) {
	t.Parallel()
	for _, c := range microsoftOrganisations() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ask := microsoftAnswers(t, c.claims, func(cfg *MicrosoftConfig) {
				if c.pinned {
					cfg.TenantID = msTenantID
				}
			})
			id, err := ask(true)
			require.NoError(t, err)
			assert.Equal(t, c.want, id.OrganisationDomain)
			if c.pinned {
				assert.True(t, id.EmailVerified, "a directory the project pinned makes the address verified")
			}
		})
	}
}

func TestMicrosoftIdentityWithoutASubject(t *testing.T) {
	t.Parallel()
	_, err := microsoftIdentity(&microsoftIDClaims{Email: "alice@acme.example"}, true, true)
	require.ErrorIs(t, err, ErrIdentityVerification)
	assert.NotContains(t, err.Error(), "alice")
}

// microsoftKeyFor is a document with one key that signs for an issuer. Nil is a key that names none.
func microsoftKeyFor(t *testing.T, key *testKey, issuer any) http.HandlerFunc {
	t.Helper()
	var document struct {
		Keys []map[string]any `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(key.JWKJSON, &document))
	require.Len(t, document.Keys, 1)
	if issuer != nil {
		document.Keys[0]["issuer"] = issuer
	}
	return jsonHandler(document)
}

// TestMicrosoftKeysOfAnotherIssuer holds a key to the issuer it is published for, at the page and in the kit. All of
// Microsoft's keys are in one document, those of private accounts beside those of the directories.
func TestMicrosoftKeysOfAnotherIssuer(t *testing.T) {
	t.Parallel()
	const format = "https://login.test/%s/v2.0"
	every, private := fmt.Sprintf(format, "{tenantid}"), fmt.Sprintf(format, microsoftPrivateTenant)
	for name, c := range map[string]struct {
		directory string
		signsFor  any
		refused   bool
	}{
		"every directory":                         {directory: msTenantID, signsFor: every},
		"every directory, in other letters":       {directory: msTenantID, signsFor: fmt.Sprintf(format, "{tenantId}")},
		"this directory":                          {directory: msTenantID, signsFor: fmt.Sprintf(format, msTenantID)},
		"it names none":                           {directory: msTenantID},
		"private accounts, for a private account": {directory: microsoftPrivateTenant, signsFor: private},
		"private accounts, for a directory":       {directory: msTenantID, signsFor: private, refused: true},
		"another directory":                       {directory: msTenantID, signsFor: fmt.Sprintf(format, "another"), refused: true},
		"every directory of another cloud":        {directory: msTenantID, signsFor: "https://login.elsewhere.test/{tenantid}/v2.0", refused: true},
		"it names nobody":                         {directory: msTenantID, signsFor: "", refused: true},
		"it names no text":                        {directory: msTenantID, signsFor: 7, refused: true},
	} {
		p := newProviderWithToken(t)
		p.jwksHandler = microsoftKeyFor(t, p.key, c.signsFor)
		claims := microsoftClaims(map[string]any{"tid": c.directory, "email": "alice@acme.example", "xms_edov": true})
		p.gives(t, claims)
		check := func(t *testing.T, err error) {
			t.Helper()
			if c.refused {
				require.ErrorIs(t, err, ErrIdentityVerification)
				require.NotErrorIs(t, err, ErrUnreachable)
				return
			}
			require.NoError(t, err)
		}
		t.Run(name+", at the page", func(t *testing.T) {
			t.Parallel()
			_, err := providerRedeems(NewMicrosoft(MicrosoftConfig{
				ClientID: providerClient, ClientSecret: "secret-1", IssuerFormat: format,
				TokenURL: p.URL("/token"), JWKSURL: p.URL("/jwks"), Now: nowFunc(providerNow),
			}), false)
			check(t, err)
		})
		t.Run(name+", in the kit", func(t *testing.T) {
			t.Parallel()
			_, err := NewNativeVerifier(NativeVerifierConfig{MicrosoftJWKSURL: p.URL("/jwks"), Now: nowFunc(providerNow)}).
				Verify(t.Context(), NativeVerifyParams{
					Provider: "microsoft", IDToken: p.token(t, claims), Audiences: []string{providerClient}, MicrosoftIssuerFormat: format,
				})
			check(t, err)
		})
	}
}
