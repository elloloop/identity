package oauth

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGitHub_ExchangeSuccess(t *testing.T) {
	t.Parallel()
	fp := newFakeProvider(t)
	fp.tokenHandler = jsonHandler(map[string]any{
		"access_token": "gho_xxx",
		"token_type":   "bearer",
		"scope":        "user:email",
	})
	fp.userHandler = jsonHandler(map[string]any{
		"id":         98765,
		"login":      "octocat",
		"name":       "The Octocat",
		"avatar_url": "https://gh/avatar.png",
		"email":      "public@github.com", // public profile email; should be ignored when /emails has primary
	})
	fp.emailHandler = jsonHandler([]map[string]any{
		{"email": "secondary@example.com", "primary": false, "verified": true},
		{"email": "primary@example.com", "primary": true, "verified": true},
		{"email": "junk@example.com", "primary": false, "verified": false},
	})

	exch := newGitHubForTest(fp)
	id, err := exch.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://x"})
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if id.Email != "primary@example.com" {
		t.Errorf("email = %q, want primary@example.com", id.Email)
	}
	if id.ProviderUserID != "98765" {
		t.Errorf("provider id = %q", id.ProviderUserID)
	}
	if id.Provider != "github" {
		t.Errorf("provider = %q", id.Provider)
	}
	if id.Name != "The Octocat" {
		t.Errorf("name = %q", id.Name)
	}
}

func newGitHubForTest(fp *fakeProvider) Exchanger {
	return NewGitHub(GitHubConfig{
		ClientID:     "id",
		ClientSecret: "sec",
		TokenURL:     fp.URL("/token"),
		UserURL:      fp.URL("/user"),
		UserMailURL:  fp.URL("/user/emails"),
	})
}

func TestGitHub_UsesFirstVerifiedWhenPrimaryUnverified(t *testing.T) {
	t.Parallel()
	fp := newFakeProvider(t)
	fp.tokenHandler = jsonHandler(map[string]any{"access_token": "tok"})
	fp.userHandler = jsonHandler(map[string]any{
		"id":    3,
		"login": "u",
		"email": "public@example.com",
	})
	fp.emailHandler = jsonHandler([]map[string]any{
		{"email": "primary@example.com", "primary": true, "verified": false},
		{"email": "Second@Example.com", "primary": false, "verified": true},
		{"email": "third@example.com", "primary": false, "verified": true},
	})
	id, err := newGitHubForTest(fp).Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://x"})
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if id.Email != "second@example.com" {
		t.Errorf("email = %q, want second@example.com", id.Email)
	}
}

func TestGitHub_ProfileEmailNeverUsedWithoutVerifiedAddress(t *testing.T) {
	t.Parallel()
	fp := newFakeProvider(t)
	fp.tokenHandler = jsonHandler(map[string]any{"access_token": "tok"})
	fp.userHandler = jsonHandler(map[string]any{
		"id":    1,
		"login": "u",
		"email": "victim@example.com",
	})
	fp.emailHandler = jsonHandler([]map[string]any{
		{"email": "victim@example.com", "primary": true, "verified": false},
	})
	id, err := newGitHubForTest(fp).Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://x"})
	if !errors.Is(err, ErrEmailNotVerified) {
		t.Fatalf("want ErrEmailNotVerified, got id=%+v err=%v", id, err)
	}
}

func TestGitHub_EmailsUnavailableRejected(t *testing.T) {
	t.Parallel()
	fp := newFakeProvider(t)
	fp.tokenHandler = jsonHandler(map[string]any{"access_token": "tok"})
	fp.userHandler = jsonHandler(map[string]any{
		"id":    1,
		"login": "u",
		"email": "victim@example.com",
	})
	fp.emailHandler = func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}
	id, err := newGitHubForTest(fp).Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://x"})
	if !errors.Is(err, ErrIdentityVerification) {
		t.Fatalf("want ErrIdentityVerification, got id=%+v err=%v", id, err)
	}
}

func TestGitHub_NoEmailsRejected(t *testing.T) {
	t.Parallel()
	fp := newFakeProvider(t)
	fp.tokenHandler = jsonHandler(map[string]any{"access_token": "tok"})
	fp.userHandler = jsonHandler(map[string]any{
		"id":    1,
		"login": "u",
		"email": "victim@example.com",
	})
	fp.emailHandler = jsonHandler([]map[string]any{})
	id, err := newGitHubForTest(fp).Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://x"})
	if !errors.Is(err, ErrEmailNotVerified) {
		t.Fatalf("want ErrEmailNotVerified, got id=%+v err=%v", id, err)
	}
}

func TestGitHub_TokenError(t *testing.T) {
	t.Parallel()
	fp := newFakeProvider(t)
	fp.tokenHandler = jsonHandler(map[string]any{
		"error":             "bad_verification_code",
		"error_description": "the code is bad",
	})
	exch := newGitHubForTest(fp)
	_, err := exch.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://x"})
	if err == nil || !errors.Is(err, ErrCodeExchangeFailed) {
		t.Fatalf("want ErrCodeExchangeFailed, got %v", err)
	}
}

func TestGitHub_TokenEndpoint500(t *testing.T) {
	t.Parallel()
	fp := newFakeProvider(t)
	fp.tokenHandler = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}
	exch := newGitHubForTest(fp)
	_, err := exch.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://x"})
	if err == nil || !errors.Is(err, ErrCodeExchangeFailed) {
		t.Fatalf("want ErrCodeExchangeFailed, got %v", err)
	}
}

func TestGitHub_UserEndpointFailure(t *testing.T) {
	t.Parallel()
	fp := newFakeProvider(t)
	fp.tokenHandler = jsonHandler(map[string]any{"access_token": "tok"})
	fp.userHandler = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}
	exch := newGitHubForTest(fp)
	_, err := exch.Exchange(context.Background(), ExchangeParams{Code: "code", RedirectURI: "https://x"})
	if err == nil || !errors.Is(err, ErrIdentityVerification) {
		t.Fatalf("want ErrIdentityVerification, got %v", err)
	}
}

// githubOfTest is GitHub with an account that is all right, until a test changes one of its answers.
func githubOfTest(t *testing.T) *fakeProvider {
	t.Helper()
	fp := newFakeProvider(t)
	fp.tokenHandler = jsonHandler(map[string]any{"access_token": "access-1"})
	fp.userHandler = jsonHandler(map[string]any{"id": 7, "login": "alice7", "email": "alice@acme.example"})
	fp.emailHandler = jsonHandler([]map[string]any{{"email": "Alice@Acme.example", "primary": true, "verified": true}})
	return fp
}

func TestGitHubExchangeAllowUnverified(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		emails  http.HandlerFunc
		refused error
	}{
		"no verified address": {
			jsonHandler([]map[string]any{{"email": "alice@acme.example", "primary": true, "verified": false}}),
			ErrEmailNotVerified,
		},
		"no address at all":         {jsonHandler([]map[string]any{}), ErrEmailNotVerified},
		"the list refused with 403": {rawHandler(403, "application/json", []byte(`{}`)), ErrIdentityVerification},
		"the list refused with 404": {rawHandler(404, "application/json", []byte(`{}`)), ErrIdentityVerification},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fp := githubOfTest(t)
			fp.emailHandler = c.emails

			id, err := providerRedeems(newGitHubForTest(fp), true)
			require.NoError(t, err)
			assert.Equal(t, &Identity{ProviderUserID: "7", Name: "alice7", Provider: "github"}, id,
				"the address of the profile is not used")

			_, err = providerRedeems(newGitHubForTest(fp), false)
			require.ErrorIs(t, err, c.refused)
			assert.NotContains(t, err.Error(), "alice")
		})
	}

	t.Run("a verified address", func(t *testing.T) {
		t.Parallel()
		id, err := providerRedeems(newGitHubForTest(githubOfTest(t)), true)
		require.NoError(t, err)
		assert.Equal(t, &Identity{
			ProviderUserID: "7", Name: "alice7", Provider: "github", Email: "alice@acme.example", EmailVerified: true,
		}, id)
	})
}

func TestGitHubExchangeErrors(t *testing.T) {
	t.Parallel()
	down := rawHandler(503, "text/plain", nil)
	tooOften := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.WriteHeader(http.StatusForbidden)
	}
	says := func(code string) http.HandlerFunc {
		return jsonHandler(map[string]any{"error": code, "error_description": "code-1 was wrong"})
	}
	for name, c := range map[string]struct {
		change func(*fakeProvider)
		// The error of today, and the one beside it that says whose fault it is. Nil: neither ErrUnreachable nor
		// ErrClientRefused.
		is, beside error
	}{
		"503 for the code":      {func(p *fakeProvider) { p.tokenHandler = down }, ErrCodeExchangeFailed, ErrUnreachable},
		"503 for the account":   {func(p *fakeProvider) { p.userHandler = down }, ErrIdentityVerification, ErrUnreachable},
		"503 for the addresses": {func(p *fakeProvider) { p.emailHandler = down }, ErrIdentityVerification, ErrUnreachable},
		"the account breaks off": {
			func(p *fakeProvider) { p.userHandler = providerBreaksOff }, ErrIdentityVerification, ErrUnreachable,
		},
		"asked too often for the addresses": {
			func(p *fakeProvider) { p.emailHandler = tooOften }, ErrIdentityVerification, ErrUnreachable,
		},
		"no JSON for the code": {
			func(p *fakeProvider) { p.tokenHandler = rawHandler(200, "text/html", []byte("code-1")) },
			ErrCodeExchangeFailed, ErrUnreachable,
		},
		"a wrong client secret": {
			func(p *fakeProvider) { p.tokenHandler = says("incorrect_client_credentials") },
			ErrCodeExchangeFailed, ErrClientRefused,
		},
		"a code it does not know": {
			func(p *fakeProvider) { p.tokenHandler = says("bad_verification_code") }, ErrCodeExchangeFailed, nil,
		},
		"an error that is no known word": {
			func(p *fakeProvider) { p.tokenHandler = says("code-1 is odd") }, ErrCodeExchangeFailed, nil,
		},
		"a token that is not taken": {
			func(p *fakeProvider) { p.userHandler = rawHandler(401, "application/json", nil) }, ErrIdentityVerification, nil,
		},
		"the account withheld": {
			func(p *fakeProvider) { p.userHandler = rawHandler(403, "application/json", nil) }, ErrIdentityVerification, nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fp := githubOfTest(t)
			c.change(fp)
			id, err := providerRedeems(newGitHubForTest(fp), true)
			assert.Nil(t, id)
			require.ErrorIs(t, err, c.is)
			assert.NotContains(t, err.Error(), "code-1")
			for _, kind := range []error{ErrUnreachable, ErrClientRefused} {
				if errors.Is(c.beside, kind) {
					assert.ErrorIs(t, err, kind)
				} else {
					assert.NotErrorIs(t, err, kind)
				}
			}
		})
	}
}
