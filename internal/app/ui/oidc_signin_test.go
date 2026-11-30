package ui

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
)

func TestOIDCSignInHandlerServesALockedDownPage(t *testing.T) {
	h := OIDCSignInHandler(&config.Config{}, scopeOptions{}, service.ReturnAllowlist{})
	for _, project := range []string{"proj-google", "default"} {
		req := httptest.NewRequest(http.MethodGet, service.OIDCSignInPagePath+"?request_id=private-request", nil)
		req = req.WithContext(service.WithProjectScope(req.Context(), &service.ProjectScope{ProjectID: project}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d", rec.Code)
		}
		for header, want := range map[string]string{
			"Cache-Control":          "no-store",
			"Referrer-Policy":        "no-referrer",
			"X-Frame-Options":        "DENY",
			"X-Content-Type-Options": "nosniff",
		} {
			if got := rec.Header().Get(header); got != want {
				t.Fatalf("%s = %q, want %q", header, got, want)
			}
		}
		body := rec.Body.String()
		want := `"passwordLoginEnabled":true`
		if project == "proj-google" {
			want = `"passwordLoginEnabled":false`
		}
		if !strings.Contains(body, want) || !strings.Contains(body, `id="oidc-config"`) {
			t.Fatal("the request's sign-in options are not injected")
		}
		if strings.Contains(body, "private-request") {
			t.Fatal("the request identifier is reflected into the HTML")
		}
		csp := rec.Header().Get("Content-Security-Policy")
		for _, directive := range []string{"default-src 'none'", "frame-ancestors 'none'", "form-action 'none'", "base-uri 'none'", "connect-src 'self'"} {
			if !strings.Contains(csp, directive) {
				t.Fatalf("CSP %q lacks %q", csp, directive)
			}
		}
		for _, directive := range strings.Split(csp, ";") {
			if strings.HasPrefix(strings.TrimSpace(directive), "script-src") && (strings.Contains(directive, "'unsafe-inline'") || strings.Contains(directive, "'unsafe-eval'") || !strings.Contains(directive, "'nonce-")) {
				t.Fatalf("script-src must admit scripts by nonce alone: %s", directive)
			}
		}
		nonces := regexp.MustCompile(`<script nonce="([^"]+)"`).FindAllStringSubmatch(body, -1)
		if len(nonces) != 2 {
			t.Fatalf("want the config and the page script, each with a nonce; got %d", len(nonces))
		}
		for _, n := range nonces {
			if !strings.Contains(csp, "'nonce-"+n[1]+"'") {
				t.Fatal("a script's nonce does not match the CSP")
			}
		}
		if strings.Count(body, "<script") != len(nonces) {
			t.Fatal("a script runs without the response's nonce")
		}
	}
}

func TestOIDCSignInHandlerNoncesAreFreshPerResponse(t *testing.T) {
	h := OIDCSignInHandler(&config.Config{}, allEnabled(), service.ReturnAllowlist{})
	seen := map[string]bool{}
	for range 3 {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, service.OIDCSignInPagePath, nil))
		csp := rec.Header().Get("Content-Security-Policy")
		if seen[csp] {
			t.Fatal("a nonce was reused")
		}
		seen[csp] = true
	}
}

func TestOIDCSignInConfigurationEscapesOperatorText(t *testing.T) {
	cfg := &config.Config{AssuranceEnabled: true, AssuranceWebProvider: config.AssuranceWebProviderTurnstile, AssuranceTurnstileSiteKey: `</script><script>alert(1)</script>"'&`, AssuranceEnforcePasswordLogin: true}
	h := OIDCSignInHandler(cfg, allEnabled(), service.ReturnAllowlist{})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, service.OIDCSignInPagePath, nil))
	body := rec.Body.String()
	if strings.Contains(body, `</script><script>alert(1)</script>`) || !strings.Contains(body, `</script>`) || !strings.Contains(body, `&`) {
		t.Fatal("operator text must stay inside inert JSON")
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "frame-src https://challenges.cloudflare.com") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("a configured CAPTCHA needs its one frame origin and nothing more: %s", csp)
	}
}

func TestOIDCSignInProviderNamesAreInertJSON(t *testing.T) {
	opts := stubOptions{opts: service.HostedUIOptions{PasswordLoginEnabled: true, OAuthProviders: []service.HostedUIProvider{{Key: `x</script><script>alert(1)</script>`, StartOrigin: `https://hub.example.test"onload="`}}}}
	rec := httptest.NewRecorder()
	OIDCSignInHandler(&config.Config{}, opts, service.ReturnAllowlist{}).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, service.OIDCSignInPagePath, nil))
	body := rec.Body.String()
	if strings.Contains(body, `x</script>`) || strings.Contains(body, `"onload="`) {
		t.Fatal("provider data broke out of the configuration")
	}
}

func TestOIDCSignInHostedSocialReturnPolicy(t *testing.T) {
	allow, err := service.ParseReturnAllowlist("https://auth.example.test" + service.OIDCSignInPagePath)
	if err != nil {
		t.Fatal(err)
	}
	for address, enabled := range map[string]bool{
		"https://auth.example.test" + service.OIDCSignInPagePath:  true,
		"https://other.example.test" + service.OIDCSignInPagePath: false,
		"http://auth.example.test" + service.OIDCSignInPagePath:   false,
	} {
		rec := httptest.NewRecorder()
		OIDCSignInHandler(&config.Config{}, allEnabled(), allow).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, address, nil))
		want := `"hostedOAuthEnabled":false`
		if enabled {
			want = `"hostedOAuthEnabled":true`
		}
		if !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("%s: want %s", address, want)
		}
	}
}

func TestOIDCPagesRefuseEverythingButGet(t *testing.T) {
	for name, h := range map[string]http.Handler{
		"sign-in":    OIDCSignInHandler(&config.Config{}, allEnabled(), service.ReturnAllowlist{}),
		"signed-out": OIDCSignedOutHandler(),
	} {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(method, service.OIDCSignInPagePath, nil))
			if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodGet {
				t.Fatalf("%s %s: status %d", name, method, rec.Code)
			}
		}
	}
}

func TestOIDCSignedOutPageRunsNoScript(t *testing.T) {
	rec := httptest.NewRecorder()
	OIDCSignedOutHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, service.OIDCSignedOutPagePath, nil))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "<script") {
		t.Fatal("the signed-out page must be static")
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if strings.Contains(csp, "script-src") || !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("CSP %q", csp)
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("the signed-out page must not be framed or cached")
	}
}

func TestOIDCSignInPageKeepsTheTokenOutOfStorageAndURLs(t *testing.T) {
	page, err := oidcFS.ReadFile("oidc_assets/signin.html")
	if err != nil {
		t.Fatal(err)
	}
	body := string(page)
	for _, forbidden := range []string{"localStorage", "document.cookie", "innerHTML", "eval(", "access_token="} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("the page uses %s", forbidden)
		}
	}
	if strings.Count(body, "<!--IDENTITY_OIDC_CONFIG-->") != 1 || strings.Count(body, "<script") != 1 {
		t.Fatal("the page must have one placeholder and one script, so every script gets the nonce")
	}
	if !strings.Contains(body, "credentials: 'omit'") || !strings.Contains(body, "redirect: 'error'") {
		t.Fatal("RPCs must send no cookie and follow no redirect")
	}
}
