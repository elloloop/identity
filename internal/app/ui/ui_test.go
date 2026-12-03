package ui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/elloloop/identity/internal/service"
)

// stubOptions is a fixed OptionsSource for handler tests.
type stubOptions struct{ opts service.HostedUIOptions }

func (s stubOptions) HostedUIOptions(context.Context, string) service.HostedUIOptions { return s.opts }

// allEnabled is the zero-friction default most tests use: password login +
// signup on, no providers.
func allEnabled() OptionsSource {
	return stubOptions{opts: service.HostedUIOptions{PasswordLoginEnabled: true, PasswordSignupEnabled: true}}
}

func serveIndex(t *testing.T, h http.Handler, mutate func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/auth/", nil)
	if mutate != nil {
		mutate(req)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// TestHandler_ServesEmbeddedIndex exercises the static UI handler: a GET
// under /auth/ resolves the embedded index.html and returns it. This is the
// only reachable path — the fs.Sub error branch cannot trigger because the
// static tree is embedded at build time.
func TestHandler_ServesEmbeddedIndex(t *testing.T) {
	rec := serveIndex(t, Handler(allEnabled(), false), nil)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /auth/: status = %d, want 200", rec.Code)
	}
	if rec.Body.Len() == 0 {
		t.Fatal("GET /auth/: empty body, want embedded index.html content")
	}
}

// The dynamic page carries per-project options that can change at runtime,
// so it must never be cached.
func TestHandler_IndexIsUncacheable(t *testing.T) {
	rec := serveIndex(t, Handler(allEnabled(), false), nil)

	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
}

// TestHandler_InjectsServerConfig confirms the handler renders the resolved
// sign-in options into the page so the SPA renders exactly what the server
// enables (hide signup, hide the password form, list providers).
func TestHandler_InjectsServerConfig(t *testing.T) {
	cases := []struct {
		name   string
		opts   service.HostedUIOptions
		hosted bool
		want   []string
	}{
		{
			name: "password only",
			opts: service.HostedUIOptions{PasswordLoginEnabled: true, PasswordSignupEnabled: true},
			want: []string{
				`"passwordLoginEnabled":true`,
				`"passwordSignupEnabled":true`,
				`"oauthProviders":[]`,
				`"hostedOAuthEnabled":false`,
			},
		},
		{
			name: "signup disabled",
			opts: service.HostedUIOptions{PasswordLoginEnabled: true},
			want: []string{`"passwordSignupEnabled":false`, `"usernameSignupEnabled":false`, `"usernameLoginEnabled":false`},
		},
		{
			name: "username accounts",
			opts: service.HostedUIOptions{PasswordLoginEnabled: true, UsernameSignupEnabled: true, UsernameLoginEnabled: true},
			want: []string{`"passwordSignupEnabled":false`, `"usernameSignupEnabled":true`, `"usernameLoginEnabled":true`},
		},
		{
			name: "providers with hosted flow on",
			opts: service.HostedUIOptions{OAuthProviders: []service.HostedUIProvider{
				{Key: "github"},
				{Key: "google", StartOrigin: "https://auth.hub.test", NeedsProjectKey: true},
			}},
			hosted: true,
			want: []string{
				`"passwordLoginEnabled":false`,
				`{"key":"github","startOrigin":"","needsProjectKey":false}`,
				`{"key":"google","startOrigin":"https://auth.hub.test","needsProjectKey":true}`,
				`"hostedOAuthEnabled":true`,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := Handler(stubOptions{opts: tc.opts}, tc.hosted)
			body := serveIndex(t, h, nil).Body.String()
			for _, want := range tc.want {
				if !strings.Contains(body, want) {
					t.Errorf("rendered page missing injected %q", want)
				}
			}
		})
	}
}

// scopeOptions proves the page is rendered PER REQUEST: the options depend
// on the project scope the middleware injected into the request context.
type scopeOptions struct{}

func (scopeOptions) HostedUIOptions(ctx context.Context, _ string) service.HostedUIOptions {
	if sc := service.ProjectScopeFromContext(ctx); sc != nil && sc.ProjectID == "proj-google" {
		return service.HostedUIOptions{OAuthProviders: []service.HostedUIProvider{{Key: "google"}}}
	}
	return service.HostedUIOptions{PasswordLoginEnabled: true, PasswordSignupEnabled: true}
}

func TestHandler_RendersPerRequestProjectOptions(t *testing.T) {
	h := Handler(scopeOptions{}, true)

	withScope := serveIndex(t, h, func(r *http.Request) {
		ctx := service.WithProjectScope(r.Context(), &service.ProjectScope{ProjectID: "proj-google"})
		*r = *r.WithContext(ctx)
	}).Body.String()
	if !strings.Contains(withScope, `"key":"google"`) {
		t.Error("scoped request must render the project's provider list")
	}
	if !strings.Contains(withScope, `"passwordLoginEnabled":false`) {
		t.Error("scoped request must render the project's password policy")
	}

	unscoped := serveIndex(t, h, nil).Body.String()
	if !strings.Contains(unscoped, `"oauthProviders":[]`) {
		t.Error("unscoped request must not inherit another request's providers")
	}
	if !strings.Contains(unscoped, `"passwordLoginEnabled":true`) {
		t.Error("unscoped request must render the default options")
	}
}

// captchaOptions is a project whose page renders a Turnstile widget with
// siteKey and demands a token at sign-in.
func captchaOptions(siteKey string) OptionsSource {
	return stubOptions{opts: service.HostedUIOptions{
		PasswordLoginEnabled: true,
		Captcha:              service.HostedUICaptcha{Provider: "turnstile", SiteKey: siteKey, EnforceLogin: true},
	}}
}

// TestHandler_InjectsCaptchaConfig confirms the public CAPTCHA provider + site
// key reach the SPA from the request's project, only where a widget can render,
// and that the enforce flags follow the project: the sign-up widget renders
// exactly where the server will ask for a token, and no key leaks while the
// project has no CAPTCHA.
func TestHandler_InjectsCaptchaConfig(t *testing.T) {
	tests := []struct {
		name    string
		captcha service.HostedUICaptcha
		want    []string
		absent  string
	}{
		{
			name:    "a project with a widget that asks at login and sign-up",
			captcha: service.HostedUICaptcha{Provider: "turnstile", SiteKey: "0xSITEKEY", EnforceLogin: true, EnforceSignup: true},
			want: []string{
				`"captchaProvider":"turnstile"`, `"captchaSiteKey":"0xSITEKEY"`,
				`"captchaEnforceLogin":true`, `"captchaEnforceSignup":true`,
			},
		},
		{
			name:    "the enforce flags follow each flow",
			captcha: service.HostedUICaptcha{Provider: "turnstile", SiteKey: "0xSITEKEY", EnforceSignup: true},
			want:    []string{`"captchaEnforceLogin":false`, `"captchaEnforceSignup":true`},
		},
		{
			name:    "a project with no captcha injects none, whatever the server enforces",
			captcha: service.HostedUICaptcha{EnforceLogin: true, EnforceSignup: true},
			want:    []string{`"captchaProvider":""`, `"captchaSiteKey":""`, `"captchaEnforceLogin":false`, `"captchaEnforceSignup":false`},
			absent:  "0xSITEKEY",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := Handler(stubOptions{opts: service.HostedUIOptions{PasswordLoginEnabled: true, Captcha: tc.captcha}}, false)
			body := serveIndex(t, h, nil).Body.String()
			for _, want := range tc.want {
				if !strings.Contains(body, want) {
					t.Errorf("rendered page missing injected %q", want)
				}
			}
			if tc.absent != "" && strings.Contains(body, tc.absent) {
				t.Errorf("rendered page leaked %q", tc.absent)
			}
		})
	}
}

// Two projects on one server get their own widgets: the page renders what the
// request's project resolves, never another project's key.
func TestHandler_CaptchaFollowsTheRequestsProject(t *testing.T) {
	h := Handler(scopeCaptcha{}, false)
	a := serveIndex(t, h, inProjectScope("acme")).Body.String()
	b := serveIndex(t, h, inProjectScope("globex")).Body.String()
	none := serveIndex(t, h, nil).Body.String()
	if !strings.Contains(a, `"captchaSiteKey":"0xACME"`) || strings.Contains(a, "0xGLOBEX") {
		t.Errorf("acme's page: %s", a)
	}
	if !strings.Contains(b, `"captchaSiteKey":"0xGLOBEX"`) || strings.Contains(b, "0xACME") {
		t.Errorf("globex's page: %s", b)
	}
	if strings.Contains(none, "0xACME") || strings.Contains(none, "0xGLOBEX") {
		t.Errorf("a request of no project got a project's key: %s", none)
	}
}

// inProjectScope puts a request in projectID, as the project middleware does.
func inProjectScope(projectID string) func(*http.Request) {
	return func(r *http.Request) {
		*r = *r.WithContext(service.WithProjectScope(r.Context(), &service.ProjectScope{ProjectID: projectID}))
	}
}

// scopeCaptcha resolves a CAPTCHA by the request's project.
type scopeCaptcha struct{}

func (scopeCaptcha) HostedUIOptions(ctx context.Context, _ string) service.HostedUIOptions {
	return service.HostedUIOptions{PasswordLoginEnabled: true, Captcha: captchaByProject[projectIDOf(ctx)]}
}

func projectIDOf(ctx context.Context) string {
	if sc := service.ProjectScopeFromContext(ctx); sc != nil {
		return sc.ProjectID
	}
	return ""
}

var captchaByProject = map[string]service.HostedUICaptcha{
	"acme":   {Provider: "turnstile", SiteKey: "0xACME"},
	"globex": {Provider: "turnstile", SiteKey: "0xGLOBEX"},
}

// originRecorder records the page origin each render asks the options for.
type originRecorder struct{ origins *[]string }

func (o originRecorder) HostedUIOptions(_ context.Context, pageOrigin string) service.HostedUIOptions {
	*o.origins = append(*o.origins, pageOrigin)
	return service.HostedUIOptions{PasswordLoginEnabled: true}
}

// The sign-in page and the non-human identity consent page ask for the options
// of the origin they are served on, so a host's own OAuth client (ADR-0019)
// starts on that host: the request's Host, or the forwarded host and scheme a
// proxy in front of the server reports.
func TestHandlers_PassThePageOrigin(t *testing.T) {
	var origins []string
	rec := originRecorder{origins: &origins}
	pages := map[string]http.Handler{
		"/auth/":                           Handler(rec, true),
		"/auth/non-human-identity-consent": NonHumanIdentityConsentHandler(rec, service.ReturnAllowlist{}),
	}
	for path, h := range pages {
		origins = origins[:0]
		plain := httptest.NewRequest(http.MethodGet, path, nil)
		plain.Host = "auth.b.example"
		h.ServeHTTP(httptest.NewRecorder(), plain)

		proxied := httptest.NewRequest(http.MethodGet, path, nil)
		proxied.Host = "internal.example:8080"
		proxied.Header.Set("X-Forwarded-Host", "auth.a.example")
		proxied.Header.Set("X-Forwarded-Proto", "https")
		h.ServeHTTP(httptest.NewRecorder(), proxied)

		if want := []string{"http://auth.b.example", "https://auth.a.example"}; strings.Join(origins, " ") != strings.Join(want, " ") {
			t.Errorf("%s: page origins = %v, want %v", path, origins, want)
		}
	}
}

// A site key that tries to close the script element and run its own cannot:
// the page escapes it, so the only closing script tag is the page's own.
func TestHandler_ASiteKeyCannotCloseTheConfigScript(t *testing.T) {
	const breakout = `</script><script>window.pwned=1</script>`
	h := Handler(stubOptions{opts: service.HostedUIOptions{
		PasswordLoginEnabled: true,
		Captcha:              service.HostedUICaptcha{Provider: "turnstile", SiteKey: breakout},
	}}, false)
	body := serveIndex(t, h, nil).Body.String()

	if strings.Contains(body, breakout) || strings.Contains(body, "<script>window.pwned") {
		t.Fatal("the site key reached the page unescaped")
	}
	if !strings.Contains(body, `\u003c/script\u003e\u003cscript\u003ewindow.pwned=1`) {
		t.Error("the site key is not carried as an escaped string")
	}
}
