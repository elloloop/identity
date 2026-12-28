package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/oauth"
	"github.com/elloloop/identity/pkg/passkeys"
)

// appTestStubProvider is both an Exchanger and an Authorizer so the
// app-package handler tests can drive the full hosted flow without a
// live provider.
type appTestStubProvider struct {
	err   error
	email string
}

func (p *appTestStubProvider) AuthorizationURL(_ context.Context, redirectURI, state, _ string) (string, error) {
	u, _ := url.Parse("https://provider.test/authorize")
	q := u.Query()
	q.Set("redirect_uri", redirectURI)
	q.Set("state", state)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func (p *appTestStubProvider) Exchange(_ context.Context, _ oauth.ExchangeParams) (*oauth.Identity, error) {
	if p.err != nil {
		return nil, p.err
	}
	email := p.email
	if email == "" {
		email = "app-hosted@example.com"
	}
	return &oauth.Identity{
		Provider:       "google",
		ProviderUserID: "app-hosted-user",
		Email:          email,
		EmailVerified:  true,
		Name:           "App Hosted",
	}, nil
}

func newHostedTestHandler(t *testing.T, allowlist string, reg *oauth.Registry) http.Handler {
	t.Helper()
	return newHostedTestHandlerWith(t, allowlist, reg, func(*config.Config) {})
}

func newHostedTestHandlerWith(t *testing.T, allowlist string, reg *oauth.Registry, configure func(*config.Config)) http.Handler {
	t.Helper()
	deps, _ := onDatabase(t, hostedTestDeps(t, allowlist, reg, configure))
	return startHostedTestHandler(t, deps)
}

// hostedTestDeps is the server a hosted-flow test runs: the env default
// project open, with allowlist as the host's return URLs.
func hostedTestDeps(t *testing.T, allowlist string, reg *oauth.Registry, configure func(*config.Config)) Deps {
	t.Helper()
	signer := jwttest.NewSigner(t, "hosted-app-test")
	pkSvc, err := passkeys.NewWebAuthnService(passkeys.Config{
		RPID: "localhost", RPName: "Test", Origin: "http://localhost:9002",
	})
	if err != nil {
		t.Fatalf("NewWebAuthnService: %v", err)
	}
	cfg := &config.Config{ // #nosec G101 -- passkey relying-party settings are public WebAuthn metadata.
		DefaultTenantID: "tenant",
		// Open the env default project so the hosted-OAuth flow exercises the
		// handler chain rather than the access gate (default-DENY without this).
		DefaultProjectAccessMode: service.AccessModeOpen,
		AuthAllowLocal:           true,
		AllowedOrigins:           "http://localhost:9002",
		JWTExpirySeconds:         900,
		RefreshExpirySeconds:     604800,
		LoginMaxFailedAttempts:   5,
		LoginLockoutSeconds:      900,
		PasskeyRPID:              "localhost",
		PasskeyRPName:            "Test",
		PasskeyOrigin:            "http://localhost:9002",
		OAuthAllowedReturnURLs:   allowlist,
	}
	configure(cfg)
	return Deps{
		Config:             cfg,
		Logger:             zap.NewNop(),
		Signer:             signer,
		Passkeys:           pkSvc,
		TOTPKey:            []byte("01234567890123456789012345678901"),
		TOTPRecoveryPepper: []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH"),
		OAuthRegistry:      reg,
	}
}

// startHostedTestHandler builds and starts the server deps describe.
func startHostedTestHandler(t *testing.T, deps Deps) http.Handler {
	t.Helper()
	built, err := New(t.Context(), deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	built.Start()
	handler := built.Handler
	stops(t, built)
	return handler
}

func hostedTestRegistry(p oauth.Exchanger) *oauth.Registry {
	return hostedTestRegistryFor("google", p)
}

func hostedTestRegistryFor(provider string, p oauth.Exchanger) *oauth.Registry {
	reg := oauth.NewRegistry()
	reg.Register(provider, p)
	return reg
}

func TestHostedHTTP_StartHappyPath(t *testing.T) {
	h := newHostedTestHandler(t, "https://app.test/", hostedTestRegistry(&appTestStubProvider{}))
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/oauth/start/google?return_to="+url.QueryEscape("https://app.test/finish"), nil)
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body=%q", rr.Code, rr.Body.String())
	}
	loc, err := url.Parse(rr.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse Location: %v", err)
	}
	if loc.Query().Get("state") == "" {
		t.Fatal("provider redirect carried no state token")
	}
	if got := loc.Query().Get("redirect_uri"); !strings.HasSuffix(got, "/oauth/callback/google") {
		t.Fatalf("redirect_uri = %q", got)
	}
}

func TestHostedHTTP_StartSetsCSRFCookie(t *testing.T) {
	for _, tt := range []struct {
		provider string
		sameSite http.SameSite
	}{
		{provider: "google", sameSite: http.SameSiteLaxMode},
		{provider: "apple", sameSite: http.SameSiteNoneMode},
	} {
		t.Run(tt.provider, func(t *testing.T) {
			h := newHostedTestHandler(t, "https://app.test/", hostedTestRegistryFor(tt.provider, &appTestStubProvider{}))
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet,
				"/oauth/start/"+tt.provider+"?return_to="+url.QueryEscape("https://app.test/finish"), nil))

			if rr.Code != http.StatusFound {
				t.Fatalf("status = %d, want 302", rr.Code)
			}
			cookies := rr.Result().Cookies()
			if len(cookies) != 1 {
				t.Fatalf("cookie count = %d, want 1", len(cookies))
			}
			cookie := cookies[0]
			if cookie.Name != hostedOAuthCSRFCookieName(tt.provider) || cookie.Path != "/" || cookie.Domain != "" ||
				!cookie.HttpOnly || !cookie.Secure || cookie.SameSite != tt.sameSite {
				t.Fatalf("csrf cookie = %#v", cookie)
			}
		})
	}
}

func TestHostedHTTP_StartRejectsReturnTo(t *testing.T) {
	h := newHostedTestHandler(t, "https://app.test/", hostedTestRegistry(&appTestStubProvider{}))
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/oauth/start/google?return_to=https://evil.test/", nil)
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rr.Code)
	}
}

func TestHostedHTTP_StartMissingProvider(t *testing.T) {
	h := newHostedTestHandler(t, "https://app.test/", hostedTestRegistry(&appTestStubProvider{}))
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/oauth/start/?return_to=https://app.test/", nil)
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rr.Code)
	}
}

func TestHostedHTTP_StartMethodNotAllowed(t *testing.T) {
	h := newHostedTestHandler(t, "https://app.test/", hostedTestRegistry(&appTestStubProvider{}))
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/oauth/start/google", nil)
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rr.Code)
	}
}

func TestHostedHTTP_StartUnknownProviderBadRequest(t *testing.T) {
	h := newHostedTestHandler(t, "https://app.test/", hostedTestRegistry(&appTestStubProvider{}))
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/oauth/start/github?return_to=https://app.test/", nil)
	h.ServeHTTP(rr, req)
	// github is not registered -> ErrInvalidArgument -> 400.
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rr.Code)
	}
}

func TestHostedHTTP_FullStartCallback(t *testing.T) {
	h := newHostedTestHandler(t, "https://app.test/", hostedTestRegistry(&appTestStubProvider{}))

	// Start to obtain a valid state token.
	startRR := httptest.NewRecorder()
	h.ServeHTTP(startRR, httptest.NewRequest(http.MethodGet,
		"/oauth/start/google?return_to="+url.QueryEscape("https://app.test/finish"), nil))
	loc, _ := url.Parse(startRR.Header().Get("Location"))
	stateToken := loc.Query().Get("state")

	// Callback with the state token + a code.
	cbRR := httptest.NewRecorder()
	cbReq := httptest.NewRequest(http.MethodGet, "/oauth/callback/google?state="+url.QueryEscape(stateToken)+"&code=auth-xyz", nil)
	for _, c := range startRR.Result().Cookies() {
		cbReq.AddCookie(c)
	}
	h.ServeHTTP(cbRR, cbReq)
	if cbRR.Code != http.StatusFound {
		t.Fatalf("callback status = %d, want 302; body=%q", cbRR.Code, cbRR.Body.String())
	}
	redir := cbRR.Header().Get("Location")
	if !strings.HasPrefix(redir, "https://app.test/finish") {
		t.Fatalf("callback redirect = %q", redir)
	}
	cb, _ := url.Parse(redir)
	if cb.Query().Get("code") == "" {
		t.Fatal("callback redirect carried no one-time code")
	}
}

func TestHostedHTTP_ConcurrentStartsCompleteIndependently(t *testing.T) {
	h := newHostedTestHandler(t, "https://app.test/", hostedTestRegistry(&appTestStubProvider{}))

	firstStartRR := httptest.NewRecorder()
	h.ServeHTTP(firstStartRR, httptest.NewRequest(http.MethodGet,
		"/oauth/start/google?return_to="+url.QueryEscape("https://app.test/finish"), nil))
	firstLocation, _ := url.Parse(firstStartRR.Header().Get("Location"))
	firstState := firstLocation.Query().Get("state")
	firstCookie := firstStartRR.Result().Cookies()[0]

	secondStartRR := httptest.NewRecorder()
	secondStartReq := httptest.NewRequest(http.MethodGet,
		"/oauth/start/google?return_to="+url.QueryEscape("https://app.test/finish"), nil)
	secondStartReq.AddCookie(firstCookie)
	h.ServeHTTP(secondStartRR, secondStartReq)
	secondLocation, _ := url.Parse(secondStartRR.Header().Get("Location"))
	secondState := secondLocation.Query().Get("state")
	secondCookie := secondStartRR.Result().Cookies()[0]
	if got := len(strings.Split(secondCookie.Value, ".")); got != 2 {
		t.Fatalf("csrf token count = %d, want 2", got)
	}

	firstCallbackRR := httptest.NewRecorder()
	firstCallbackReq := httptest.NewRequest(http.MethodGet,
		"/oauth/callback/google?state="+url.QueryEscape(firstState)+"&code=auth-first", nil)
	firstCallbackReq.AddCookie(secondCookie)
	h.ServeHTTP(firstCallbackRR, firstCallbackReq)
	if firstCallbackRR.Code != http.StatusFound {
		t.Fatalf("first callback status = %d, want 302; body=%q", firstCallbackRR.Code, firstCallbackRR.Body.String())
	}
	remainingCookie := firstCallbackRR.Result().Cookies()[0]
	if got := len(strings.Split(remainingCookie.Value, ".")); got != 1 {
		t.Fatalf("remaining csrf token count = %d, want 1", got)
	}

	secondCallbackRR := httptest.NewRecorder()
	secondCallbackReq := httptest.NewRequest(http.MethodGet,
		"/oauth/callback/google?state="+url.QueryEscape(secondState)+"&code=auth-second", nil)
	secondCallbackReq.AddCookie(remainingCookie)
	h.ServeHTTP(secondCallbackRR, secondCallbackReq)
	if secondCallbackRR.Code != http.StatusFound {
		t.Fatalf("second callback status = %d, want 302; body=%q", secondCallbackRR.Code, secondCallbackRR.Body.String())
	}
}

func TestHostedHTTP_FullStartCallback_FormPost(t *testing.T) {
	h := newHostedTestHandler(t, "https://app.test/", hostedTestRegistry(&appTestStubProvider{}))

	// Start to obtain a valid state token.
	startRR := httptest.NewRecorder()
	h.ServeHTTP(startRR, httptest.NewRequest(http.MethodGet,
		"/oauth/start/google?return_to="+url.QueryEscape("https://app.test/finish"), nil))
	loc, _ := url.Parse(startRR.Header().Get("Location"))
	stateToken := loc.Query().Get("state")

	// Callback with the state token + a code via POST form body.
	cbRR := httptest.NewRecorder()
	form := url.Values{}
	form.Set("state", stateToken)
	form.Set("code", "auth-xyz-form")
	req := httptest.NewRequest(http.MethodPost, "/oauth/callback/google", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range startRR.Result().Cookies() {
		req.AddCookie(c)
	}
	h.ServeHTTP(cbRR, req)

	if cbRR.Code != http.StatusFound {
		t.Fatalf("callback status = %d, want 302; body=%q", cbRR.Code, cbRR.Body.String())
	}
	redir := cbRR.Header().Get("Location")
	if !strings.HasPrefix(redir, "https://app.test/finish") {
		t.Fatalf("callback redirect = %q", redir)
	}
	cb, _ := url.Parse(redir)
	if cb.Query().Get("code") == "" {
		t.Fatal("callback redirect carried no one-time code")
	}
}

// hostedCallback runs /start then the callback for provider google and
// returns the callback's response.
func hostedCallback(t *testing.T, h http.Handler) *httptest.ResponseRecorder {
	t.Helper()
	startRR := httptest.NewRecorder()
	h.ServeHTTP(startRR, httptest.NewRequest(http.MethodGet,
		"/oauth/start/google?return_to="+url.QueryEscape("https://app.test/finish?step=2"), nil))
	loc, _ := url.Parse(startRR.Header().Get("Location"))
	cbReq := httptest.NewRequest(http.MethodGet,
		"/oauth/callback/google?state="+url.QueryEscape(loc.Query().Get("state"))+"&code=auth-xyz", nil)
	for _, c := range startRR.Result().Cookies() {
		cbReq.AddCookie(c)
	}
	cbRR := httptest.NewRecorder()
	h.ServeHTTP(cbRR, cbReq)
	return cbRR
}

// A provider that does not say an address was proved gives the account without it. The app asks its owner for one.
func TestHostedHTTP_AnAddressNobodyProvedIsLeftOut(t *testing.T) {
	const address = "app-hosted+tag@example.com"
	h := newHostedTestHandlerWith(t, "https://app.test/", hostedTestRegistry(&appTestStubProvider{email: address}),
		func(c *config.Config) { c.AuthRequireVerifiedEmail = true })
	back, err := url.Parse(hostedCallback(t, h).Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse Location: %v", err)
	}
	redeemed := httptest.NewRecorder()
	h.ServeHTTP(redeemed, redeemRequest(back.Query().Get("code")))
	if redeemed.Code != http.StatusOK || strings.Contains(redeemed.Body.String(), address) {
		t.Fatalf("redeemed = %d %s, want an account without the address", redeemed.Code, redeemed.Body.String())
	}
}

// A sign-in that is refused goes back to the app's return_to with a code, as the callback does not say whether the
// person may sign in. Redeeming the code says so. The flow's CSRF token is spent as by any other sign-in.
func TestHostedHTTP_CallbackRefusalRedirectsWithErrorCode(t *testing.T) {
	for _, tc := range []struct {
		name      string
		provider  *appTestStubProvider
		configure func(*config.Config)
		status    int
		says      string
	}{
		{
			name:      "failed exchange",
			provider:  &appTestStubProvider{err: oauth.ErrCodeExchangeFailed},
			configure: func(*config.Config) {},
			status:    http.StatusUnauthorized,
			says:      `"code":"unauthenticated","message":"oauth one-time code is invalid or already used"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHostedTestHandlerWith(t, "https://app.test/", hostedTestRegistry(tc.provider), tc.configure)
			rr := hostedCallback(t, h)
			if rr.Code != http.StatusFound {
				t.Fatalf("callback status = %d, want 302; body=%q", rr.Code, rr.Body.String())
			}
			redir, err := url.Parse(rr.Header().Get("Location"))
			if err != nil {
				t.Fatalf("parse Location: %v", err)
			}
			if redir.Scheme != "https" || redir.Host != "app.test" || redir.Path != "/finish" {
				t.Fatalf("callback redirect = %q", redir)
			}
			q := redir.Query()
			if q.Get("error") != "" || q.Get("code") == "" {
				t.Fatalf("callback redirect = %q, want a code and no error", redir)
			}
			if q.Get("step") != "2" {
				t.Fatalf("return_to query lost: %q", redir)
			}
			cookies := rr.Result().Cookies()
			if len(cookies) != 1 || cookies[0].MaxAge >= 0 {
				t.Fatalf("csrf cookie not cleared: %#v", cookies)
			}
			redeemed := httptest.NewRecorder()
			h.ServeHTTP(redeemed, redeemRequest(q.Get("code")))
			if redeemed.Code != tc.status || !strings.Contains(redeemed.Body.String(), tc.says) {
				t.Fatalf("redeem = %d %q, want %d with %s", redeemed.Code, redeemed.Body.String(), tc.status, tc.says)
			}
			if strings.Contains(redeemed.Body.String(), "accessToken") {
				t.Fatal("a refused sign-in got a session")
			}
		})
	}
}

// redeemRequest asks for the session of a code that no verifier stands behind.
func redeemRequest(code string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/RedeemOAuthCode",
		strings.NewReader(`{"code":"`+code+`"}`))
	req.Header.Set("Content-Type", "application/json")
	return req
}

func TestHostedHTTP_CallbackRejectsInvalidCSRFCookie(t *testing.T) {
	h := newHostedTestHandler(t, "https://app.test/", hostedTestRegistry(&appTestStubProvider{}))
	startRR := httptest.NewRecorder()
	h.ServeHTTP(startRR, httptest.NewRequest(http.MethodGet,
		"/oauth/start/google?return_to="+url.QueryEscape("https://app.test/finish"), nil))
	loc, _ := url.Parse(startRR.Header().Get("Location"))
	stateToken := loc.Query().Get("state")

	for _, tt := range []struct {
		name       string
		addCookies func(*http.Request)
	}{
		{name: "missing"},
		{name: "mismatched", addCookies: func(req *http.Request) {
			req.AddCookie(&http.Cookie{
				Name:     hostedOAuthCSRFCookieName("google"),
				Value:    "wrong",
				Secure:   true,
				HttpOnly: true,
				SameSite: http.SameSiteLaxMode,
			})
		}},
		{name: "duplicate", addCookies: func(req *http.Request) {
			req.AddCookie(&http.Cookie{
				Name:     hostedOAuthCSRFCookieName("google"),
				Value:    "first",
				Secure:   true,
				HttpOnly: true,
				SameSite: http.SameSiteLaxMode,
			})
			req.AddCookie(&http.Cookie{
				Name:     hostedOAuthCSRFCookieName("google"),
				Value:    "second",
				Secure:   true,
				HttpOnly: true,
				SameSite: http.SameSiteLaxMode,
			})
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rr := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet,
				"/oauth/callback/google?state="+url.QueryEscape(stateToken)+"&code=auth-xyz", nil)
			if tt.addCookies != nil {
				tt.addCookies(req)
			}
			h.ServeHTTP(rr, req)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", rr.Code)
			}
		})
	}
}

func TestHostedHTTP_CallbackProviderError(t *testing.T) {
	h := newHostedTestHandler(t, "https://app.test/", hostedTestRegistry(&appTestStubProvider{}))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet,
		"/oauth/callback/google?error=access_denied", nil))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rr.Code)
	}
}

func TestHostedHTTP_CallbackBadState(t *testing.T) {
	h := newHostedTestHandler(t, "https://app.test/", hostedTestRegistry(&appTestStubProvider{}))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet,
		"/oauth/callback/google?state=not-a-real-token&code=xyz", nil))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rr.Code)
	}
}

func TestHostedHTTP_CallbackMethodNotAllowed(t *testing.T) {
	h := newHostedTestHandler(t, "https://app.test/", hostedTestRegistry(&appTestStubProvider{}))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodPut, "/oauth/callback/google", nil))
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rr.Code)
	}
}

// The pages are always there. A project that lists no address to come back to begins nothing, and takes nothing back.
func TestHostedHTTP_WithoutAnAddressToComeBackTo(t *testing.T) {
	h := newHostedTestHandler(t, "", hostedTestRegistry(&appTestStubProvider{}))
	for _, p := range []string{"/oauth/start/google?return_to=https://app.test/", "/oauth/callback/google?state=x&code=y"} {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, p, nil))
		if rr.Code != http.StatusBadRequest || rr.Header().Get("Location") != "" {
			t.Fatalf("%s: status = %d, location = %q; want 400 and none", p, rr.Code, rr.Header().Get("Location"))
		}
	}
}

// A provider the project does not have is refused before anybody is sent anywhere.
func TestHostedHTTP_StartWithoutItsProvider(t *testing.T) {
	h := newHostedTestHandler(t, "https://app.test/", oauth.NewRegistry())
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/oauth/start/google?return_to=https://app.test/", nil))
	if rr.Code != http.StatusBadRequest || rr.Header().Get("Location") != "" {
		t.Fatalf("status = %d, location = %q; want 400 and none; body=%q", rr.Code, rr.Header().Get("Location"), rr.Body.String())
	}
}

func TestPathProvider(t *testing.T) {
	tests := []struct {
		path, prefix, want string
	}{
		{"/oauth/start/google", "/oauth/start/", "google"},
		{"/oauth/start/GOOGLE", "/oauth/start/", "google"},
		{"/oauth/start/", "/oauth/start/", ""},
		{"/oauth/start/google/extra", "/oauth/start/", ""},
		{"/oauth/callback/microsoft", "/oauth/callback/", "microsoft"},
	}
	for _, tt := range tests {
		if got := pathProvider(tt.path, tt.prefix); got != tt.want {
			t.Errorf("pathProvider(%q, %q) = %q, want %q", tt.path, tt.prefix, got, tt.want)
		}
	}
}

func TestAppendQueryParam(t *testing.T) {
	tests := []struct {
		base, key, value, wantContains string
	}{
		{"https://app.test/finish", "code", "abc", "code=abc"},
		{"https://app.test/finish?next=/home", "code", "abc", "next=%2Fhome"},
		{"https://app.test/finish?next=/home", "code", "abc", "code=abc"},
		{"://bad url", "code", "abc", "code=abc"},
	}
	for _, tt := range tests {
		got := appendQueryParam(tt.base, tt.key, tt.value)
		if !strings.Contains(got, tt.wantContains) {
			t.Errorf("appendQueryParam(%q) = %q, want substring %q", tt.base, got, tt.wantContains)
		}
	}
}

func TestCallbackURL(t *testing.T) {
	hh := &hostedOAuthHandler{}

	// Plain HTTP request.
	r := httptest.NewRequest(http.MethodGet, "/oauth/start/google", nil)
	r.Host = "id.test"
	if got := hh.callbackURL(r, "google"); got != "http://id.test/oauth/callback/google" {
		t.Errorf("callbackURL = %q", got)
	}

	// Forwarded headers from a trusted proxy take precedence.
	r2 := httptest.NewRequest(http.MethodGet, "/oauth/start/google", nil)
	r2.Host = "internal:8080"
	r2.Header.Set("X-Forwarded-Proto", "https")
	r2.Header.Set("X-Forwarded-Host", "id.example.com")
	if got := hh.callbackURL(r2, "google"); got != "https://id.example.com/oauth/callback/google" {
		t.Errorf("callbackURL forwarded = %q", got)
	}
}

// The sign-in is attributed to the address the client-IP middleware resolved. A caller behind no trusted proxy cannot
// choose its audited address by sending X-Forwarded-For. It happens where the code is redeemed.
func TestHostedHTTP_CallbackAuditsTheResolvedClientIP(t *testing.T) {
	const (
		peerIP    = "203.0.113.5"
		spoofedIP = "198.51.100.7"
	)
	deps, built := onDatabase(t, hostedTestDeps(t, "https://app.test/", hostedTestRegistry(&appTestStubProvider{}),
		func(*config.Config) {}))
	h := startHostedTestHandler(t, deps)

	returned := hostedCallback(t, h)
	location, err := url.Parse(returned.Header().Get("Location"))
	if returned.Code != http.StatusFound || err != nil {
		t.Fatalf("callback = %d; body=%q", returned.Code, returned.Body.String())
	}

	redeem := redeemRequest(location.Query().Get("code"))
	redeem.RemoteAddr = peerIP + ":5555"
	redeem.Header.Set("X-Forwarded-For", spoofedIP)
	redeemed := httptest.NewRecorder()
	h.ServeHTTP(redeemed, redeem)
	if redeemed.Code != http.StatusOK {
		t.Fatalf("redeem status = %d, want 200; body=%q", redeemed.Code, redeemed.Body.String())
	}

	lines := func(address string) int {
		var count int
		ctx := keptIn(t, deps.Config.DefaultProjectID)
		err := storeOf(built.Repository).QueryRow(ctx,
			`SELECT count(*) FROM audit_events WHERE project_id = $1 AND ip_address = $2`,
			deps.Config.DefaultProjectID, address).Scan(&count)
		if err != nil {
			t.Fatal(err)
		}
		return count
	}
	deadline := time.Now().Add(5 * time.Second)
	for lines(peerIP) == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the sign-in was never attributed to the peer %s", peerIP)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if lines(spoofedIP) != 0 {
		t.Fatalf("the sign-in was attributed to the X-Forwarded-For value %s", spoofedIP)
	}
}

func TestHostedHTTP_CancellationReturnsOnlyWithSignedBrowserBoundState(t *testing.T) {
	for _, kind := range []string{"valid", "no-cookie", "tampered", "wrong-provider"} {
		t.Run(kind, func(t *testing.T) {
			h := newHostedTestHandler(t, "https://app.test/auth/non-human-identity-consent", hostedTestRegistry(&appTestStubProvider{}))
			start := httptest.NewRecorder()
			h.ServeHTTP(start, httptest.NewRequest(http.MethodGet, "/oauth/start/google?return_to="+url.QueryEscape("https://app.test/auth/non-human-identity-consent?request_id=original&login_state=browser-bound"), nil))
			location, err := url.Parse(start.Header().Get("Location"))
			if err != nil || start.Code != 302 {
				t.Fatal("start failed")
			}
			state := location.Query().Get("state")
			provider := "google"
			if kind == "tampered" {
				state = "invalid"
			}
			if kind == "wrong-provider" {
				provider = "github"
			}
			request := httptest.NewRequest(http.MethodGet, "/oauth/callback/"+provider+"?"+url.Values{"state": {state}, "error": {"private-provider-message"}}.Encode(), nil)
			if kind != "no-cookie" {
				request.AddCookie(start.Result().Cookies()[0])
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request)
			if kind != "valid" {
				if w.Code != 400 || w.Header().Get("Location") != "" {
					t.Fatal("untrusted cancellation redirected")
				}
				return
			}
			destination, err := url.Parse(w.Header().Get("Location"))
			if err != nil || w.Code != 302 {
				t.Fatal("valid cancellation failed")
			}
			if destination.Host != "app.test" || destination.Path != "/auth/non-human-identity-consent" || destination.Query().Get("request_id") != "original" || destination.Query().Get("error") != "access_denied" || destination.Query().Has("code") || strings.Contains(w.Header().Get("Location"), "private-provider-message") {
				t.Fatal("cancellation changed request, exposed provider data or granted code")
			}
			if len(w.Result().Cookies()) != 1 || w.Result().Cookies()[0].MaxAge >= 0 {
				t.Fatal("cancellation did not spend browser state")
			}
		})
	}
}

// The RFC 7636 appendix B pair.
const (
	hostedTestCodeVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	hostedTestCodeChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

// /start takes an app's own PKCE challenge only as S256, and refuses any
// half or other form of one before a provider round-trip.
func TestHostedHTTP_StartValidatesTheAppsCodeChallenge(t *testing.T) {
	h := newHostedTestHandler(t, "https://app.test/", hostedTestRegistry(&appTestStubProvider{}))
	for _, tc := range []struct {
		name, challenge, method string
		want                    int
	}{
		{name: "S256", challenge: hostedTestCodeChallenge, method: "S256", want: http.StatusFound},
		{name: "none", want: http.StatusFound},
		{name: "plain", challenge: hostedTestCodeVerifier, method: "plain", want: http.StatusBadRequest},
		{name: "no method", challenge: hostedTestCodeChallenge, want: http.StatusBadRequest},
		{name: "method alone", method: "S256", want: http.StatusBadRequest},
		{name: "lower-case method", challenge: hostedTestCodeChallenge, method: "s256", want: http.StatusBadRequest},
		{name: "short challenge", challenge: hostedTestCodeChallenge[:42], method: "S256", want: http.StatusBadRequest},
		{name: "padded challenge", challenge: hostedTestCodeChallenge[:42] + "=", method: "S256", want: http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := url.Values{"return_to": {"https://app.test/finish"}}
			if tc.challenge != "" {
				q.Set("code_challenge", tc.challenge)
			}
			if tc.method != "" {
				q.Set("code_challenge_method", tc.method)
			}
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/oauth/start/google?"+q.Encode(), nil))
			if rr.Code != tc.want {
				t.Fatalf("status = %d, want %d; body=%q", rr.Code, tc.want, rr.Body.String())
			}
		})
	}
}

// An app that cannot take the redirect names identity's code page as
// return_to and sends a code_challenge. The callback lands on the page, which
// shows code#state; the code redeems only with the app's verifier.
func TestHostedHTTP_CodePageSignInEndToEnd(t *testing.T) {
	const (
		codePage = "https://example.com/auth/code"
		appState = "a1b2c3d4e5f60718"
	)
	h := newHostedTestHandler(t, codePage, hostedTestRegistry(&appTestStubProvider{}))

	landed := signInBoundTo(t, h, "example.com", codePage+"?state="+appState)
	if landed.Scheme+"://"+landed.Host+landed.Path != codePage {
		t.Fatalf("callback went to %q, want the code page", landed)
	}
	code := landed.Query().Get("code")

	pageRR := openLanded(h, landed)
	if pageRR.Code != http.StatusOK || !strings.Contains(pageRR.Body.String(), code+"#"+appState) {
		t.Fatalf("code page = %d, want it to show code#state:\n%s", pageRR.Code, pageRR.Body.String())
	}

	redeem := func(verifier string) int {
		body := `{"code":"` + code + `","codeVerifier":"` + verifier + `"}`
		req := httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/RedeemOAuthCode", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr.Code
	}
	if got := redeem(""); got != http.StatusUnauthorized {
		t.Fatalf("redeem without the verifier = %d, want 401", got)
	}
	if got := redeem(hostedTestCodeVerifier); got != http.StatusOK {
		t.Fatalf("redeem with the verifier = %d, want 200", got)
	}
	if got := redeem(hostedTestCodeVerifier); got != http.StatusUnauthorized {
		t.Fatalf("replay = %d, want 401", got)
	}
}

// signInBoundTo runs a PKCE-bound hosted sign-in that starts on startHost and
// returns to returnTo, as a browser behind a TLS-terminating proxy would, and
// returns the URL the callback sends the browser to.
func signInBoundTo(t *testing.T, h http.Handler, startHost, returnTo string) *url.URL {
	t.Helper()
	viaProxy := func(req *http.Request) *http.Request {
		req.Host = startHost
		req.Header.Set("X-Forwarded-Proto", "https")
		return req
	}
	startRR := httptest.NewRecorder()
	h.ServeHTTP(startRR, viaProxy(httptest.NewRequest(http.MethodGet, "/oauth/start/google?"+url.Values{
		"return_to":             {returnTo},
		"code_challenge":        {hostedTestCodeChallenge},
		"code_challenge_method": {"S256"},
	}.Encode(), nil)))
	if startRR.Code != http.StatusFound {
		t.Fatalf("start status = %d; body=%q", startRR.Code, startRR.Body.String())
	}
	provider, err := url.Parse(startRR.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	cbReq := viaProxy(httptest.NewRequest(http.MethodGet,
		"/oauth/callback/google?state="+url.QueryEscape(provider.Query().Get("state"))+"&code=auth-xyz", nil))
	for _, c := range startRR.Result().Cookies() {
		cbReq.AddCookie(c)
	}
	cbRR := httptest.NewRecorder()
	h.ServeHTTP(cbRR, cbReq)
	landed, err := url.Parse(cbRR.Header().Get("Location"))
	if cbRR.Code != http.StatusFound || err != nil {
		t.Fatalf("callback = %d to %q", cbRR.Code, cbRR.Header().Get("Location"))
	}
	return landed
}

// openLanded loads the page the callback sent the browser to, on the host
// that URL names, behind the same proxy.
func openLanded(h http.Handler, landed *url.URL) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, landed.RequestURI(), nil)
	req.Host = landed.Host
	req.Header.Set("X-Forwarded-Proto", landed.Scheme)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

// The page enforces its opt-in on the host it is served on, wherever the
// sign-in started: a start on one host this server serves that returns to the
// code page on another is admitted at /start (it names another host's page),
// and the page there shows the code only if its own exact entry is listed.
func TestHostedHTTP_CodePageOnAnotherHostNeedsItsOwnEntry(t *testing.T) {
	const otherPage = "https://other.example.test/auth/code"
	for _, tc := range []struct {
		name, allowlist string
		want            int
	}{
		{name: "covered by a wildcard", allowlist: "https://*.example.test", want: http.StatusNotFound},
		{name: "named exactly", allowlist: "https://*.example.test," + otherPage, want: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHostedTestHandler(t, tc.allowlist, hostedTestRegistry(&appTestStubProvider{}))
			landed := signInBoundTo(t, h, "auth.example.test", otherPage+"?state=0123456789abcdef")
			if landed.Scheme+"://"+landed.Host+landed.Path != otherPage {
				t.Fatalf("callback went to %q, want the other host's code page", landed)
			}
			page := openLanded(h, landed)
			code := landed.Query().Get("code")
			if page.Code != tc.want || strings.Contains(page.Body.String(), code) != (tc.want == http.StatusOK) {
				t.Fatalf("code page = %d, want %d, showing the code only when named:\n%s", page.Code, tc.want, page.Body.String())
			}
		})
	}
}

// A sign-in may return to this server's code page only when an allowlist
// entry names the page exactly, the app sent an S256 challenge, and any state
// is one the page shows. Each refusal comes at /start, before the human signs
// in, and an app's own page of the same path on another host is not affected.
func TestHostedHTTP_StartChecksACodePageReturn(t *testing.T) {
	const (
		host     = "auth.example.test"
		codePage = "https://" + host + "/auth/code"
		appState = "0123456789abcdef"
	)
	for _, tc := range []struct {
		name, allowlist, returnTo string
		challenge                 bool
		want                      int
	}{
		{name: "named exactly, bound", allowlist: codePage, returnTo: codePage + "?state=" + appState, challenge: true, want: http.StatusFound},
		{name: "named exactly, bound, no state", allowlist: codePage, returnTo: codePage, challenge: true, want: http.StatusFound},
		{name: "unbound", allowlist: codePage, returnTo: codePage + "?state=" + appState, want: http.StatusBadRequest},
		{name: "a state that carries words", allowlist: codePage, returnTo: codePage + "?state=Call-555-0100-now", challenge: true, want: http.StatusBadRequest},
		{name: "an empty state", allowlist: codePage, returnTo: codePage + "?state=", challenge: true, want: http.StatusBadRequest},
		{name: "covered by an origin entry", allowlist: "https://" + host, returnTo: codePage, challenge: true, want: http.StatusBadRequest},
		{name: "covered by a prefix entry", allowlist: "https://" + host + "/auth", returnTo: codePage, challenge: true, want: http.StatusBadRequest},
		{name: "covered by a wildcard entry", allowlist: "https://*.example.test", returnTo: codePage, challenge: true, want: http.StatusBadRequest},
		{name: "dot segments, covered by an origin entry", allowlist: "https://" + host, returnTo: "https://" + host + "/auth/x/../code", challenge: true, want: http.StatusBadRequest},
		{name: "the default port, covered by an origin entry", allowlist: "https://" + host, returnTo: "https://" + host + ":443/auth/code", challenge: true, want: http.StatusBadRequest},
		{name: "another port, covered by an origin entry", allowlist: "https://" + host + ":8443", returnTo: "https://" + host + ":8443/auth/code", challenge: true, want: http.StatusBadRequest},
		{name: "after a space, covered by an origin entry", allowlist: "https://" + host, returnTo: " " + codePage, challenge: true, want: http.StatusBadRequest},
		{name: "after a tab, covered by an origin entry", allowlist: "https://" + host, returnTo: "\t" + codePage, challenge: true, want: http.StatusBadRequest},
		{name: "upper-case host, covered by an origin entry", allowlist: "https://" + host, returnTo: "https://AUTH.example.test/auth/code", challenge: true, want: http.StatusBadRequest},
		{name: "named exactly, with the default port", allowlist: codePage, returnTo: "https://" + host + ":443/auth/code?state=" + appState, challenge: true, want: http.StatusFound},
		{name: "named exactly, with the default port, unbound", allowlist: codePage, returnTo: "https://" + host + ":443/auth/code", want: http.StatusBadRequest},
		{name: "named exactly, with a trailing slash", allowlist: codePage, returnTo: codePage + "/?state=" + appState, challenge: true, want: http.StatusBadRequest},
		{name: "another host's page of that path", allowlist: "https://app.example.test", returnTo: "https://app.example.test/auth/code?state=anything", want: http.StatusFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHostedTestHandler(t, tc.allowlist, hostedTestRegistry(&appTestStubProvider{}))
			q := url.Values{"return_to": {tc.returnTo}}
			if tc.challenge {
				q.Set("code_challenge", hostedTestCodeChallenge)
				q.Set("code_challenge_method", "S256")
			}
			req := httptest.NewRequest(http.MethodGet, "/oauth/start/google?"+q.Encode(), nil)
			req.Host = host
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)
			if rr.Code != tc.want {
				t.Fatalf("status = %d, want %d; body=%q", rr.Code, tc.want, rr.Body.String())
			}
			if tc.want == http.StatusBadRequest && strings.Contains(rr.Body.String(), "555") {
				t.Fatalf("the refusal reflected the request: %q", rr.Body.String())
			}
		})
	}
}

// The host a proxy reports is the one a code page return_to is compared with,
// with or without a port.
func TestHostedHTTP_StartComparesACodePageReturnWithTheForwardedHost(t *testing.T) {
	h := newHostedTestHandler(t, "https://auth.example.test", hostedTestRegistry(&appTestStubProvider{}))
	for _, forwarded := range []string{"auth.example.test", "auth.example.test:443"} {
		req := httptest.NewRequest(http.MethodGet, "/oauth/start/google?"+url.Values{"return_to": {"https://auth.example.test/auth/code"}}.Encode(), nil)
		req.Host = "backend.internal.test"
		req.Header.Set("X-Forwarded-Host", forwarded)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("forwarded host %q: status = %d, want 400 for an unbound return to its code page", forwarded, rr.Code)
		}
	}
}

// The code page is part of the hosted flow: without an allowlist it is not
// served.
func TestHostedHTTP_CodePageDisabledWithTheHostedFlow(t *testing.T) {
	h := newHostedTestHandler(t, "", hostedTestRegistry(&appTestStubProvider{}))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/auth/code?code=pkce_00&state=s", nil))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rr.Code)
	}
}
