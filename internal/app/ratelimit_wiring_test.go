package app

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identityconnectgen "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/pkg/samlidp"
)

// TestBuildRateLimits_PasswordlessPathsLimited asserts the two
// passwordless Request endpoints are wired to the per-IP passwordless
// quota — the spam control the issue requires — and actually return 429
// once the quota is exceeded.
func TestBuildRateLimits_PasswordlessPathsLimited(t *testing.T) {
	cfg := &config.Config{
		RateLimitWindowSeconds:     60,
		RateLimitPasswordlessPerIP: 2,
		// Other quotas non-zero so unrelated paths stay enabled.
		RateLimitSignupPerIP: 10,
		RateLimitLoginPerIP:  30,
		RateLimitResetPerIP:  5,
		RateLimitVerifyPerIP: 20,
	}
	limits := buildRateLimits(cfg)

	byPath := map[string]middleware.PathLimit{}
	for _, l := range limits {
		byPath[l.PathPrefix] = l
	}
	paths := []string{
		"/identity.v1.IdentityService/RequestEmailLoginCode",
		"/identity.v1.IdentityService/RequestMagicLink",
		"/identity.v1.IdentityService/RequestRecoveryEmail",
		"/identity.v1.IdentityService/VerifyRecoveryEmail",
	}
	for _, p := range paths {
		require.Contains(t, byPath, p, "passwordless path %s must have a rate limit", p)
	}

	handler := middleware.RateLimitMiddleware(limits, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for _, p := range paths {
		codes := make([]int, 3)
		for i := 0; i < 3; i++ {
			req := httptest.NewRequest(http.MethodPost, p, nil)
			req.Header.Set(middleware.ClientIPHeader, "9.9.9.9")
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			codes[i] = w.Code
		}
		assert.Equal(t, http.StatusOK, codes[0], "%s req 1", p)
		assert.Equal(t, http.StatusOK, codes[1], "%s req 2", p)
		assert.Equal(t, http.StatusTooManyRequests, codes[2], "%s req 3 over quota", p)
	}
}

// TestBuildRateLimits_FirstAdminBootstrapLimited asserts the ungated
// first-admin bootstrap RPC is wired to the per-IP bootstrap quota and
// returns 429 once exceeded — so the one non-secret-gated admin endpoint
// cannot be hammered while it is open on a fresh deployment.
func TestBuildRateLimits_FirstAdminBootstrapLimited(t *testing.T) {
	const path = "/identity.v1.IdentityService/CreateFirstPlatformAdmin"
	cfg := &config.Config{
		RateLimitWindowSeconds:  60,
		RateLimitBootstrapPerIP: 2,
		// Other quotas non-zero so unrelated paths stay enabled.
		RateLimitSignupPerIP:       10,
		RateLimitLoginPerIP:        30,
		RateLimitResetPerIP:        5,
		RateLimitVerifyPerIP:       20,
		RateLimitPasswordlessPerIP: 5,
		RateLimitPhonePerIP:        5,
	}
	limits := buildRateLimits(cfg)

	byPath := map[string]middleware.PathLimit{}
	for _, l := range limits {
		byPath[l.PathPrefix] = l
	}
	require.Contains(t, byPath, path, "bootstrap path must have a rate limit")

	handler := middleware.RateLimitMiddleware(limits, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	codes := make([]int, 3)
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Header.Set(middleware.ClientIPHeader, "9.9.9.9")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		codes[i] = w.Code
	}
	assert.Equal(t, http.StatusOK, codes[0], "bootstrap req 1")
	assert.Equal(t, http.StatusOK, codes[1], "bootstrap req 2")
	assert.Equal(t, http.StatusTooManyRequests, codes[2], "bootstrap req 3 over quota")
}

// TestBuildRateLimits_IDVBeginLimited asserts the identity-verification
// begin RPC carries a per-IP quota and returns 429 once exceeded. Every
// admitted call opens a paid provider session, so without the quota the
// spend is caller-driven — the service-level anonymous refusal bounds who
// can call it, this bounds how hard.
func TestBuildRateLimits_IDVBeginLimited(t *testing.T) {
	const path = "/identity.v1.IdentityService/BeginIdentityVerification"
	cfg := &config.Config{
		RateLimitWindowSeconds: 60,
		RateLimitIDVPerIP:      2,
		// Other quotas non-zero so unrelated paths stay enabled.
		RateLimitSignupPerIP:       10,
		RateLimitLoginPerIP:        30,
		RateLimitResetPerIP:        5,
		RateLimitVerifyPerIP:       20,
		RateLimitPasswordlessPerIP: 5,
		RateLimitPhonePerIP:        5,
	}
	limits := buildRateLimits(cfg)

	byPath := map[string]middleware.PathLimit{}
	for _, l := range limits {
		byPath[l.PathPrefix] = l
	}
	require.Contains(t, byPath, path, "IDV begin path must have a rate limit")

	handler := middleware.RateLimitMiddleware(limits, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	codes := make([]int, 3)
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Header.Set(middleware.ClientIPHeader, "9.9.9.9")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		codes[i] = w.Code
	}
	assert.Equal(t, http.StatusOK, codes[0], "IDV begin req 1")
	assert.Equal(t, http.StatusOK, codes[1], "IDV begin req 2")
	assert.Equal(t, http.StatusTooManyRequests, codes[2], "IDV begin req 3 over quota")
}

// TestBuildRateLimits_AssurancePathsLimited asserts the three
// client-assurance endpoints carry a per-IP quota. They are JWT-exempt, and
// the exchange paths each spend an outbound provider request (Turnstile /
// reCAPTCHA siteverify, Google decodeIntegrityToken) plus an RSA signature
// and an audit row, while the challenge path writes a DB row — so an
// unlimited path would let an anonymous caller drive third-party quota,
// storage growth and outbound amplification.
func TestBuildRateLimits_AssurancePathsLimited(t *testing.T) {
	cfg := &config.Config{
		RateLimitWindowSeconds:  60,
		RateLimitAssurancePerIP: 2,
		// Other quotas non-zero so unrelated paths stay enabled.
		RateLimitSignupPerIP:       10,
		RateLimitLoginPerIP:        30,
		RateLimitResetPerIP:        5,
		RateLimitVerifyPerIP:       20,
		RateLimitPasswordlessPerIP: 5,
	}
	limits := buildRateLimits(cfg)

	byPath := map[string]middleware.PathLimit{}
	for _, l := range limits {
		byPath[l.PathPrefix] = l
	}
	assurancePaths := []string{
		"/identity.v1.IdentityService/CreateAssuranceChallenge",
		"/identity.v1.IdentityService/IssueAssuranceToken",
		"/identity.v1.IdentityService/RefreshAssuranceToken",
	}
	for _, p := range assurancePaths {
		require.Contains(t, byPath, p, "assurance path %s must have a rate limit", p)
	}

	handler := middleware.RateLimitMiddleware(limits, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for _, p := range assurancePaths {
		codes := make([]int, 3)
		for i := 0; i < 3; i++ {
			req := httptest.NewRequest(http.MethodPost, p, nil)
			req.Header.Set(middleware.ClientIPHeader, "203.0.113.9")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			codes[i] = rec.Code
		}
		assert.Equal(t, http.StatusOK, codes[0], "%s first request", p)
		assert.Equal(t, http.StatusOK, codes[1], "%s second request", p)
		assert.Equal(t, http.StatusTooManyRequests, codes[2], "%s must 429 past the quota", p)
	}
}

// TestBuildRateLimits_NonHumanIdentityCreationLimited asserts
// CreateNonHumanIdentity is metered on its own budget: every admitted call
// inserts a user row.
func TestBuildRateLimits_NonHumanIdentityCreationLimited(t *testing.T) {
	cfg := &config.Config{
		RateLimitWindowSeconds: 60,
		RateLimitSignupPerIP:   2,
		RateLimitLoginPerIP:    5,
		RateLimitResetPerIP:    5,
		RateLimitVerifyPerIP:   20,

		RateLimitPasswordlessPerIP: 5,
		RateLimitPhonePerIP:        5,
		RateLimitBootstrapPerIP:    5,
	}
	limits := buildRateLimits(cfg)
	var tag string
	for _, l := range limits {
		if l.PathPrefix == "/identity.v1.IdentityService/CreateNonHumanIdentity" {
			tag = l.Tag
		}
	}
	require.Equal(t, "non_human_identity_create", tag, "CreateNonHumanIdentity must carry its own rate limit")

	handler := middleware.RateLimitMiddleware(limits, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	assertQuotaExhausts(t, handler, "/identity.v1.IdentityService/CreateNonHumanIdentity", "7.7.7.8", 2)
}

// TestBuildRateLimits_ManagedMinorPathsLimited asserts the endpoints the
// managed-minor epic added are metered. Two distinct hazards: every one of
// them verifies a step-up password (a bcrypt) before it can refuse, so an
// unmetered path is an unthrottled password-guessing oracle against a stolen
// session; and CreateManagedChildAccount additionally inserts a user row per
// admitted call, the same unbounded row-insert primitive SignInAnonymously is
// quota'd for.
func TestBuildRateLimits_ManagedMinorPathsLimited(t *testing.T) {
	cfg := &config.Config{
		RateLimitWindowSeconds: 60,
		RateLimitSignupPerIP:   2,
		RateLimitLoginPerIP:    2,
		// Other quotas non-zero so unrelated paths stay enabled.
		RateLimitResetPerIP:        5,
		RateLimitVerifyPerIP:       20,
		RateLimitPasswordlessPerIP: 5,
		RateLimitPhonePerIP:        5,
		RateLimitBootstrapPerIP:    5,
	}
	limits := buildRateLimits(cfg)

	byPath := map[string]middleware.PathLimit{}
	for _, l := range limits {
		byPath[l.PathPrefix] = l
	}
	metered := []string{
		"/identity.v1.IdentityService/CreateManagedChildAccount",
		"/identity.v1.IdentityService/SubmitDateOfBirth",
		"/identity.v1.IdentityService/CompleteRequiredPasswordChange",
		"/identity.v1.IdentityService/BeginPasskeyRegistration",
		"/identity.v1.IdentityService/CompletePasskeyRegistration",
		"/identity.v1.IdentityService/GrantParentalConsent",
	}
	metered = append(metered, guardianManagementPaths...)
	for _, p := range metered {
		require.Contains(t, byPath, p, "path %s must carry a rate limit", p)
	}

	handler := middleware.RateLimitMiddleware(limits, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	// Account creation is metered on its own budget.
	assertQuotaExhausts(t, handler, "/identity.v1.IdentityService/CreateManagedChildAccount", "7.7.7.7", 2)

	// The seven guardian-management RPCs share ONE budget: two calls to
	// different RPCs exhaust it, and the third is refused whichever RPC it
	// hits. That is the point of the shared tag — the surface is capped as a
	// whole, not seven times over.
	shared := middleware.RateLimitMiddleware(limits, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	codes := make([]int, 0, 3)
	for _, p := range guardianManagementPaths[:3] {
		req := httptest.NewRequest(http.MethodPost, p, nil)
		req.Header.Set(middleware.ClientIPHeader, "8.8.8.8")
		w := httptest.NewRecorder()
		shared.ServeHTTP(w, req)
		codes = append(codes, w.Code)
	}
	assert.Equal(t, []int{http.StatusOK, http.StatusOK, http.StatusTooManyRequests}, codes,
		"the guardian-management surface shares one per-IP budget")
}

// assertQuotaExhausts drives quota+1 requests at path from one IP and asserts
// the last is refused.
func assertQuotaExhausts(t *testing.T, handler http.Handler, path, ip string, quota int) {
	t.Helper()
	for i := 0; i < quota; i++ {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Header.Set(middleware.ClientIPHeader, ip)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code, "%s request %d must be admitted", path, i+1)
	}
	req := httptest.NewRequest(http.MethodPost, path, nil)
	req.Header.Set(middleware.ClientIPHeader, ip)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	assert.Equal(t, http.StatusTooManyRequests, w.Code, "%s must refuse over quota", path)
}

// TestBuildRateLimits_DirectoryLookupLimited asserts LookupUsers carries its
// own per-IP quota: it is JWT-exempt, so without one a caller could drive a
// credential read per request, and a valid credential could walk the
// directory by guessing addresses at line rate.
func TestBuildRateLimits_DirectoryLookupLimited(t *testing.T) {
	const path = "/identity.v1.IdentityService/LookupUsers"
	cfg := &config.Config{
		RateLimitWindowSeconds:  60,
		RateLimitDirectoryPerIP: 2,
		// Other quotas non-zero so unrelated paths stay enabled.
		RateLimitSignupPerIP:       10,
		RateLimitLoginPerIP:        30,
		RateLimitResetPerIP:        5,
		RateLimitVerifyPerIP:       20,
		RateLimitPasswordlessPerIP: 5,
		RateLimitPhonePerIP:        5,
		RateLimitBootstrapPerIP:    5,
	}
	limits := buildRateLimits(cfg)
	var found bool
	for _, l := range limits {
		if l.PathPrefix == path {
			found = true
			require.Equal(t, "directory_lookup", l.Tag)
		}
	}
	require.True(t, found, "LookupUsers must carry a rate limit")

	handler := middleware.RateLimitMiddleware(limits, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	assertQuotaExhausts(t, handler, path, "9.9.9.9", 2)
}

// MatchTenantMemberPhones is authenticated like LookupUsers, so it carries
// the same per-IP bound on the credential reads a caller can drive, as a
// budget of its own: spending one directory read's budget leaves the other's.
func TestBuildRateLimits_PhoneMatchLimited(t *testing.T) {
	const (
		path   = "/identity.v1.IdentityService/MatchTenantMemberPhones"
		lookup = "/identity.v1.IdentityService/LookupUsers"
	)
	limits := buildRateLimits(&config.Config{RateLimitWindowSeconds: 60, RateLimitDirectoryPerIP: 2})
	pl, ok := middleware.MatchPathLimit(limits, path)
	require.True(t, ok, "MatchTenantMemberPhones must carry a rate limit")
	require.Equal(t, "directory_phone_match", pl.Tag)
	require.Empty(t, pl.Header, "every call is counted, whatever it presents")

	handler := middleware.RateLimitMiddleware(limits, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	assertQuotaExhausts(t, handler, path, "9.9.9.6", 2)
	assertQuotaExhausts(t, handler, lookup, "9.9.9.6", 2)
}

// The tenant-operator procedures share one per-IP budget, drawn only by
// requests that present a tenant_operator key: a caller holding the admin
// secret alone is not newly throttled, and a guessed key cannot be tried at
// line rate.
func TestBuildRateLimits_TenantOperatorLimited(t *testing.T) {
	cfg := &config.Config{RateLimitWindowSeconds: 60, RateLimitDirectoryPerIP: 2}
	limits := buildRateLimits(cfg)
	for _, path := range TenantOperatorProcedures {
		limit, ok := middleware.MatchPathLimit(limits, path)
		require.True(t, ok, path)
		require.Equal(t, "tenant_operator", limit.Tag, path)
		require.Equal(t, middleware.TenantOperatorKeyHeader, limit.Header, path)
	}
	handler := middleware.RateLimitMiddleware(limits, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	serve := func(path string, withKey bool) int {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Header.Set(middleware.ClientIPHeader, "9.9.9.7")
		if withKey {
			req.Header.Set(middleware.TenantOperatorKeyHeader, "ok_x.secret")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w.Code
	}
	first, second := TenantOperatorProcedures[0], TenantOperatorProcedures[len(TenantOperatorProcedures)-1]
	for i := 0; i < 4; i++ {
		require.Equal(t, http.StatusOK, serve(first, false), "a call without the key is not counted")
	}
	require.Equal(t, http.StatusOK, serve(first, true))
	require.Equal(t, http.StatusOK, serve(second, true))
	assert.Equal(t, http.StatusTooManyRequests, serve(first, true), "the tenant operations share one budget")
	assert.Equal(t, http.StatusTooManyRequests, serve(second, true))
	assert.Equal(t, http.StatusOK, serve(second, false), "the admin secret's callers stay unthrottled")
}

// TestBuildRateLimits_SCIMLimited asserts every request under /scim/v2/
// carries a per-IP quota, so the deployment-wide bearer token cannot be
// guessed at line rate, and that a zero quota switches it off like the other
// operator-tunable limits.
func TestBuildRateLimits_SCIMLimited(t *testing.T) {
	const path = "/scim/v2/Users"
	cfg := &config.Config{RateLimitWindowSeconds: 60, RateLimitSCIMPerIP: 2}
	limits := buildRateLimits(cfg)
	pl, ok := middleware.MatchPathLimit(limits, path)
	require.True(t, ok, "SCIM must carry a rate limit")
	require.Equal(t, "scim", pl.Tag)

	handler := middleware.RateLimitMiddleware(limits, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	assertQuotaExhausts(t, handler, path, "9.9.9.9", 2)

	cfg.RateLimitSCIMPerIP = 0
	pl, _ = middleware.MatchPathLimit(buildRateLimits(cfg), path)
	now := time.Now()
	for i := range 50 {
		require.True(t, pl.Allow(nil, "9.9.9.9", now), "a zero quota admits request %d", i+1)
	}
}

// Every limiter counts over the configured window, which the 429's
// Retry-After then reports; an unset window falls back to one minute.
func TestBuildRateLimits_WindowFromConfig(t *testing.T) {
	cfg := &config.Config{RateLimitWindowSeconds: 90, RateLimitDirectoryPerIP: 1}
	pl, ok := middleware.MatchPathLimit(buildRateLimits(cfg), "/identity.v1.IdentityService/LookupUsers")
	require.True(t, ok)
	assert.Equal(t, 90*time.Second, pl.Limiter.Window())
	assert.Equal(t, 90, pl.RetryAfterSeconds())

	pl, ok = middleware.MatchPathLimit(buildRateLimits(&config.Config{RateLimitDirectoryPerIP: 1}), "/identity.v1.IdentityService/LookupUsers")
	require.True(t, ok)
	assert.Equal(t, time.Minute, pl.Limiter.Window(), "a window left at zero is the default minute")
}

// TestBuildRateLimits_UsernameSignupLimited asserts UsernameSignup is on the
// per-IP signup quota and shares PasswordSignup's budget: an IP that spent
// it on one sign-up RPC cannot start over on the other.
func TestBuildRateLimits_UsernameSignupLimited(t *testing.T) {
	cfg := &config.Config{
		RateLimitWindowSeconds:     60,
		RateLimitSignupPerIP:       2,
		RateLimitLoginPerIP:        30,
		RateLimitResetPerIP:        5,
		RateLimitVerifyPerIP:       20,
		RateLimitPasswordlessPerIP: 5,
	}
	limits := buildRateLimits(cfg)
	byPath := map[string]middleware.PathLimit{}
	for _, l := range limits {
		byPath[l.PathPrefix] = l
	}
	require.Contains(t, byPath, "/identity.v1.IdentityService/UsernameSignup")

	handler := middleware.RateLimitMiddleware(limits, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	call := func(path string) int {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Header.Set(middleware.ClientIPHeader, "9.9.9.8")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w.Code
	}
	assert.Equal(t, http.StatusOK, call("/identity.v1.IdentityService/PasswordSignup"))
	assert.Equal(t, http.StatusOK, call("/identity.v1.IdentityService/UsernameSignup"))
	assert.Equal(t, http.StatusTooManyRequests, call("/identity.v1.IdentityService/UsernameSignup"), "shared budget spent")
	assert.Equal(t, http.StatusTooManyRequests, call("/identity.v1.IdentityService/PasswordSignup"), "shared budget spent")
}

// SignUpWithTenantInvitation creates an account and hashes a password, so it
// spends the sign-up budget PasswordSignup and UsernameSignup share.
func TestBuildRateLimits_InvitationSignupSharesTheSignupBudget(t *testing.T) {
	const invited = "/identity.v1.IdentityService/SignUpWithTenantInvitation"
	limits := buildRateLimits(&config.Config{RateLimitWindowSeconds: 60, RateLimitSignupPerIP: 2, RateLimitVerifyPerIP: 5})
	pl, ok := middleware.MatchPathLimit(limits, invited)
	require.True(t, ok, "SignUpWithTenantInvitation must carry a rate limit")
	require.Equal(t, "signup", pl.Tag)

	handler := middleware.RateLimitMiddleware(limits, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	call := func(path string) int {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Header.Set(middleware.ClientIPHeader, "198.51.100.12")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w.Code
	}
	assert.Equal(t, http.StatusOK, call(invited))
	assert.Equal(t, http.StatusOK, call("/identity.v1.IdentityService/PasswordSignup"))
	assert.Equal(t, http.StatusTooManyRequests, call(invited), "shared budget spent")
	assert.Equal(t, http.StatusTooManyRequests, call("/identity.v1.IdentityService/UsernameSignup"), "shared budget spent")
	assert.Equal(t, http.StatusOK, call("/identity.v1.IdentityService/GetTenantInvitation"), "reading the invitation spends its own budget")
}

// TestBuildRateLimits_MergeAccountsLimited asserts MergeAccounts, which
// verifies another account's password, is on the per-IP login quota.
func TestBuildRateLimits_MergeAccountsLimited(t *testing.T) {
	cfg := &config.Config{RateLimitWindowSeconds: 60, RateLimitLoginPerIP: 1, RateLimitSignupPerIP: 5, RateLimitResetPerIP: 5, RateLimitVerifyPerIP: 5, RateLimitPasswordlessPerIP: 5}
	limits := buildRateLimits(cfg)
	handler := middleware.RateLimitMiddleware(limits, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	call := func() int {
		req := httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/MergeAccounts", nil)
		req.Header.Set(middleware.ClientIPHeader, "203.0.113.9")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w.Code
	}
	assert.Equal(t, http.StatusOK, call())
	assert.Equal(t, http.StatusTooManyRequests, call())
}

// The two RPCs a new device calls during a QR sign-in are unauthenticated, so
// both carry a per-IP quota: initiating on the login budget like the other
// sign-in starts, polling on its own budget, sized for a device that polls by
// design. Each is its own budget, and a zero poll quota switches it off.
func TestBuildRateLimits_QrLoginLimited(t *testing.T) {
	const (
		initiate = "/identity.v1.IdentityService/InitiateQrLogin"
		poll     = "/identity.v1.IdentityService/PollQrLogin"
	)
	cfg := &config.Config{RateLimitWindowSeconds: 60, RateLimitLoginPerIP: 2, RateLimitQrPollPerIP: 3}
	limits := buildRateLimits(cfg)
	for path, tag := range map[string]string{initiate: "qr_initiate", poll: "qr_poll"} {
		pl, ok := middleware.MatchPathLimit(limits, path)
		require.True(t, ok, "%s must carry a rate limit", path)
		require.Equal(t, tag, pl.Tag)
	}

	handler := middleware.RateLimitMiddleware(limits, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	assertQuotaExhausts(t, handler, initiate, "9.9.9.9", 2)
	assertQuotaExhausts(t, handler, poll, "9.9.9.9", 3)

	cfg.RateLimitQrPollPerIP = 0
	pl, _ := middleware.MatchPathLimit(buildRateLimits(cfg), poll)
	now := time.Now()
	for i := range 50 {
		require.True(t, pl.Allow(nil, "9.9.9.9", now), "a zero quota admits poll %d", i+1)
	}
}

// The delegated OAuth calls share the protocol budget, introspection has its
// own, and neither reaches CreateNonHumanIdentity, which stays on the sign-up
// budget.
func TestBuildRateLimitsNonHumanIdentityDelegationPaths(t *testing.T) {
	limits := buildRateLimits(&config.Config{
		NonHumanIdentityDelegationEnabled: true, RateLimitWindowSeconds: 60,
		RateLimitSignupPerIP: 1, NonHumanIdentityDelegationProtocolPerIP: 3, NonHumanIdentityDelegationIntrospectionPerIP: 5,
	})
	for _, path := range []string{
		nonHumanIdentityDelegationAuthorizePath,
		nonHumanIdentityDelegationTokenPath,
		nonHumanIdentityDelegationRevokePath,
		identityconnectgen.IdentityServiceGetNonHumanIdentityAuthorizationProcedure,
		identityconnectgen.IdentityServiceDecideNonHumanIdentityAuthorizationProcedure,
		identityconnectgen.IdentityServiceListNonHumanIdentityDelegationsProcedure,
		identityconnectgen.IdentityServiceRevokeNonHumanIdentityDelegationProcedure,
	} {
		t.Run(path, func(t *testing.T) {
			limit, ok := middleware.MatchPathLimit(limits, path)
			require.True(t, ok)
			require.Equal(t, "non_human_identity_delegation_protocol", limit.Tag)
		})
	}
	limit, ok := middleware.MatchPathLimit(limits, nonHumanIdentityDelegationIntrospectPath)
	require.True(t, ok)
	require.Equal(t, "non_human_identity_delegation_introspection", limit.Tag)

	handler := middleware.RateLimitMiddleware(limits, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	assertQuotaExhausts(t, handler, identityconnectgen.IdentityServiceDecideNonHumanIdentityAuthorizationProcedure, "203.0.113.9", 3)
	assertQuotaExhausts(t, handler, identityconnectgen.IdentityServiceCreateNonHumanIdentityProcedure, "203.0.113.9", 1)
	assertQuotaExhausts(t, handler, nonHumanIdentityDelegationIntrospectPath, "203.0.113.9", 5)
}

// TestBuildRateLimits_TenantCreationLimited asserts CreateTenant is metered on
// its own budget, and that the budget does not reach CreateTenantInvitation,
// whose name it prefixes.
func TestBuildRateLimits_TenantCreationLimited(t *testing.T) {
	cfg := &config.Config{
		RateLimitWindowSeconds: 60,
		RateLimitSignupPerIP:   2,
		RateLimitLoginPerIP:    5,
		RateLimitResetPerIP:    5,
		RateLimitVerifyPerIP:   20,

		RateLimitPasswordlessPerIP: 5,
		RateLimitPhonePerIP:        5,
		RateLimitBootstrapPerIP:    5,
	}
	limits := buildRateLimits(cfg)
	var tag string
	for _, l := range limits {
		if l.PathPrefix == "/identity.v1.IdentityService/CreateTenant" {
			tag = l.Tag
		}
	}
	require.Equal(t, "tenant_create", tag, "CreateTenant must carry its own rate limit")

	handler := middleware.RateLimitMiddleware(limits, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	assertQuotaExhausts(t, handler, "/identity.v1.IdentityService/CreateTenant", "7.7.7.9", 2)

	// The same address is still admitted to CreateTenantInvitation.
	req := httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/CreateTenantInvitation", nil)
	req.Header.Set(middleware.ClientIPHeader, "7.7.7.9")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code, "CreateTenantInvitation must not share CreateTenant's budget")
}

// TestBuildRateLimits_ProjectCreationLimited asserts CreateProject is metered
// per IP on its own budget: the per-account limit bounds what one account
// owns, and this bounds one address making accounts to get around it.
func TestBuildRateLimits_ProjectCreationLimited(t *testing.T) {
	const (
		create = "/identity.v1.IdentityService/CreateProject"
		list   = "/identity.v1.IdentityService/ListMyProjects"
	)
	cfg := &config.Config{
		RateLimitWindowSeconds: 60,
		RateLimitSignupPerIP:   2,
		RateLimitLoginPerIP:    5,
		RateLimitResetPerIP:    5,
		RateLimitVerifyPerIP:   20,

		RateLimitPasswordlessPerIP: 5,
		RateLimitPhonePerIP:        5,
		RateLimitBootstrapPerIP:    5,
	}
	limits := buildRateLimits(cfg)
	var tag string
	for _, l := range limits {
		if l.PathPrefix == create {
			tag = l.Tag
		}
	}
	require.Equal(t, "project_create", tag, "CreateProject must carry its own rate limit")

	handler := middleware.RateLimitMiddleware(limits, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	assertQuotaExhausts(t, handler, create, "7.7.7.11", 2)

	// The same address still reads its projects, and still creates a tenant:
	// each creation spends a budget of its own.
	for _, path := range []string{list, "/identity.v1.IdentityService/CreateTenant"} {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Header.Set(middleware.ClientIPHeader, "7.7.7.11")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code, "%s must not share CreateProject's budget", path)
	}
}

// TestBuildRateLimits_TenantInvitationLimited asserts CreateTenantInvitation,
// which sends an email per admitted call, is metered per IP on its own budget,
// apart from CreateTenant's, and that a zero quota switches it off.
func TestBuildRateLimits_TenantInvitationLimited(t *testing.T) {
	const (
		invite = "/identity.v1.IdentityService/CreateTenantInvitation"
		create = "/identity.v1.IdentityService/CreateTenant"
	)
	cfg := &config.Config{RateLimitWindowSeconds: 60, RateLimitSignupPerIP: 2, RateLimitInvitationPerIP: 3}
	limits := buildRateLimits(cfg)
	pl, ok := middleware.MatchPathLimit(limits, invite)
	require.True(t, ok, "CreateTenantInvitation must carry a rate limit")
	require.Equal(t, "tenant_invitation", pl.Tag)
	for _, other := range []string{
		"/identity.v1.IdentityService/AcceptTenantInvitation",
		"/identity.v1.IdentityService/ListTenantInvitations",
	} {
		if got, ok := middleware.MatchPathLimit(limits, other); ok {
			require.NotEqual(t, "tenant_invitation", got.Tag, "%s must not spend the invitation budget", other)
		}
	}

	handler := middleware.RateLimitMiddleware(limits, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	assertQuotaExhausts(t, handler, invite, "198.51.100.7", 3)
	assertQuotaExhausts(t, handler, create, "198.51.100.7", 2)

	cfg.RateLimitInvitationPerIP = 0
	pl, _ = middleware.MatchPathLimit(buildRateLimits(cfg), invite)
	now := time.Now()
	for i := range 50 {
		require.True(t, pl.Allow(nil, "198.51.100.7", now), "a zero quota admits invitation %d", i+1)
	}
}

// GetTenantInvitation is unauthenticated, so it carries a per-IP budget of
// its own, the verification budget's size: reading invitations spends no
// other RPC's budget, and no other RPC spends its.
func TestBuildRateLimits_TenantInvitationReadLimited(t *testing.T) {
	const (
		read   = "/identity.v1.IdentityService/GetTenantInvitation"
		invite = "/identity.v1.IdentityService/CreateTenantInvitation"
		policy = "/identity.v1.IdentityService/GetProjectEmailDelivery"
	)
	cfg := &config.Config{RateLimitWindowSeconds: 60, RateLimitVerifyPerIP: 2, RateLimitInvitationPerIP: 2}
	limits := buildRateLimits(cfg)
	pl, ok := middleware.MatchPathLimit(limits, read)
	require.True(t, ok, "GetTenantInvitation must carry a rate limit")
	require.Equal(t, "tenant_invitation_read", pl.Tag)
	require.Empty(t, pl.Header, "every call is counted")

	handler := middleware.RateLimitMiddleware(limits, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	assertQuotaExhausts(t, handler, read, "198.51.100.11", 2)
	assertQuotaExhausts(t, handler, invite, "198.51.100.11", 2)
	assertQuotaExhausts(t, handler, policy, "198.51.100.11", 2)
}

// TestBuildRateLimits_TenantDomainLimited asserts CreateDomain and
// VerifyDomain spend one per-IP budget, apart from every other RPC's, and
// that a zero quota switches it off.
func TestBuildRateLimits_TenantDomainLimited(t *testing.T) {
	const (
		create = "/identity.v1.IdentityService/CreateDomain"
		verify = "/identity.v1.IdentityService/VerifyDomain"
		list   = "/identity.v1.IdentityService/ListTenantDomains"
	)
	cfg := &config.Config{RateLimitWindowSeconds: 60, RateLimitDomainPerIP: 3, RateLimitInvitationPerIP: 1}
	limits := buildRateLimits(cfg)
	for _, path := range []string{create, verify} {
		pl, ok := middleware.MatchPathLimit(limits, path)
		require.True(t, ok, "%s must carry a rate limit", path)
		require.Equal(t, "tenant_domain", pl.Tag)
	}
	if got, ok := middleware.MatchPathLimit(limits, list); ok {
		require.NotEqual(t, "tenant_domain", got.Tag, "listing must not spend the domain budget")
	}

	handler := middleware.RateLimitMiddleware(limits, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for _, path := range []string{create, create} {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Header.Set(middleware.ClientIPHeader, "198.51.100.9")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
	}
	assertQuotaExhausts(t, handler, verify, "198.51.100.9", 1)
	assertQuotaExhausts(t, handler, "/identity.v1.IdentityService/CreateTenantInvitation", "198.51.100.9", 1)

	cfg.RateLimitDomainPerIP = 0
	pl, _ := middleware.MatchPathLimit(buildRateLimits(cfg), verify)
	now := time.Now()
	for i := range 50 {
		require.True(t, pl.Allow(nil, "198.51.100.9", now), "a zero quota admits attempt %d", i+1)
	}
}

func TestManagedChildAuthorization_HasIndependentCapacity(t *testing.T) {
	cfg := newTestConfig()
	require.NoError(t, cfg.Validate())
	cfg.RateLimitDirectoryPerIP = 2
	handler := middleware.RateLimitMiddleware(buildRateLimits(cfg), nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	assertQuotaExhausts(t, handler, identityconnectgen.IdentityServiceLookupUsersProcedure, "9.9.9.9", 2)
	// One hundred devices with a protected operation every 30 seconds need
	// 200 checks per minute; that must not consume account-directory capacity.
	assertQuotaExhausts(t, handler, identityconnectgen.IdentityServiceGetManagedChildAuthorizationProcedure, "9.9.9.9", config.DefaultRateLimitManagedChildAuthPerIP)
}

// Removing a recovery email spends the budget adding one does, and removing
// the phone the budget requesting a phone code does: a removal that ends
// sessions clears the session cache, so one source cannot loop on it.
func TestBuildRateLimits_RemovalsShareTheirSurfacesBudget(t *testing.T) {
	cfg := &config.Config{
		RateLimitWindowSeconds:     60,
		RateLimitPasswordlessPerIP: 2,
		RateLimitPhonePerIP:        2,
		RateLimitSignupPerIP:       10,
		RateLimitLoginPerIP:        30,
		RateLimitResetPerIP:        5,
		RateLimitVerifyPerIP:       20,
	}
	handler := middleware.RateLimitMiddleware(buildRateLimits(cfg), nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	call := func(path string) int {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Header.Set(middleware.ClientIPHeader, "9.9.9.9")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w.Code
	}
	for request, remove := range map[string]string{
		"/identity.v1.IdentityService/RequestRecoveryEmail":     "/identity.v1.IdentityService/RemoveRecoveryEmail",
		"/identity.v1.IdentityService/RequestPhoneVerification": "/identity.v1.IdentityService/RemovePhone",
	} {
		assert.Equal(t, http.StatusOK, call(request), request)
		assert.Equal(t, http.StatusOK, call(remove), remove)
		assert.Equal(t, http.StatusTooManyRequests, call(remove), "%s after %s spent the budget", remove, request)
		assert.Equal(t, http.StatusTooManyRequests, call(request), "%s after %s spent the budget", request, remove)
	}
}

// CheckManagedAddresses reads who holds the addresses named, so it carries a
// per-IP budget of its own, the invitation budget's size: checking spends no
// invitation budget, and inviting spends none of the check's.
func TestBuildRateLimits_ManagedAddressCheckLimited(t *testing.T) {
	const (
		check  = "/identity.v1.IdentityService/CheckManagedAddresses"
		invite = "/identity.v1.IdentityService/CreateTenantInvitation"
	)
	cfg := &config.Config{RateLimitWindowSeconds: 60, RateLimitInvitationPerIP: 2}
	limits := buildRateLimits(cfg)
	pl, ok := middleware.MatchPathLimit(limits, check)
	require.True(t, ok, "CheckManagedAddresses must carry a rate limit")
	require.Equal(t, "managed_address_check", pl.Tag)

	handler := middleware.RateLimitMiddleware(limits, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	assertQuotaExhausts(t, handler, check, "198.51.100.12", 2)
	assertQuotaExhausts(t, handler, invite, "198.51.100.12", 2)
}

// TestBuildRateLimits_AdminHelpLimitedWithManagedAccounts: RequestAdminHelp
// gets the passwordless per-IP budget only where managed accounts are on,
// as a request about one mails its tenant's owners and admins; off, it has
// no per-IP limit, as before.
func TestBuildRateLimits_AdminHelpLimitedWithManagedAccounts(t *testing.T) {
	path := identityconnectgen.IdentityServiceRequestAdminHelpProcedure
	cfg := &config.Config{RateLimitWindowSeconds: 60, RateLimitPasswordlessPerIP: 2}
	_, found := middleware.MatchPathLimit(buildRateLimits(cfg), path)
	assert.False(t, found, "with managed accounts off RequestAdminHelp has no per-IP limit")

	cfg.ManagedAccountsEnabled = true
	limit, found := middleware.MatchPathLimit(buildRateLimits(cfg), path)
	require.True(t, found)
	assert.Equal(t, "admin_help", limit.Tag)
	now := time.Now()
	assert.True(t, limit.Allow(nil, "9.9.9.9", now))
	assert.True(t, limit.Allow(nil, "9.9.9.9", now))
	assert.False(t, limit.Allow(nil, "9.9.9.9", now), "the third request in the window is over the budget")
}

// The per-identity sign-in budget counts over the same window as every
// per-address limit: a window left at zero is the default minute, not one
// that renews on every attempt and so never limits.
func TestNonHumanIdentityLimiter_ZeroWindowIsTheDefaultMinute(t *testing.T) {
	for _, window := range []int{0, -5, 60} {
		limiter := nonHumanIdentityLimiter(&config.Config{RateLimitWindowSeconds: window, RateLimitNonHumanIdentityPerIdentity: 2})
		now := time.Now()
		assert.True(t, limiter.Allow("acme\x00identity", now), "window %d: first", window)
		assert.True(t, limiter.Allow("acme\x00identity", now.Add(time.Second)), "window %d: second", window)
		assert.False(t, limiter.Allow("acme\x00identity", now.Add(2*time.Second)), "window %d: a third within the minute", window)
		assert.True(t, limiter.Allow("acme\x00identity", now.Add(time.Minute+time.Second)), "window %d: the next window", window)
	}
}

// The public SAML metadata document carries a per-IP quota where the server
// serves SAML, and none where it does not, so a project's key is not opened
// and parsed at line rate by an unauthenticated caller.
func TestBuildRateLimits_SAMLMetadataLimited(t *testing.T) {
	cfg := &config.Config{RateLimitWindowSeconds: 60, SAMLIDPEnabled: true, RateLimitSAMLMetadataPerIP: 2}
	limits := buildRateLimits(cfg)
	pl, ok := middleware.MatchPathLimit(limits, samlidp.MetadataPath)
	require.True(t, ok, "the SAML metadata path must carry a rate limit")
	require.Equal(t, "saml_metadata", pl.Tag)

	handler := middleware.RateLimitMiddleware(limits, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	assertQuotaExhausts(t, handler, samlidp.MetadataPath, "9.9.9.9", 2)

	off := &config.Config{RateLimitWindowSeconds: 60, RateLimitSAMLMetadataPerIP: 2}
	_, ok = middleware.MatchPathLimit(buildRateLimits(off), samlidp.MetadataPath)
	require.False(t, ok, "no limit for a surface that is not served")
}
