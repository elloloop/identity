package app

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnectgen "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/grant"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/pkg/samlidp"
)

// The calls that begin a proof share one budget for a network, as large as the one for what is typed after them.
func TestBuildRateLimits_WhatBeginsAProofSharesOneBudget(t *testing.T) {
	handler := middleware.RateLimitMiddleware(buildRateLimits(&config.Config{
		RateLimitWindowSeconds: 60, RateLimitPasswordlessPerIP: 1, RateLimitLoginPerIP: len(beginningProcedures),
	}), time.Now, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	for _, want := range []int{http.StatusOK, http.StatusTooManyRequests} {
		for _, p := range beginningProcedures {
			req := httptest.NewRequest(http.MethodPost, p, nil)
			req.Header.Set(middleware.ClientIPHeader, "9.9.9.9")
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			assert.Equal(t, want, w.Code, p)
		}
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

	handler := middleware.RateLimitMiddleware(limits, time.Now, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	assertQuotaExhausts(t, handler, "/identity.v1.IdentityService/CreateNonHumanIdentity", "7.7.7.8", 2)
}

// TestBuildRateLimits_EveryStepUpPasswordIsLimited asserts every call that
// takes a step-up password has a budget by network, also one somebody adds: a
// stolen session is not to be where a password is guessed.
func TestBuildRateLimits_EveryStepUpPasswordIsLimited(t *testing.T) {
	limits := buildRateLimits(&config.Config{
		RateLimitWindowSeconds: 60, RateLimitSignupPerIP: 2, RateLimitLoginPerIP: 2, RateLimitVerifyPerIP: 2, RateLimitPasswordlessPerIP: 2,
	})
	service := identitypb.File_identity_v1_identity_proto.Services().ByName("IdentityService")
	asked := 0
	for i := range service.Methods().Len() {
		method := service.Methods().Get(i)
		if method.Input().Fields().ByName("step_up_password") == nil {
			continue
		}
		asked++
		_, limited := middleware.MatchPathLimit(limits, "/"+string(service.FullName())+"/"+string(method.Name()))
		assert.True(t, limited, "%s has a budget", method.Name())
	}
	assert.Greater(t, asked, 10)
}

// TestBuildRateLimits_GuardianInvitationsLimited asserts a link to look after a
// child is read against the budget every other invitation's token has.
func TestBuildRateLimits_GuardianInvitationsLimited(t *testing.T) {
	limits := buildRateLimits(&config.Config{RateLimitWindowSeconds: 60, RateLimitVerifyPerIP: 2})
	handler := middleware.RateLimitMiddleware(limits, time.Now, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	assertQuotaExhausts(t, handler, identityconnectgen.IdentityServiceGetGuardianInvitationProcedure, "7.7.7.9", 2)
}

// Whoever has no token can only call what a non-human identity signs, and one address has one budget for all of it. What
// acts on identities has another, so that a flood of forged signatures stops nobody from switching an identity off.
func TestBuildRateLimits_NonHumanIdentityCallsAreLimitedPerAddress(t *testing.T) {
	for name, calls := range map[string][]string{
		"what it signs": NonHumanIdentityAssertionProcedures, "what is done to it": NonHumanIdentityControlProcedures,
	} {
		t.Run(name, func(t *testing.T) {
			handler := middleware.RateLimitMiddleware(buildRateLimits(&config.Config{
				RateLimitWindowSeconds: 60, RateLimitNonHumanIdentityPerIP: len(calls),
			}), time.Now, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
			ask := func(call, address string) int {
				req := httptest.NewRequest(http.MethodPost, call, nil)
				req.Header.Set(middleware.ClientIPHeader, address)
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, req)
				return w.Code
			}
			for _, want := range []int{http.StatusOK, http.StatusTooManyRequests} {
				for _, call := range calls {
					assert.Equal(t, want, ask(call, "9.9.9.9"), call)
				}
			}
			assert.Equal(t, http.StatusOK, ask(calls[0], "9.9.9.8"), "another address has a budget of its own")
		})
	}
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

	handler := middleware.RateLimitMiddleware(limits, time.Now, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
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

	handler := middleware.RateLimitMiddleware(limits, time.Now, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	assertQuotaExhausts(t, handler, path, "9.9.9.6", 2)
	assertQuotaExhausts(t, handler, lookup, "9.9.9.6", 2)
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

	handler := middleware.RateLimitMiddleware(limits, time.Now, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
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

	handler := middleware.RateLimitMiddleware(limits, time.Now, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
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

// The addresses of programs have budgets by what is done at them, whatever else is switched on, and none of them reaches
// CreateNonHumanIdentity, which stays on the sign-up budget.
func TestBuildRateLimitsProgramPaths(t *testing.T) {
	limits := buildRateLimits(&config.Config{
		RateLimitWindowSeconds: 60, RateLimitSignupPerIP: 1, OIDCProviderTokenPerIP: 3, OIDCProviderPerIP: 2,
	})
	for path, tag := range map[string]string{
		grant.TokenPath:      "program_token",
		grant.RevokePath:     "program_token",
		grant.AuthorizePath:  "program_page",
		grant.AskPage:        "program_page",
		grant.CodePage:       "program_page",
		grant.RegisterPath:   "program_register",
		grant.DevicePath:     "program_register",
		grant.IntrospectPath: "program_introspect",
	} {
		t.Run(path, func(t *testing.T) {
			limit, ok := middleware.MatchPathLimit(limits, path)
			require.True(t, ok)
			require.Equal(t, tag, limit.Tag)
		})
	}

	handler := middleware.RateLimitMiddleware(limits, time.Now, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	assertQuotaExhausts(t, handler, grant.TokenPath, "203.0.113.9", 3)
	assertQuotaExhausts(t, handler, grant.AuthorizePath, "203.0.113.9", 2)
	assertQuotaExhausts(t, handler, identityconnectgen.IdentityServiceCreateNonHumanIdentityProcedure, "203.0.113.9", 1)
	assertQuotaExhausts(t, handler, grant.IntrospectPath, "203.0.113.9", programServiceAsksPerIP)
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

	handler := middleware.RateLimitMiddleware(limits, time.Now, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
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

	handler := middleware.RateLimitMiddleware(limits, time.Now, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	assertQuotaExhausts(t, handler, read, "198.51.100.11", 2)
	assertQuotaExhausts(t, handler, invite, "198.51.100.11", 2)
	assertQuotaExhausts(t, handler, policy, "198.51.100.11", 2)
}

func TestManagedChildAuthorization_HasIndependentCapacity(t *testing.T) {
	cfg := newTestConfig()
	require.NoError(t, cfg.Validate())
	cfg.RateLimitDirectoryPerIP = 2
	handler := middleware.RateLimitMiddleware(buildRateLimits(cfg), time.Now, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	assertQuotaExhausts(t, handler, identityconnectgen.IdentityServiceLookupUsersProcedure, "9.9.9.9", 2)
	// One hundred devices with a protected operation every 30 seconds need
	// 200 checks per minute; that must not consume account-directory capacity.
	assertQuotaExhausts(t, handler, identityconnectgen.IdentityServiceGetManagedChildAuthorizationProcedure, "9.9.9.9", config.DefaultRateLimitManagedChildAuthPerIP)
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

	handler := middleware.RateLimitMiddleware(limits, time.Now, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	assertQuotaExhausts(t, handler, check, "198.51.100.12", 2)
	assertQuotaExhausts(t, handler, invite, "198.51.100.12", 2)
}

// TestBuildRateLimits_AdminHelpLimitedWithManagedAccounts: RequestAdminHelp
// mails a tenant's owners and admins, so it has the passwordless per-IP budget,
// whether or not the host has managed accounts on.
func TestBuildRateLimits_AdminHelpLimitedWithManagedAccounts(t *testing.T) {
	path := identityconnectgen.IdentityServiceRequestAdminHelpProcedure
	for _, managed := range []bool{false, true} {
		cfg := &config.Config{RateLimitWindowSeconds: 60, RateLimitPasswordlessPerIP: 2, ManagedAccountsEnabled: managed}
		limit, found := middleware.MatchPathLimit(buildRateLimits(cfg), path)
		require.True(t, found)
		assert.Equal(t, "admin_help", limit.Tag)
		now := time.Now()
		assert.True(t, limit.Allow(nil, "9.9.9.9", now))
		assert.True(t, limit.Allow(nil, "9.9.9.9", now))
		assert.False(t, limit.Allow(nil, "9.9.9.9", now), "the third request in the window is over the budget")
	}
}

// Calls that do the same thing by another name spend one budget, whichever is
// called first, and a network that has spent it holds nobody else back.
func TestBuildRateLimits_OneBudgetForOneWayIn(t *testing.T) {
	t.Parallel()
	const service = "/identity.v1.IdentityService/"
	for name, calls := range map[string][]string{
		"what can be guessed": {
			"PasswordLogin", "FinishProof", "VerifyEmailLoginCode", "VerifyTotp", "VerifyEmail", "ConfirmEmailChange",
			"VerifyPhoneCode", "MergeAccounts", "GetAskingProgram",
		},
		"what begins a proof":        {"StartProof", "RequestEmailLoginCode", "RequestEmailChange"},
		"a reset":                    {"RequestPasswordReset", "ConfirmPasswordReset"},
		"an account with a password": {"PasswordSignup", "UsernameSignup", "SignUpWithTenantInvitation", "AcceptInvitation"},
		"invitations":                {"CreateTenantInvitation", "CreateTenantInvitations"},
		"an invitation's token":      {"GetTenantInvitation", "ReportInvitation"},
		"a provider's answer":        {"OAuthLogin", "RedeemOAuthCode"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, first := range calls {
				limits := buildRateLimits(edgeEverythingOn(t))
				handler := middleware.RateLimitMiddleware(limits, time.Now, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusOK)
				}))
				assertQuotaExhausts(t, handler, service+first, "192.0.2.1", 5)
				for n, other := range calls {
					assert.Equal(t, http.StatusTooManyRequests, limitedCode(handler, service+other, "192.0.2.1"), "%s after %s", other, first)
					elsewhere := fmt.Sprintf("192.0.2.%d", n+2)
					assert.Equal(t, http.StatusOK, limitedCode(handler, service+other, elsewhere), "%s from another network", other)
				}
			}
		})
	}
}

// A limit for a path that is no call of the contract holds nobody.
func TestBuildRateLimits_EveryCallWithALimitIsServed(t *testing.T) {
	t.Parallel()
	for _, limit := range buildRateLimits(edgeEverythingOn(t)) {
		if call, ok := strings.CutPrefix(limit.PathPrefix, "/identity.v1.IdentityService/"); ok {
			assert.Contains(t, identity.Asks, call, limit.Tag)
		}
	}
}

func limitedCode(handler http.Handler, path, network string) int {
	req := httptest.NewRequest(http.MethodPost, path, nil)
	req.Header.Set(middleware.ClientIPHeader, network)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	return w.Code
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

	handler := middleware.RateLimitMiddleware(limits, time.Now, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	assertQuotaExhausts(t, handler, samlidp.MetadataPath, "9.9.9.9", 2)

	off := &config.Config{RateLimitWindowSeconds: 60, RateLimitSAMLMetadataPerIP: 2}
	_, ok = middleware.MatchPathLimit(buildRateLimits(off), samlidp.MetadataPath)
	require.False(t, ok, "no limit for a surface that is not served")
}
