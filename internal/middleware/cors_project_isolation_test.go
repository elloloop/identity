package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/origin"
	"github.com/elloloop/identity/internal/service"
)

const (
	corsHostOrigin     = "https://hub.example.test"
	corsProjectAOrigin = "https://app.acme.example.test"
	corsProjectBOrigin = "https://app.globex.example.test"
	corsProjectAHost   = "auth.acme.example.test"
	corsProjectBHost   = "auth.globex.example.test"
	corsUnclaimedHost  = "unclaimed.example.test"
	corsRPCPath        = "/identity.v1.IdentityService/GetCurrentUser"
)

// projectCORS is the CORS policy a test project resolves with.
type projectCORS struct {
	hostDefault bool
	origins     []string
}

func (p projectCORS) resolved(t *testing.T, id string) *service.ResolvedProject {
	t.Helper()
	var allow origin.Allowlist
	if len(p.origins) > 0 {
		var err error
		allow, err = origin.ValidateAllowedOrigins(p.origins, true)
		require.NoError(t, err)
	}
	rp := &service.ResolvedProject{ID: id, StorageScopeID: id, CORSAllowedOrigins: allow}
	if p.hostDefault {
		rp.CORSSource = service.IntegrationSourceHostDefault
	}
	return rp
}

// withProjectScope returns a request whose context carries a ProjectScope with
// the given CORS policy, as the project resolver would.
func withProjectScope(t *testing.T, req *http.Request, p projectCORS) *http.Request {
	t.Helper()
	ctx := service.WithProjectScope(req.Context(), p.resolved(t, "proj-A").Scope())
	return req.WithContext(ctx)
}

// corsChain is the production order: the project resolver runs outside CORS,
// so a preflight, which carries no credential, resolves by its Host.
func corsChain(t *testing.T, resolver service.ProjectResolver, def DefaultProject) http.Handler {
	t.Helper()
	host, err := origin.ParseAllowedOrigins(corsHostOrigin, true)
	require.NoError(t, err)
	return NewProjectResolver(def, resolver, nil)(CORSMiddleware(host)(nopHandler()))
}

func twoProjectResolver(t *testing.T, a, b projectCORS) *fakeProjectResolver {
	t.Helper()
	pa, pb := a.resolved(t, "acme"), b.resolved(t, "globex")
	return &fakeProjectResolver{
		byHost: map[string]*service.ResolvedProject{corsProjectAHost: pa, corsProjectBHost: pb},
		byKey:  map[string]*service.ResolvedProject{"pk_acme": pa, "pk_globex": pb},
	}
}

func preflight(host, requestOrigin string) *http.Request {
	req := httptest.NewRequest(http.MethodOptions, "https://"+host+corsRPCPath, nil)
	req.Header.Set("Origin", requestOrigin)
	req.Header.Set("Access-Control-Request-Method", http.MethodPost)
	req.Header.Set("Access-Control-Request-Headers", "content-type")
	return req
}

func requireNoCORSGrant(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	for name := range rec.Header() {
		assert.NotContains(t, name, "Access-Control-", "no CORS header may be set: %s", name)
	}
}

func TestCORSIsolation_PreflightFromProjectAOnProjectBHostGetsNoAllowHeaders(t *testing.T) {
	handler := corsChain(t, twoProjectResolver(t,
		projectCORS{origins: []string{corsProjectAOrigin}},
		projectCORS{origins: []string{corsProjectBOrigin}},
	), DefaultProject{})

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, preflight(corsProjectBHost, corsProjectAOrigin))

	assert.Equal(t, http.StatusNoContent, rec.Code)
	requireNoCORSGrant(t, rec)
	assert.Equal(t, []string{"Origin"}, rec.Header().Values("Vary"))

	own := httptest.NewRecorder()
	handler.ServeHTTP(own, preflight(corsProjectAHost, corsProjectAOrigin))
	assert.Equal(t, corsProjectAOrigin, own.Header().Get("Access-Control-Allow-Origin"), "project A's own origin on its own host is still granted")
	assert.Equal(t, "POST, OPTIONS", own.Header().Get("Access-Control-Allow-Methods"))
}

func TestCORSIsolation_ActualRequestFromProjectAOnProjectBHostGetsNoHeaders(t *testing.T) {
	handler := corsChain(t, twoProjectResolver(t,
		projectCORS{origins: []string{corsProjectAOrigin}},
		projectCORS{origins: []string{corsProjectBOrigin}},
	), DefaultProject{})

	req := httptest.NewRequest(http.MethodPost, "https://"+corsProjectBHost+corsRPCPath, nil)
	req.Header.Set("Origin", corsProjectAOrigin)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	requireNoCORSGrant(t, rec)
}

func TestCORSIsolation_HostListNeedsTheProjectsChoice(t *testing.T) {
	handler := corsChain(t, twoProjectResolver(t,
		projectCORS{hostDefault: true, origins: []string{corsProjectAOrigin}},
		projectCORS{origins: []string{corsProjectBOrigin}},
	), DefaultProject{})

	for _, tc := range []struct {
		name, host, origin string
		want               bool
	}{
		{"host list on the project that chose it", corsProjectAHost, corsHostOrigin, true},
		{"host list on a project that did not", corsProjectBHost, corsHostOrigin, false},
		{"another project's origin on the one that chose the host list", corsProjectAHost, corsProjectBOrigin, false},
		{"own origin on the project that did not choose the host list", corsProjectBHost, corsProjectBOrigin, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, method := range []string{http.MethodOptions, http.MethodPost} {
				req := preflight(tc.host, tc.origin)
				req.Method = method
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				if tc.want {
					assert.Equal(t, tc.origin, rec.Header().Get("Access-Control-Allow-Origin"), method)
					continue
				}
				requireNoCORSGrant(t, rec)
			}
		})
	}
}

func TestCORSIsolation_ProjectWithNoListAdmitsNothing(t *testing.T) {
	handler := corsChain(t, twoProjectResolver(t, projectCORS{}, projectCORS{}), DefaultProject{})

	for _, requestOrigin := range []string{corsHostOrigin, corsProjectAOrigin, corsProjectBOrigin} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, preflight(corsProjectAHost, requestOrigin))
		requireNoCORSGrant(t, rec)
	}
}

func TestCORSIsolation_NearMissOriginsAreNotMatched(t *testing.T) {
	handler := corsChain(t, twoProjectResolver(t,
		projectCORS{origins: []string{corsProjectAOrigin}}, projectCORS{},
	), DefaultProject{})

	for _, requestOrigin := range []string{
		"http://app.acme.example.test",
		"https://app.acme.example.test:8443",
		"https://APP.acme.example.test",
		"https://app.acme.example.test/",
		"https://app.acme.example.test.evil.example.test",
		"https://evil-app.acme.example.test",
		"https://xapp.acme.example.test",
		"null",
	} {
		t.Run(requestOrigin, func(t *testing.T) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, preflight(corsProjectAHost, requestOrigin))
			requireNoCORSGrant(t, rec)
		})
	}
}

func TestCORSIsolation_UnclaimedHostIsTheDefaultProjectsAndTakesTheHostList(t *testing.T) {
	resolver := twoProjectResolver(t, projectCORS{origins: []string{corsProjectAOrigin}}, projectCORS{})
	handler := corsChain(t, resolver, DefaultProject{ProjectID: defProjectID, StorageScopeID: defScopeID, Host: &config.Config{DefaultProjectID: defProjectID}})

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, preflight(corsUnclaimedHost, corsHostOrigin))
	assert.Equal(t, corsHostOrigin, rec.Header().Get("Access-Control-Allow-Origin"), "the pin is the host's own project")

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, preflight(corsUnclaimedHost, corsProjectAOrigin))
	requireNoCORSGrant(t, rec)
}

func TestCORSIsolation_NoProjectInScopeUsesTheHostList(t *testing.T) {
	handler := corsChain(t, nil, DefaultProject{})

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, preflight(corsUnclaimedHost, corsHostOrigin))
	assert.Equal(t, corsHostOrigin, rec.Header().Get("Access-Control-Allow-Origin"))

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, preflight(corsUnclaimedHost, corsProjectAOrigin))
	requireNoCORSGrant(t, rec)
}

func TestCORSIsolation_ProjectKeyChoosesTheProjectNotTheHost(t *testing.T) {
	// A credentialed request names its project by key, so the origin policy
	// that applies is that project's, whatever host it was sent to.
	handler := corsChain(t, twoProjectResolver(t,
		projectCORS{origins: []string{corsProjectAOrigin}},
		projectCORS{origins: []string{corsProjectBOrigin}},
	), DefaultProject{})

	req := httptest.NewRequest(http.MethodPost, "https://"+corsProjectBHost+corsRPCPath, nil)
	req.Header.Set("Origin", corsProjectBOrigin)
	req.Header.Set(ProjectKeyHeader, "pk_acme")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	requireNoCORSGrant(t, rec)
}

func TestCORS_NotAdmittedPreflightSetsNoAllowHeaders(t *testing.T) {
	handler := CORSMiddleware(mustParse(t, "http://localhost:9002"))(nopHandler())
	req := httptest.NewRequest(http.MethodOptions, corsRPCPath, nil)
	req.Header.Set("Origin", "http://evil.example.test")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusNoContent, rec.Code)
	requireNoCORSGrant(t, rec)
}
