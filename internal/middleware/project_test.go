package middleware

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/service"
)

// fakeProjectResolver is a table-driven service.ProjectResolver fake:
// byKey / byHost map an input to a resolved project; err forces an
// infrastructure failure on every call.
type fakeProjectResolver struct {
	byKey  map[string]*service.ResolvedProject
	byHost map[string]*service.ResolvedProject
	err    error
}

func (f *fakeProjectResolver) ResolveByCredential(_ context.Context, publicID string) (*service.ResolvedProject, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.byKey[publicID], nil
}

func (f *fakeProjectResolver) ResolveByHostname(_ context.Context, hostname string) (*service.ResolvedProject, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.byHost[hostname], nil
}

func (f *fakeProjectResolver) ResolveByID(_ context.Context, projectID string) (*service.ResolvedProject, error) {
	if f.err != nil {
		return nil, f.err
	}
	for _, byName := range []map[string]*service.ResolvedProject{f.byKey, f.byHost} {
		for _, project := range byName {
			if project.ID == projectID {
				return project, nil
			}
		}
	}
	return nil, nil
}

// projectScopeCapture records the project scope the downstream handler sees.
type projectScopeCapture struct {
	called bool
	scope  *service.ProjectScope
}

func (c *projectScopeCapture) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.called = true
		c.scope = service.ProjectScopeFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	})
}

const (
	defProjectID = "default"
	defScopeID   = "local"
)

// serve runs a request through NewProjectResolver and returns the recorder
// plus the captured downstream scope.
func serve(t *testing.T, resolver service.ProjectResolver, defaultID, defaultScope string, mutate func(*http.Request)) (*httptest.ResponseRecorder, *projectScopeCapture) {
	t.Helper()
	cap := &projectScopeCapture{}
	h := NewProjectResolver(DefaultProject{ProjectID: defaultID, StorageScopeID: defaultScope, Access: service.ProjectAccessConfig{Mode: service.AccessModeOpen}, Host: &config.Config{DefaultProjectID: defaultID}}, resolver, nil)(cap.handler())
	req := httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/GetCurrentUser", nil)
	if mutate != nil {
		mutate(req)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec, cap
}

// With no resolver (memory) and no key/host, every request pins to
// the configured default project.
func TestProjectResolver_NilResolver_PinsDefault(t *testing.T) {
	rec, cap := serve(t, nil, defProjectID, defScopeID, nil)

	require.Equal(t, http.StatusOK, rec.Code)
	require.True(t, cap.called)
	require.NotNil(t, cap.scope)
	assert.Equal(t, defProjectID, cap.scope.ProjectID)
	assert.Equal(t, defScopeID, cap.scope.StorageScopeID)
}

// The default-project pin carries the configured default primary
// auth-domain, so branded links work zero-config without a per-request DB
// lookup.
func TestProjectResolver_DefaultPin_CarriesPrimaryAuthDomain(t *testing.T) {
	cap := &projectScopeCapture{}
	h := NewProjectResolver(DefaultProject{ProjectID: defProjectID, StorageScopeID: defScopeID, PrimaryAuthDomain: "auth.appa.com", Access: service.ProjectAccessConfig{Mode: service.AccessModeOpen}}, nil, nil)(cap.handler())
	req := httptest.NewRequest(http.MethodPost, "/x", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	require.NotNil(t, cap.scope)
	assert.Equal(t, "auth.appa.com", cap.scope.PrimaryAuthDomain)
}

// The default-project pin carries the env-configured access mode so the access
// guard is gated on every default-project request (the config-less default
// project has no config_json to carry one).
func TestProjectResolver_DefaultPin_CarriesAccessMode(t *testing.T) {
	access := service.ProjectAccessConfig{Mode: service.AccessModeClosed}
	cap := &projectScopeCapture{}
	h := NewProjectResolver(DefaultProject{ProjectID: defProjectID, StorageScopeID: defScopeID, Access: access}, nil, nil)(cap.handler())
	req := httptest.NewRequest(http.MethodPost, "/x", nil)
	h.ServeHTTP(httptest.NewRecorder(), req)

	require.NotNil(t, cap.scope)
	assert.Equal(t, service.AccessModeClosed, cap.scope.Access.Mode)
}

// A project the control plane resolved carries the policy sections it chose,
// as stored, and the default pin carries none: that the default project runs
// on the server's values is read where the policy is, not decided here.
func TestProjectResolver_CarriesThePolicySectionsAsStored(t *testing.T) {
	pinned := &projectScopeCapture{}
	NewProjectResolver(DefaultProject{ProjectID: defProjectID, StorageScopeID: defScopeID}, nil, nil)(pinned.handler()).
		ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/x", nil))
	require.NotNil(t, pinned.scope)
	assert.Equal(t, service.ProjectSessionsConfig{}, pinned.scope.Sessions)

	resolver := &fakeProjectResolver{byKey: map[string]*service.ResolvedProject{"pk_acme": {
		ID:        "acme",
		Sessions:  service.ProjectSessionsConfig{AccessTokenSeconds: 120},
		Cooldowns: service.ProjectCooldownsConfig{EmailSendSeconds: 30},
	}}}
	_, resolved := serve(t, resolver, defProjectID, defScopeID, func(r *http.Request) { r.Header.Set(ProjectKeyHeader, "pk_acme") })
	require.NotNil(t, resolved.scope)
	assert.Equal(t, "acme", resolved.scope.ProjectID)
	assert.Empty(t, resolved.scope.Sessions.Source)
	assert.Equal(t, 120, resolved.scope.Sessions.AccessTokenSeconds)
	assert.Equal(t, 30, resolved.scope.Cooldowns.EmailSendSeconds)
}

// Both the default pin and a resolved project carry the account policy, so
// account addresses are issued on every path.
func TestProjectResolver_CarriesAccounts(t *testing.T) {
	accounts := service.ProjectAccountsConfig{Domain: "accounts.example.test"}
	cap := &projectScopeCapture{}
	h := NewProjectResolver(DefaultProject{ProjectID: defProjectID, StorageScopeID: defScopeID, Accounts: accounts}, nil, nil)(cap.handler())
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/x", nil))
	require.NotNil(t, cap.scope)
	assert.Equal(t, accounts, cap.scope.Accounts)

	resolver := &fakeProjectResolver{
		byHost: map[string]*service.ResolvedProject{
			"auth.acme.test": {ID: "proj-acme", StorageScopeID: "scope-acme", Accounts: accounts},
		},
	}
	_, resolved := serve(t, resolver, defProjectID, defScopeID, func(r *http.Request) {
		r.Host = "auth.acme.test"
	})
	require.NotNil(t, resolved.scope)
	assert.Equal(t, accounts, resolved.scope.Accounts)
}

// A resolved project carries the primary auth-domain the resolver returned.
func TestProjectResolver_Resolved_CarriesPrimaryAuthDomain(t *testing.T) {
	resolver := &fakeProjectResolver{
		byHost: map[string]*service.ResolvedProject{
			"auth.acme.test": {ID: "proj-acme", StorageScopeID: "scope-acme", PrimaryAuthDomain: "auth.acme.test"},
		},
	}
	rec, cap := serve(t, resolver, defProjectID, defScopeID, func(r *http.Request) {
		r.Host = "auth.acme.test"
	})

	require.Equal(t, http.StatusOK, rec.Code)
	require.NotNil(t, cap.scope)
	assert.Equal(t, "proj-acme", cap.scope.ProjectID)
	assert.Equal(t, "auth.acme.test", cap.scope.PrimaryAuthDomain)
}

// With neither a resolver nor a default project, the middleware is a no-op
// pass-through: no scope, request still served.
func TestProjectResolver_NoResolverNoDefault_PassThrough(t *testing.T) {
	rec, cap := serve(t, nil, "", "", nil)

	require.Equal(t, http.StatusOK, rec.Code)
	require.True(t, cap.called)
	assert.Nil(t, cap.scope, "no resolver and no default project must inject no scope")
}

// A valid credential key resolves its project and takes precedence over
// the Host.
func TestProjectResolver_ResolvesByKey(t *testing.T) {
	resolver := &fakeProjectResolver{
		byKey:  map[string]*service.ResolvedProject{"pk_live": {ID: "proj-a", StorageScopeID: "scope-a"}},
		byHost: map[string]*service.ResolvedProject{"auth.b.test": {ID: "proj-b", StorageScopeID: "scope-b"}},
	}
	rec, cap := serve(t, resolver, defProjectID, defScopeID, func(r *http.Request) {
		r.Header.Set(ProjectKeyHeader, "pk_live")
		r.Host = "auth.b.test" // key must win over host
	})

	require.Equal(t, http.StatusOK, rec.Code)
	require.NotNil(t, cap.scope)
	assert.Equal(t, "proj-a", cap.scope.ProjectID)
	assert.Equal(t, "scope-a", cap.scope.StorageScopeID)
}

// An explicit but invalid key is rejected (401) — never downgraded to the
// default project.
func TestProjectResolver_InvalidKey_Rejected(t *testing.T) {
	resolver := &fakeProjectResolver{}
	rec, cap := serve(t, resolver, defProjectID, defScopeID, func(r *http.Request) {
		r.Header.Set(ProjectKeyHeader, "pk_bogus")
	})

	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.False(t, cap.called, "an invalid key must not reach the handler")
}

// The Host resolves a project (case-insensitive, port stripped) when no
// key is present.
func TestProjectResolver_ResolvesByHost(t *testing.T) {
	resolver := &fakeProjectResolver{
		byHost: map[string]*service.ResolvedProject{"auth.acme.test": {ID: "proj-acme", StorageScopeID: "scope-acme"}},
	}
	rec, cap := serve(t, resolver, defProjectID, defScopeID, func(r *http.Request) {
		r.Host = "Auth.Acme.Test:8443"
	})

	require.Equal(t, http.StatusOK, rec.Code)
	require.NotNil(t, cap.scope)
	assert.Equal(t, "proj-acme", cap.scope.ProjectID)
}

// An unresolved Host (with a resolver present) falls back to the default
// project — the zero-config single-project behavior.
func TestProjectResolver_UnknownHost_FallsBackToDefault(t *testing.T) {
	resolver := &fakeProjectResolver{}
	rec, cap := serve(t, resolver, defProjectID, defScopeID, func(r *http.Request) {
		r.Host = "unknown.test"
	})

	require.Equal(t, http.StatusOK, rec.Code)
	require.NotNil(t, cap.scope)
	assert.Equal(t, defProjectID, cap.scope.ProjectID)
}

// A resolver present but no default project configured: an unresolved
// request passes through unscoped (the operator explicitly opted out of a
// default-project pin) rather than being rejected.
func TestProjectResolver_ResolverNoDefault_UnknownHost_PassThrough(t *testing.T) {
	resolver := &fakeProjectResolver{}
	rec, cap := serve(t, resolver, "", "", func(r *http.Request) {
		r.Host = "unknown.test"
	})

	require.Equal(t, http.StatusOK, rec.Code)
	require.True(t, cap.called)
	assert.Nil(t, cap.scope, "no default project: an unresolved request passes through unscoped")
}

// A resolver infrastructure error on the key path surfaces 503, not a
// silent default fallback.
func TestProjectResolver_KeyError_Unavailable(t *testing.T) {
	resolver := &fakeProjectResolver{err: errors.New("db down")}
	rec, cap := serve(t, resolver, defProjectID, defScopeID, func(r *http.Request) {
		r.Header.Set(ProjectKeyHeader, "pk_live")
	})

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.False(t, cap.called)
}

// A resolver infrastructure error on the host path surfaces 503.
func TestProjectResolver_HostError_Unavailable(t *testing.T) {
	resolver := &fakeProjectResolver{err: errors.New("db down")}
	rec, cap := serve(t, resolver, defProjectID, defScopeID, func(r *http.Request) {
		r.Host = "auth.acme.test"
	})

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.False(t, cap.called)
}

// A valid project_key query parameter on a hosted OAuth route resolves its
// project — browser redirects cannot carry the X-Project-Key header.
func TestProjectResolver_OAuthRoute_ResolvesByQueryParam(t *testing.T) {
	resolver := &fakeProjectResolver{
		byKey: map[string]*service.ResolvedProject{"pk_live_q": {ID: "proj-q", StorageScopeID: "scope-q"}},
	}
	rec, cap := serve(t, resolver, defProjectID, defScopeID, func(r *http.Request) {
		r.URL.Path = "/oauth/start/google"
		r.URL.RawQuery = "project_key=pk_live_q"
	})

	require.Equal(t, http.StatusOK, rec.Code)
	require.NotNil(t, cap.scope)
	assert.Equal(t, "proj-q", cap.scope.ProjectID)
}

// The plaintext project-key prefix of a composite OAuth state resolves its
// project on the callback route.
func TestProjectResolver_OAuthRoute_ResolvesByStatePrefix(t *testing.T) {
	resolver := &fakeProjectResolver{
		byKey: map[string]*service.ResolvedProject{"pk_live_s": {ID: "proj-s", StorageScopeID: "scope-s"}},
	}
	rec, cap := serve(t, resolver, defProjectID, defScopeID, func(r *http.Request) {
		r.Method = http.MethodGet
		r.URL.Path = "/oauth/callback/google"
		r.URL.RawQuery = "state=" + url.QueryEscape("pk_live_s:some-jwt-token")
	})

	require.Equal(t, http.StatusOK, rec.Code)
	require.NotNil(t, cap.scope)
	assert.Equal(t, "proj-s", cap.scope.ProjectID)
}

// An explicit project key that does not resolve is rejected — never
// silently downgraded to host/default resolution, which would start the
// flow against the wrong project.
func TestProjectResolver_OAuthRoute_UnknownKeyRejected(t *testing.T) {
	rec, cap := serve(t, &fakeProjectResolver{}, defProjectID, defScopeID, func(r *http.Request) {
		r.URL.Path = "/oauth/start/google"
		r.URL.RawQuery = "project_key=pk_typo"
	})

	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.False(t, cap.called)
}

// A resolver infrastructure failure on a parameter-sourced key is a 503,
// exactly like the header path.
func TestProjectResolver_OAuthRoute_ResolverErrorUnavailable(t *testing.T) {
	rec, cap := serve(t, &fakeProjectResolver{err: errors.New("db down")}, defProjectID, defScopeID, func(r *http.Request) {
		r.URL.Path = "/oauth/start/google"
		r.URL.RawQuery = "project_key=pk_live_q"
	})

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.False(t, cap.called)
}

// Apple's form_post callback carries state in an urlencoded POST body.
func TestProjectResolver_OAuthRoute_ResolvesByFormBody(t *testing.T) {
	resolver := &fakeProjectResolver{
		byKey: map[string]*service.ResolvedProject{"pk_live_f": {ID: "proj-f", StorageScopeID: "scope-f"}},
	}
	body := url.Values{"state": {"pk_live_f:some-jwt-token"}}.Encode()
	rec, cap := serve(t, resolver, defProjectID, defScopeID, func(r *http.Request) {
		r.URL.Path = "/oauth/callback/apple"
		r.Body = io.NopCloser(strings.NewReader(body))
		r.ContentLength = int64(len(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	})

	require.Equal(t, http.StatusOK, rec.Code)
	require.NotNil(t, cap.scope)
	assert.Equal(t, "proj-f", cap.scope.ProjectID)
}

// A POST body beyond the middleware's cap is rejected before it is read
// in full — the unauthenticated callback cannot be used to buffer
// arbitrarily large bodies.
func TestProjectResolver_OAuthRoute_OversizedBodyRejected(t *testing.T) {
	body := "state=" + strings.Repeat("a", 2<<20) // 2 MiB > 1 MiB cap
	rec, cap := serve(t, &fakeProjectResolver{}, defProjectID, defScopeID, func(r *http.Request) {
		r.URL.Path = "/oauth/callback/google"
		r.Body = io.NopCloser(strings.NewReader(body))
		r.ContentLength = int64(len(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	})

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.False(t, cap.called)
}

// The middleware never invokes the multipart parser: a multipart body's
// fields are ignored (no memory/disk spill), and resolution proceeds by
// host/default as if no key were supplied.
func TestProjectResolver_OAuthRoute_MultipartBodyIgnored(t *testing.T) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	require.NoError(t, mw.WriteField("project_key", "pk_live_q"))
	require.NoError(t, mw.Close())

	resolver := &fakeProjectResolver{
		byKey: map[string]*service.ResolvedProject{"pk_live_q": {ID: "proj-q", StorageScopeID: "scope-q"}},
	}
	rec, cap := serve(t, resolver, defProjectID, defScopeID, func(r *http.Request) {
		r.URL.Path = "/oauth/callback/google"
		r.Body = io.NopCloser(&buf)
		r.ContentLength = int64(buf.Len())
		r.Header.Set("Content-Type", mw.FormDataContentType())
	})

	require.Equal(t, http.StatusOK, rec.Code)
	require.NotNil(t, cap.scope)
	assert.Equal(t, defProjectID, cap.scope.ProjectID)
}

// The hosted auth UI accepts the project key from its query string, so the
// page served on the hub renders the routed project's options.
func TestProjectResolver_AuthUIRoute_ResolvesByQueryParam(t *testing.T) {
	resolver := &fakeProjectResolver{
		byKey: map[string]*service.ResolvedProject{"pk_ui": {ID: "proj-ui", StorageScopeID: "scope-ui"}},
	}
	rec, cap := serve(t, resolver, defProjectID, defScopeID, func(r *http.Request) {
		r.Method = http.MethodGet
		r.URL.Path = "/auth/"
		r.URL.RawQuery = "project_key=pk_ui&return_to=https%3A%2F%2Fapp.test%2Fdone"
	})

	require.Equal(t, http.StatusOK, rec.Code)
	require.NotNil(t, cap.scope)
	assert.Equal(t, "proj-ui", cap.scope.ProjectID)
}

// An unknown key on the auth UI is rejected like everywhere else.
func TestProjectResolver_AuthUIRoute_UnknownKeyRejected(t *testing.T) {
	rec, cap := serve(t, &fakeProjectResolver{}, defProjectID, defScopeID, func(r *http.Request) {
		r.Method = http.MethodGet
		r.URL.Path = "/auth/"
		r.URL.RawQuery = "project_key=pk_typo"
	})

	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.False(t, cap.called)
}

// The console page is served for the developer project alone, so a browser
// opens it by that project's key in the query string, where it cannot send
// the header.
func TestProjectResolver_ConsoleRoute_ResolvesByQueryParam(t *testing.T) {
	resolver := &fakeProjectResolver{
		byKey: map[string]*service.ResolvedProject{"pk_developers": {ID: "developers", StorageScopeID: "developers"}},
	}
	rec, cap := serve(t, resolver, defProjectID, defScopeID, func(r *http.Request) {
		r.Method = http.MethodGet
		r.URL.Path = ConsolePathPrefix
		r.URL.RawQuery = "token=invitation-token&project_key=pk_developers"
	})
	require.Equal(t, http.StatusOK, rec.Code)
	require.NotNil(t, cap.scope)
	assert.Equal(t, "developers", cap.scope.ProjectID)

	// Without a key the page's address resolves like any other.
	rec, cap = serve(t, resolver, defProjectID, defScopeID, func(r *http.Request) {
		r.Method = http.MethodGet
		r.URL.Path = ConsolePathPrefix
	})
	require.Equal(t, http.StatusOK, rec.Code)
	require.NotNil(t, cap.scope)
	assert.Equal(t, defProjectID, cap.scope.ProjectID)

	// An unknown key is rejected, never downgraded to the default project.
	rec, cap = serve(t, resolver, defProjectID, defScopeID, func(r *http.Request) {
		r.Method = http.MethodGet
		r.URL.Path = ConsolePathPrefix
		r.URL.RawQuery = "project_key=pk_typo"
	})
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.False(t, cap.called)
}

// Parameter-based keys are scoped to the hosted OAuth routes, the auth UI and
// the console page: a project_key query parameter anywhere else is ignored.
func TestProjectResolver_NonOAuthRoute_QueryParamIgnored(t *testing.T) {
	resolver := &fakeProjectResolver{
		byKey: map[string]*service.ResolvedProject{"pk_live_q": {ID: "proj-q", StorageScopeID: "scope-q"}},
	}
	rec, cap := serve(t, resolver, defProjectID, defScopeID, func(r *http.Request) {
		r.URL.RawQuery = "project_key=pk_live_q"
	})

	require.Equal(t, http.StatusOK, rec.Code)
	require.NotNil(t, cap.scope)
	assert.Equal(t, defProjectID, cap.scope.ProjectID)
}

// Both the default pin and a resolved project carry the self-service tenant
// policy, so CreateTenant judges every project by its own setting.
func TestProjectResolver_CarriesTenants(t *testing.T) {
	tenants := service.ProjectTenantsConfig{}
	cap := &projectScopeCapture{}
	h := NewProjectResolver(DefaultProject{ProjectID: defProjectID, StorageScopeID: defScopeID, Tenants: tenants}, nil, nil)(cap.handler())
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/x", nil))
	require.NotNil(t, cap.scope)
	assert.Equal(t, tenants, cap.scope.Tenants)

	resolver := &fakeProjectResolver{
		byHost: map[string]*service.ResolvedProject{
			"auth.acme.test": {ID: "proj-acme", StorageScopeID: "scope-acme", Tenants: tenants},
		},
	}
	_, resolved := serve(t, resolver, defProjectID, defScopeID, func(r *http.Request) {
		r.Host = "auth.acme.test"
	})
	require.NotNil(t, resolved.scope)
	assert.Equal(t, tenants, resolved.scope.Tenants)
}

// The relying party is chosen from the host, so it is recorded whether or not a
// project resolves, port stripped and lower-cased.
func TestProjectResolver_RecordsRequestHost(t *testing.T) {
	for name, def := range map[string]DefaultProject{
		"with a default project": {ProjectID: defProjectID, StorageScopeID: defScopeID},
		"pass-through":           {},
	} {
		t.Run(name, func(t *testing.T) {
			var got string
			next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				got = service.RequestHostFromContext(r.Context())
			})
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			req.Host = "Auth.Acme.Example:8443"
			NewProjectResolver(def, nil, nil)(next).ServeHTTP(httptest.NewRecorder(), req)
			assert.Equal(t, "auth.acme.example", got)
		})
	}
}

func TestProjectResolver_CarriesGuardianStepUp(t *testing.T) {
	resolver := &fakeProjectResolver{byKey: map[string]*service.ResolvedProject{
		"pk_strict":   {ID: "strict", Guardian: service.ProjectGuardianConfig{RequireStepUp: true}},
		"pk_ordinary": {ID: "ordinary"},
	}}
	for key, want := range map[string]bool{"pk_strict": true, "pk_ordinary": false} {
		rec, cap := serve(t, resolver, defProjectID, defScopeID, func(r *http.Request) { r.Header.Set("X-Project-Key", key) })
		require.Equal(t, http.StatusOK, rec.Code)
		require.NotNil(t, cap.scope)
		assert.Equal(t, want, cap.scope.Guardian.RequireStepUp)
	}
}

// The OpenID Connect page belongs to the project of the host it is served
// on: a project_key in its address, even a valid one, chooses nothing, and
// a project the header's key chose is marked as such for the provider to
// refuse.
func TestProjectResolver_OIDCSignInPage_TakesItsProjectFromTheHost(t *testing.T) {
	resolver := &fakeProjectResolver{
		byKey:  map[string]*service.ResolvedProject{"pk_other": {ID: "other", StorageScopeID: "other"}},
		byHost: map[string]*service.ResolvedProject{"login.acme.example.test": {ID: "acme", StorageScopeID: "acme"}},
	}
	for _, path := range []string{identity.AppSignInPath, identity.AppSignInPath + "/signed-out"} {
		rec, cap := serve(t, resolver, defProjectID, defScopeID, func(r *http.Request) {
			r.Method = http.MethodGet
			r.Host = "login.acme.example.test"
			r.URL.Path = path
			r.URL.RawQuery = "request_id=abc&project_key=pk_other"
		})
		require.Equal(t, http.StatusOK, rec.Code, path)
		require.NotNil(t, cap.scope, path)
		assert.Equal(t, "acme", cap.scope.ProjectID, path)
		assert.False(t, cap.scope.ResolvedByCredential, path)
	}

	_, cap := serve(t, resolver, defProjectID, defScopeID, func(r *http.Request) {
		r.Host = "login.acme.example.test"
		r.Header.Set(ProjectKeyHeader, "pk_other")
	})
	require.NotNil(t, cap.scope)
	assert.Equal(t, "other", cap.scope.ProjectID)
	assert.True(t, cap.scope.ResolvedByCredential, "a key chose it")
}

// The env-configured default project is the host's own, so its pin takes every
// default the host configured. A project the control plane resolved takes one
// only where its own config says so: the host's passkey relying party, age
// rules and origins are not another project's.
func TestProjectResolver_HostDefaultsReachOnlyTheDefaultPinAndProjectsThatChoseThem(t *testing.T) {
	const (
		hostedHost = "auth.hosted.example"
		ownHost    = "auth.own.example"
	)
	resolver := &fakeProjectResolver{byHost: map[string]*service.ResolvedProject{
		hostedHost: {
			ID: "hosted", StorageScopeID: "hosted", CORSSource: service.IntegrationSourceHostDefault,
			Passkey: service.ProjectPasskeyConfig{Source: service.IntegrationSourceHostDefault},
			AgeGate: service.ProjectAgeGateConfig{Source: service.IntegrationSourceHostDefault},
		},
		ownHost: {ID: "own", StorageScopeID: "own"},
	}}
	hostScope := func(host string) *service.ProjectScope {
		_, cap := serve(t, resolver, defProjectID, defScopeID, func(r *http.Request) { r.Host = host })
		require.NotNil(t, cap.scope)
		return cap.scope
	}

	pin := hostScope("unclaimed.example")
	assert.Equal(t, defProjectID, pin.ProjectID)
	assert.True(t, pin.CORSUsesHostDefault())
	for name, source := range map[string]string{
		"passkey": pin.Passkey.Source, "age_gate": pin.AgeGate.Source,
		"guardian": pin.Guardian.Source, "jurisdictions": pin.Jurisdictions.Source,
	} {
		assert.Equal(t, service.IntegrationSourceHostDefault, source, name)
	}

	hosted := hostScope(hostedHost)
	assert.True(t, hosted.CORSUsesHostDefault())
	assert.Equal(t, service.IntegrationSourceHostDefault, hosted.Passkey.Source)

	own := hostScope(ownHost)
	assert.Equal(t, "own", own.ProjectID)
	assert.False(t, own.CORSUsesHostDefault())
	assert.Empty(t, own.Passkey.Source)
	assert.Empty(t, own.AgeGate.Source)
	assert.Empty(t, own.Guardian.Source)
	assert.Empty(t, own.Jurisdictions.Source)
}

// The default project is the host's own however a request reaches it: by its
// auth domain or by its key as by the pin, even though its stored config
// names no source. A relying party it names itself is kept.
func TestProjectResolver_TheDefaultProjectTakesHostDefaultsWhenResolvedByHostOrKey(t *testing.T) {
	const host = "auth.default.example"
	own := service.ProjectPasskeyConfig{RPID: "default.example", Origin: "https://default.example"}
	resolver := &fakeProjectResolver{
		byHost: map[string]*service.ResolvedProject{host: {ID: defProjectID, StorageScopeID: defScopeID}},
		byKey: map[string]*service.ResolvedProject{
			"pk_default": {ID: defProjectID, StorageScopeID: defScopeID, Passkey: own},
			"pk_other":   {ID: "other", StorageScopeID: "other"},
		},
	}

	_, byHost := serve(t, resolver, defProjectID, defScopeID, func(r *http.Request) { r.Host = host })
	require.NotNil(t, byHost.scope)
	assert.True(t, byHost.scope.CORSUsesHostDefault())
	for name, source := range map[string]string{
		"passkey": byHost.scope.Passkey.Source, "age_gate": byHost.scope.AgeGate.Source,
		"guardian": byHost.scope.Guardian.Source, "jurisdictions": byHost.scope.Jurisdictions.Source,
	} {
		assert.Equal(t, service.IntegrationSourceHostDefault, source, name)
	}

	_, byKey := serve(t, resolver, defProjectID, defScopeID, func(r *http.Request) { r.Header.Set(ProjectKeyHeader, "pk_default") })
	require.NotNil(t, byKey.scope)
	assert.True(t, byKey.scope.CORSUsesHostDefault())
	assert.Equal(t, own, byKey.scope.Passkey, "its own relying party is kept, not replaced by the host's")
	assert.Equal(t, service.IntegrationSourceHostDefault, byKey.scope.AgeGate.Source)

	_, other := serve(t, resolver, defProjectID, defScopeID, func(r *http.Request) { r.Header.Set(ProjectKeyHeader, "pk_other") })
	require.NotNil(t, other.scope)
	assert.False(t, other.scope.CORSUsesHostDefault())
	assert.Empty(t, other.scope.AgeGate.Source)
}

// An admin of the default project who chose a source for a setting has chosen:
// the host's default fills only a setting whose stored source is empty.
func TestProjectResolver_TheDefaultProjectsExplicitSourcesWinOverTheHosts(t *testing.T) {
	const host = "auth.default.example"
	none := service.IntegrationSourceNone
	resolver := &fakeProjectResolver{byHost: map[string]*service.ResolvedProject{host: {
		ID: defProjectID, StorageScopeID: defScopeID, CORSSource: none,
		Passkey:       service.ProjectPasskeyConfig{Source: none},
		AgeGate:       service.ProjectAgeGateConfig{Source: none},
		Guardian:      service.ProjectGuardianConfig{Source: service.IntegrationSourceProject},
		Jurisdictions: service.ProjectJurisdictionsConfig{Source: none},
	}}}

	_, got := serve(t, resolver, defProjectID, defScopeID, func(r *http.Request) { r.Host = host })
	require.NotNil(t, got.scope)
	assert.False(t, got.scope.CORSUsesHostDefault())
	assert.Equal(t, none, got.scope.Passkey.Source)
	assert.Equal(t, none, got.scope.AgeGate.Source)
	assert.Equal(t, service.IntegrationSourceProject, got.scope.Guardian.Source)
	assert.Equal(t, none, got.scope.Jurisdictions.Source)
}

// A request that names no project by its host or its key may still name one by a product, so whether it did is said,
// and the default project reached by its own host or key was named like any other.
func TestProjectResolver_SaysWhetherTheRequestNamedAProject(t *testing.T) {
	project := func(id string) *service.ResolvedProject {
		return &service.ResolvedProject{ID: id, StorageScopeID: id}
	}
	resolver := &fakeProjectResolver{
		byKey:  map[string]*service.ResolvedProject{"pk_acme": project("acme"), "pk_default": project(defProjectID)},
		byHost: map[string]*service.ResolvedProject{"auth.acme.example": project("acme"), "auth.default.example": project(defProjectID)},
	}
	keyed := func(key string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set(ProjectKeyHeader, key) }
	}
	at := func(host string) func(*http.Request) { return func(r *http.Request) { r.Host = host } }
	for name, tt := range map[string]struct {
		resolver  service.ProjectResolver
		defaultID string
		mutate    func(*http.Request)
		unnamed   bool
	}{
		"a key":                              {resolver, defProjectID, keyed("pk_acme"), false},
		"the default project's key":          {resolver, defProjectID, keyed("pk_default"), false},
		"a host":                             {resolver, defProjectID, at("auth.acme.example"), false},
		"the default project's host":         {resolver, defProjectID, at("auth.default.example"), false},
		"a host nobody has":                  {resolver, defProjectID, at("other.example"), true},
		"a host nobody has, without default": {resolver, "", at("other.example"), true},
		"no resolver":                        {nil, defProjectID, keyed("pk_acme"), true},
		"no resolver and no default":         {nil, "", nil, true},
	} {
		t.Run(name, func(t *testing.T) {
			served, unnamed, pinned := false, false, false
			next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				served, unnamed = true, ProjectUnnamed(r.Context())
				scope := service.ProjectScopeFromContext(r.Context())
				pinned = scope != nil && scope.Pinned
			})
			req := httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/StartProof", nil)
			if tt.mutate != nil {
				tt.mutate(req)
			}
			NewProjectResolver(DefaultProject{ProjectID: tt.defaultID}, tt.resolver, nil)(next).ServeHTTP(httptest.NewRecorder(), req)
			require.True(t, served)
			assert.Equal(t, tt.unnamed, unnamed)
			assert.Equal(t, tt.unnamed && tt.defaultID != "", pinned, "its stored rules are still to be read")
		})
	}
	assert.False(t, ProjectUnnamed(t.Context()), "where nothing says how the project was found, it was named")
}
