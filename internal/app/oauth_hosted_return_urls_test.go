package app

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/repo/memory"
	"github.com/elloloop/identity/internal/service"
)

// Two projects served on their own hosts, each with its own return URLs.
const (
	projectAHost   = "auth.a.example.test"
	projectBHost   = "auth.b.example.test"
	projectAReturn = "https://app.a.example.test/finish"
	projectBReturn = "https://app.b.example.test/finish"
	hostReturnURL  = "https://host-app.example.test/finish"
)

// returnURLProjects resolves each project by its host.
type returnURLProjects map[string]*service.ResolvedProject

func (returnURLProjects) ResolveByCredential(context.Context, string) (*service.ResolvedProject, error) {
	return nil, nil
}

func (p returnURLProjects) ResolveByHostname(_ context.Context, host string) (*service.ResolvedProject, error) {
	return p[host], nil
}

func returnURLProject(t *testing.T, id string, urls service.ProjectReturnURLsConfig) *service.ResolvedProject {
	t.Helper()
	resolved, err := urls.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	// Each project signs in with the host's Google client, which it takes as
	// its own source for the provider (ADR-0027), so the start reaches the
	// return-URL check.
	return &service.ResolvedProject{
		ID: id, StorageScopeID: id,
		Access:     service.ProjectAccessConfig{Mode: service.AccessModeOpen},
		OAuth:      service.ProjectOAuthConfig{Google: &service.ProjectOAuthGoogle{Source: service.IntegrationSourceHostDefault}},
		ReturnURLs: resolved,
	}
}

// The hosted flow's start checks the return_to against the list of the
// project it starts in: another project's URL is refused, and the host's
// list only where the project chose it.
func TestHostedHTTP_StartChecksTheProjectsOwnReturnURLs(t *testing.T) {
	repo := memory.New()
	deps := hostedTestDeps(t, repo, repo, hostReturnURL, hostedTestRegistry(&appTestStubProvider{}), func(*config.Config) {})
	deps.ProjectResolver = returnURLProjects{
		projectAHost: returnURLProject(t, "project-a", service.ProjectReturnURLsConfig{
			Source: service.IntegrationSourceProject, Allowed: []string{"https://app.a.example.test"},
		}),
		projectBHost: returnURLProject(t, "project-b", service.ProjectReturnURLsConfig{
			Source: service.IntegrationSourceProject, Allowed: []string{"https://app.b.example.test"},
		}),
		"auth.host-default.example.test": returnURLProject(t, "project-host-default", service.ProjectReturnURLsConfig{
			Source: service.IntegrationSourceHostDefault,
		}),
		"auth.none.example.test": returnURLProject(t, "project-none", service.ProjectReturnURLsConfig{}),
	}
	h := startHostedTestHandler(t, deps)

	for _, tc := range []struct {
		host, returnTo string
		want           int
	}{
		{projectAHost, projectAReturn, http.StatusFound},
		{projectAHost, projectBReturn, http.StatusBadRequest},
		{projectAHost, hostReturnURL, http.StatusBadRequest},
		{projectBHost, projectBReturn, http.StatusFound},
		{projectBHost, projectAReturn, http.StatusBadRequest},
		{"auth.host-default.example.test", hostReturnURL, http.StatusFound},
		{"auth.host-default.example.test", projectAReturn, http.StatusBadRequest},
		{"auth.none.example.test", projectAReturn, http.StatusBadRequest},
		{"auth.none.example.test", hostReturnURL, http.StatusBadRequest},
		// No project resolves: the pinned default project, which takes the
		// host's list while it names no source.
		{"unknown.example.test", hostReturnURL, http.StatusFound},
		{"unknown.example.test", projectAReturn, http.StatusBadRequest},
	} {
		t.Run(tc.host+" "+tc.returnTo, func(t *testing.T) {
			rr := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/oauth/start/google?return_to="+url.QueryEscape(tc.returnTo), nil)
			req.Host = tc.host
			h.ServeHTTP(rr, req)
			if rr.Code != tc.want {
				t.Fatalf("status = %d, want %d; body=%q", rr.Code, tc.want, rr.Body.String())
			}
		})
	}
}

// With no host list the routes are still served where projects can have
// their own, and a project with none is refused rather than 404'd.
func TestHostedHTTP_RoutesServedForProjectsWithoutAHostList(t *testing.T) {
	repo := memory.New()
	deps := hostedTestDeps(t, repo, repo, "", hostedTestRegistry(&appTestStubProvider{}), func(*config.Config) {})
	deps.ProjectResolver = returnURLProjects{
		projectAHost: returnURLProject(t, "project-a", service.ProjectReturnURLsConfig{
			Source: service.IntegrationSourceProject, Allowed: []string{"https://app.a.example.test"},
		}),
	}
	h := startHostedTestHandler(t, deps)

	for host, want := range map[string]int{projectAHost: http.StatusFound, "unknown.example.test": http.StatusBadRequest} {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/oauth/start/google?return_to="+url.QueryEscape(projectAReturn), nil)
		req.Host = host
		h.ServeHTTP(rr, req)
		if rr.Code != want {
			t.Fatalf("%s: status = %d, want %d; body=%q", host, rr.Code, want, rr.Body.String())
		}
	}
}

// storedDefaultProject is the control plane's default project, whose stored
// config is returnURLs; with err set, it cannot be read.
type storedDefaultProject struct {
	returnURLs service.ProjectReturnURLs
	err        error
}

func (s storedDefaultProject) ActiveProjectByID(_ context.Context, id string) (*service.AdminProject, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &service.AdminProject{
		ID: id, StorageScopeID: id,
		Access:     service.ProjectAccessConfig{Mode: service.AccessModeOpen},
		ReturnURLs: s.returnURLs,
	}, nil
}

// A start on a host no project's domain resolves is pinned to the default
// project, and checks the return URLs that project's stored config chose: a
// stored none refuses the host's list, and a config that cannot be read
// answers 503 rather than fall back to it.
func TestHostedHTTP_PinnedStartChecksTheDefaultProjectsStoredReturnURLs(t *testing.T) {
	none, err := service.ProjectReturnURLsConfig{Source: service.IntegrationSourceNone}.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		stored storedDefaultProject
		want   int
	}{
		{name: "nothing stored takes the host's list", stored: storedDefaultProject{}, want: http.StatusFound},
		{name: "a stored none is kept", stored: storedDefaultProject{returnURLs: none}, want: http.StatusBadRequest},
		{name: "an unreadable config", stored: storedDefaultProject{err: errors.New("control plane down")}, want: http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := memory.New()
			deps := hostedTestDeps(t, repo, repo, hostReturnURL, hostedTestRegistry(&appTestStubProvider{}), func(c *config.Config) {
				c.DefaultProjectID = "default"
			})
			deps.ProjectResolver = returnURLProjects{}
			deps.ActiveProjects = tc.stored
			h := startHostedTestHandler(t, deps)

			rr := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/oauth/start/google?return_to="+url.QueryEscape(hostReturnURL), nil)
			req.Host = "unknown.example.test"
			h.ServeHTTP(rr, req)
			if rr.Code != tc.want {
				t.Fatalf("status = %d, want %d; body=%q", rr.Code, tc.want, rr.Body.String())
			}
		})
	}
}
