package app

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/app/ui"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/repo/memory"
	"github.com/elloloop/identity/internal/service"
)

const (
	wiringDefaultProject   = "default"
	wiringDeveloperProject = "developers"
	wiringDeveloperKey     = "pk_developers"
)

// stubProjectMemberStore satisfies service.ProjectMemberStore so
// buildProjectConsole's non-nil check passes. It answers the one read the
// console page makes; its other methods are never called.
type stubProjectMemberStore struct {
	service.ProjectMemberStore
	keyErr error
}

func (s *stubProjectMemberStore) ProjectPublishableKey(context.Context, string) (string, error) {
	return wiringDeveloperKey, s.keyErr
}

type (
	stubProjectScopes  struct{ service.ProjectScopeReader }
	stubActiveProjects struct{ service.ActiveProjectStore }
)

func consoleDeps(cfg *config.Config) Deps {
	return Deps{
		Config:             cfg,
		ControlPlaneStore:  &stubControlPlaneStore{},
		ProjectMemberStore: &stubProjectMemberStore{},
		ProjectScopes:      &stubProjectScopes{},
		ActiveProjects:     &stubActiveProjects{},
	}
}

func consoleOn() *config.Config {
	return &config.Config{ConsoleEnabled: true, DeveloperProjectID: wiringDeveloperProject, DefaultProjectID: wiringDefaultProject}
}

// The console is built only when it is switched on and the build has the
// control-plane stores it reads; otherwise its RPCs stay Unimplemented and
// its page is not served. Its accounts are the developer project's.
func TestBuildProjectConsole(t *testing.T) {
	logger := zap.NewNop()
	accounts := consoleAccounts{users: &stubUserDirectory{}}

	svc := buildProjectConsole(consoleDeps(consoleOn()), accounts, true, nil, logger)
	if svc == nil {
		t.Fatal("console enabled with its stores: want a service, got nil")
	}
	if got := svc.DeveloperProjectID(); got != wiringDeveloperProject {
		t.Errorf("console accounts belong to %q, want GATEWAY_DEVELOPER_PROJECT_ID (%q)", got, wiringDeveloperProject)
	}

	off := consoleOn()
	off.ConsoleEnabled = false
	if svc := buildProjectConsole(consoleDeps(off), accounts, true, nil, logger); svc != nil {
		t.Error("console disabled: want nil")
	}
	if svc := buildProjectConsole(consoleDeps(nil), accounts, true, nil, logger); svc != nil {
		t.Error("nil config: want nil")
	}
	for name, drop := range map[string]func(*Deps){
		"no project-member store":  func(d *Deps) { d.ProjectMemberStore = nil },
		"no control-plane store":   func(d *Deps) { d.ControlPlaneStore = nil },
		"no project scope reader":  func(d *Deps) { d.ProjectScopes = nil },
		"no active-project reader": func(d *Deps) { d.ActiveProjects = nil },
	} {
		deps := consoleDeps(consoleOn())
		drop(&deps)
		if svc := buildProjectConsole(deps, accounts, true, nil, logger); svc != nil {
			t.Errorf("%s (no control plane): want nil", name)
		}
	}
	if svc := buildProjectConsole(consoleDeps(consoleOn()), consoleAccounts{}, true, nil, logger); svc != nil {
		t.Error("no user directory: want nil")
	}
}

// stubSignIn answers whether the developer project lets people sign up and
// mails password resets, as the hosted sign-in page reads it.
type stubSignIn struct{ open, reset bool }

func (s stubSignIn) HostedUIOptions(context.Context, string) service.HostedUIOptions {
	return service.HostedUIOptions{PasswordSignupEnabled: s.open, PasswordResetEnabled: s.reset}
}

func consoleRequest(projectID string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, ui.ConsolePath, nil)
	if projectID == "" {
		return req
	}
	return req.WithContext(service.WithProjectScope(context.Background(), &service.ProjectScope{ProjectID: projectID}))
}

// The console page answers only when the console is built, and only on a
// request that resolved to the developer project, whose publishable key it
// carries: on the default project's address, or any other project's, there
// is no console.
func TestMountProjectConsole(t *testing.T) {
	cfg := consoleOn()
	deps := consoleDeps(cfg)
	svc := buildProjectConsole(deps, consoleAccounts{users: &stubUserDirectory{}}, true, nil, zap.NewNop())
	if svc == nil {
		t.Fatal("want a console service")
	}

	serve := func(mux *http.ServeMux, req *http.Request) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	off := http.NewServeMux()
	mountProjectConsole(off, cfg, nil, stubSignIn{})
	if got := serve(off, consoleRequest(wiringDeveloperProject)).Code; got != http.StatusNotFound {
		t.Errorf("no console service: status = %d, want 404", got)
	}

	on := http.NewServeMux()
	mountProjectConsole(on, cfg, svc, stubSignIn{})
	page := serve(on, consoleRequest(wiringDeveloperProject))
	if page.Code != http.StatusOK {
		t.Fatalf("developer project: status = %d, want 200", page.Code)
	}
	if !strings.Contains(page.Body.String(), `"projectKey":"`+wiringDeveloperKey+`"`) {
		t.Error("the page does not carry the developer project's publishable key")
	}
	for name, projectID := range map[string]string{
		"the default project": wiringDefaultProject,
		"another project":     "acme-project",
		// A request that resolved to no project is not the developer
		// project's.
		"no project scope": "",
	} {
		if got := serve(on, consoleRequest(projectID)).Code; got != http.StatusNotFound {
			t.Errorf("%s: status = %d, want 404", name, got)
		}
	}

	// A page that cannot learn its key is not served without one.
	deps.ProjectMemberStore = &stubProjectMemberStore{keyErr: errors.New("store down")}
	broken := http.NewServeMux()
	mountProjectConsole(broken, cfg, buildProjectConsole(deps, consoleAccounts{users: &stubUserDirectory{}}, true, nil, zap.NewNop()), stubSignIn{})
	if got := serve(broken, consoleRequest(wiringDeveloperProject)).Code; got != http.StatusInternalServerError {
		t.Errorf("key unreadable: status = %d, want 500", got)
	}
}

// The page offers sign-up and a forgotten password's reset link as the
// developer project and the server allow, read for each page.
func TestMountProjectConsole_OffersWhatTheServerAllows(t *testing.T) {
	for _, tc := range []struct {
		name  string
		open  bool
		reset bool
		want  []string
	}{
		{"sign-up open, resets mailed", true, true, []string{`"signUp":"console"`, `"passwordReset":true`}},
		{"sign-up closed, no resets", false, false, []string{`"signUp":""`, `"passwordReset":false`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := consoleOn()
			svc := buildProjectConsole(consoleDeps(cfg), consoleAccounts{users: &stubUserDirectory{}}, true, nil, zap.NewNop())
			mux := http.NewServeMux()
			mountProjectConsole(mux, cfg, svc, stubSignIn{open: tc.open, reset: tc.reset})
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, consoleRequest(wiringDeveloperProject))
			for _, want := range tc.want {
				if !strings.Contains(rec.Body.String(), want) {
					t.Errorf("the page's options lack %s", want)
				}
			}
		})
	}
}

// stubPlatformAdminStore satisfies service.PlatformAdminStore with no grants.
type stubPlatformAdminStore struct {
	service.PlatformAdminStore
}

func (stubPlatformAdminStore) ListPlatformAdmins(context.Context, string) ([]*service.PlatformAdminGrant, error) {
	return nil, nil
}

// Platform admins are admitted only once configureStaff has given the admin
// service the staff project and the repository its accounts live in.
func TestConfigureStaff(t *testing.T) {
	logger := zap.NewNop()
	secret := service.OperatorCredentials{AdminSecret: "operator-secret"}
	deps := Deps{
		Config:             &config.Config{AdminAPISecret: "operator-secret", StaffProjectID: "staff"},
		ControlPlaneStore:  &stubControlPlaneStore{},
		TenantStore:        &stubTenantStore{},
		MembershipStore:    &stubMembershipStore{},
		PlatformAdminStore: stubPlatformAdminStore{},
	}
	svc := buildControlPlaneAdminService(deps, &stubUserDirectory{}, nil, logger, nil)
	if svc == nil {
		t.Fatal("want an admin service")
	}
	if _, err := svc.AdminListPlatformAdmins(context.Background(), secret); !errors.Is(err, service.ErrStaffProjectNotConfigured) {
		t.Fatalf("before configureStaff: err = %v, want ErrStaffProjectNotConfigured", err)
	}
	configureStaff(svc, deps, memory.New(), logger)
	if _, err := svc.AdminListPlatformAdmins(context.Background(), secret); err != nil {
		t.Fatalf("after configureStaff: %v", err)
	}

	// Without a staff project, or without a service, it does nothing.
	unset := deps
	unset.Config = &config.Config{AdminAPISecret: "operator-secret"}
	plain := buildControlPlaneAdminService(unset, &stubUserDirectory{}, nil, logger, nil)
	configureStaff(plain, unset, memory.New(), logger)
	configureStaff(nil, deps, memory.New(), logger)
	if _, err := plain.AdminListPlatformAdmins(context.Background(), secret); !errors.Is(err, service.ErrStaffProjectNotConfigured) {
		t.Fatalf("no staff project: err = %v, want ErrStaffProjectNotConfigured", err)
	}
}
