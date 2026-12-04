package service

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/graph"
	"github.com/elloloop/identity/pkg/audit"
)

const (
	testConsoleProject = "console-project"
	testOtherProject   = "acme-project"
	testConsoleOwner   = "user-owner"
	testConsoleMaxOwn  = 3
)

// fakeProjectMembers is an in-memory ProjectMemberStore.
type fakeProjectMembers struct {
	// byProject maps project id → user id → the project as that member sees it.
	byProject  map[string]map[string]*MemberProject
	admissions []*OwnerAdmission
	created    []OwnedProjectRequest
	createErr  error
	seq        int
}

func newFakeProjectMembers() *fakeProjectMembers {
	return &fakeProjectMembers{byProject: map[string]map[string]*MemberProject{}}
}

func (f *fakeProjectMembers) add(projectID, userID, role string) {
	if f.byProject[projectID] == nil {
		f.byProject[projectID] = map[string]*MemberProject{}
	}
	f.byProject[projectID][userID] = &MemberProject{ID: projectID, Name: projectID, Role: role, PublishableKey: "pk_" + projectID}
}

// role is the role userID holds in projectID, "" for none.
func (f *fakeProjectMembers) role(projectID, userID string) string {
	if p := f.byProject[projectID][userID]; p != nil {
		return p.Role
	}
	return ""
}

func (f *fakeProjectMembers) CreateOwnedProject(_ context.Context, req OwnedProjectRequest) (*MemberProject, error) {
	f.created = append(f.created, req)
	if f.createErr != nil {
		return nil, f.createErr
	}
	p := &MemberProject{ID: "project-new", Name: req.Name, Role: ProjectRoleOwner, PublishableKey: req.PublishableKey, CreatedAtMs: req.NowMs}
	f.byProject[p.ID] = map[string]*MemberProject{req.OwnerID: p}
	return p, nil
}

func (f *fakeProjectMembers) ListMemberProjects(_ context.Context, userID string) ([]*MemberProject, error) {
	var out []*MemberProject
	for _, members := range f.byProject {
		if p, ok := members[userID]; ok {
			out = append(out, p)
		}
	}
	return out, nil
}

func (f *fakeProjectMembers) GetMemberProject(_ context.Context, projectID, userID string) (*MemberProject, error) {
	return f.byProject[projectID][userID], nil
}

func (f *fakeProjectMembers) ProjectPublishableKey(_ context.Context, projectID string) (string, error) {
	return "pk_" + projectID, nil
}

func (f *fakeProjectMembers) AppointProjectOwner(_ context.Context, projectID, userID string, _ int64) (bool, error) {
	if f.role(projectID, userID) == ProjectRoleOwner {
		return false, nil
	}
	f.add(projectID, userID, ProjectRoleOwner)
	return true, nil
}

func (f *fakeProjectMembers) ListProjectMembers(_ context.Context, projectID string) ([]*ProjectMember, error) {
	var out []*ProjectMember
	for userID, p := range f.byProject[projectID] {
		out = append(out, &ProjectMember{ProjectID: projectID, UserID: userID, Role: p.Role})
	}
	return out, nil
}

func (f *fakeProjectMembers) RemoveProjectMember(_ context.Context, projectID, userID string) (*ProjectMember, error) {
	p := f.byProject[projectID][userID]
	if p == nil {
		return nil, nil
	}
	delete(f.byProject[projectID], userID)
	return &ProjectMember{ProjectID: projectID, UserID: userID, Role: p.Role}, nil
}

func (f *fakeProjectMembers) SaveOwnerAdmission(_ context.Context, adm *OwnerAdmission) error {
	f.seq++
	adm.ID = "admission-" + strconv.Itoa(f.seq)
	kept := f.admissions[:0]
	for _, other := range f.admissions {
		if other.ProjectID != adm.ProjectID || other.Method != adm.Method || !strings.EqualFold(other.Email, adm.Email) {
			kept = append(kept, other)
		}
	}
	stored := *adm
	kept = append(kept, &stored)
	f.admissions = kept
	return nil
}

func (f *fakeProjectMembers) ListOwnerAdmissions(_ context.Context, projectID string) ([]*OwnerAdmission, error) {
	var out []*OwnerAdmission
	for _, adm := range f.admissions {
		if adm.ProjectID == projectID {
			out = append(out, adm)
		}
	}
	return out, nil
}

func (f *fakeProjectMembers) RemoveOwnerAdmission(_ context.Context, projectID, admissionID string) (*OwnerAdmission, error) {
	for i, adm := range f.admissions {
		if adm.ProjectID == projectID && adm.ID == admissionID {
			f.admissions = append(f.admissions[:i], f.admissions[i+1:]...)
			return adm, nil
		}
	}
	return nil, nil
}

func (f *fakeProjectMembers) OwnerInvitationAdmission(_ context.Context, invitationID string) (*OwnerAdmission, error) {
	for _, adm := range f.admissions {
		if adm.Method == OwnerAdmissionInvitation && adm.InvitationID == invitationID {
			return adm, nil
		}
	}
	return nil, nil
}

// take removes the admissions match accepts, makes userID an owner of each
// one's project and returns those projects.
func (f *fakeProjectMembers) take(userID string, match func(*OwnerAdmission) bool) []string {
	var projects []string
	kept := f.admissions[:0]
	for _, adm := range f.admissions {
		if !match(adm) {
			kept = append(kept, adm)
			continue
		}
		f.add(adm.ProjectID, userID, ProjectRoleOwner)
		projects = append(projects, adm.ProjectID)
	}
	f.admissions = kept
	return projects
}

func (f *fakeProjectMembers) RedeemOwnerInvitations(_ context.Context, userID, email string, nowMs int64) ([]string, error) {
	return f.take(userID, func(adm *OwnerAdmission) bool {
		return adm.Method == OwnerAdmissionInvitation && adm.UserID == userID && strings.EqualFold(adm.Email, email) && adm.ExpiresAtMs > nowMs
	}), nil
}

func (f *fakeProjectMembers) ClaimOwnerships(_ context.Context, userID, email string, _ int64) ([]string, error) {
	return f.take(userID, func(adm *OwnerAdmission) bool {
		return adm.Method == OwnerAdmissionVerifiedEmail && strings.EqualFold(adm.Email, email)
	}), nil
}

// fakeConsoleProjects is the projects the console can name: each resolves by
// id and reads as active.
type fakeConsoleProjects struct {
	byID map[string]*ResolvedProject
}

func (f *fakeConsoleProjects) ResolveByID(_ context.Context, projectID string) (*ResolvedProject, error) {
	return f.byID[projectID], nil
}

func (f *fakeConsoleProjects) ActiveProjectByID(_ context.Context, projectID string) (*AdminProject, error) {
	if f.byID[projectID] == nil {
		return nil, nil
	}
	return &AdminProject{ID: projectID, Name: "Project " + projectID}, nil
}

// projectDBs is a DB that keeps each project's nodes apart, as the drivers
// do, by the project every call names.
type projectDBs struct {
	byProject map[string]*fakeDB
}

func (p *projectDBs) of(projectID string) *fakeDB {
	if p.byProject[projectID] == nil {
		p.byProject[projectID] = newFakeDB()
	}
	return p.byProject[projectID]
}

func (p *projectDBs) GetNode(ctx context.Context, projectID, actor string, typeID int, nodeID string) (*graph.Node, error) {
	return p.of(projectID).GetNode(ctx, projectID, actor, typeID, nodeID)
}

func (p *projectDBs) QueryNodes(ctx context.Context, projectID, actor string, typeID int, filter map[string]any) ([]*graph.Node, error) {
	return p.of(projectID).QueryNodes(ctx, projectID, actor, typeID, filter)
}

func (p *projectDBs) ExecuteAtomic(ctx context.Context, projectID, actor string, ops []graph.Operation) (*graph.CommitResult, error) {
	return p.of(projectID).ExecuteAtomic(ctx, projectID, actor, ops)
}

func (p *projectDBs) GetEdgesFrom(ctx context.Context, projectID, actor, from string, edgeTypeID int) ([]*graph.Edge, error) {
	return p.of(projectID).GetEdgesFrom(ctx, projectID, actor, from, edgeTypeID)
}

func (p *projectDBs) GetEdgesTo(ctx context.Context, projectID, actor, to string, edgeTypeID int) ([]*graph.Edge, error) {
	return p.of(projectID).GetEdgesTo(ctx, projectID, actor, to, edgeTypeID)
}

func (p *projectDBs) SearchNodes(ctx context.Context, projectID, actor string, typeID int, query string) ([]*graph.Node, error) {
	return p.of(projectID).SearchNodes(ctx, projectID, actor, typeID, query)
}

func (p *projectDBs) RegisterUserInTenant(ctx context.Context, projectID, userID, email, name, role string) error {
	return p.of(projectID).RegisterUserInTenant(ctx, projectID, userID, email, name, role)
}

// projectRepos is a Repository that keeps each project's records apart:
// WithProject hands out that project's own fake.
type projectRepos struct {
	*fakeRepo
	byProject map[string]*fakeRepo
}

func (p *projectRepos) of(projectID string) *fakeRepo {
	if p.byProject[projectID] == nil {
		p.byProject[projectID] = newFakeRepo()
	}
	return p.byProject[projectID]
}

func (p *projectRepos) WithProject(projectID string) Repository { return p.of(projectID) }

// fakeResetSender records the reset links the console asked the server to
// mail, by project and address.
type fakeResetSender struct {
	sent [][2]string
}

func (f *fakeResetSender) RequestPasswordReset(ctx context.Context, emailAddr string, _ EmailLinkParams) error {
	f.sent = append(f.sent, [2]string{requestProjectID(ctx, ""), emailAddr})
	return nil
}

// fakeProjectSettings is an in-memory ProjectSettingsStore with the store's
// compare-and-swap on the version.
type fakeProjectSettings struct {
	config  map[string]string
	version map[string]int64
	writes  int
	// domains is each project's auth domains.
	domains map[string][]*AdminProjectAuthDomain
}

// VerifiedAuthHostnames is the project's verified auth domains, lower-cased
// (ProjectAuthDomainReader).
func (f *fakeProjectSettings) VerifiedAuthHostnames(_ context.Context, projectID string) ([]string, error) {
	var hostnames []string
	for _, domain := range f.domains[projectID] {
		if domain.VerifiedAtMs > 0 {
			hostnames = append(hostnames, strings.ToLower(domain.Hostname))
		}
	}
	return hostnames, nil
}

// AnotherProjectVerifiedUnder is false: no test here has a second project's
// domains to collide with.
func (f *fakeProjectSettings) AnotherProjectVerifiedUnder(context.Context, string, string) (bool, error) {
	return false, nil
}

func newFakeProjectSettings() *fakeProjectSettings {
	return &fakeProjectSettings{config: map[string]string{}, version: map[string]int64{}, domains: map[string][]*AdminProjectAuthDomain{}}
}

func (f *fakeProjectSettings) GetProjectConfig(_ context.Context, projectID string) (string, int64, error) {
	cfg, ok := f.config[projectID]
	if !ok {
		return "", 0, ErrNotFound
	}
	return cfg, f.version[projectID], nil
}

func (f *fakeProjectSettings) UpdateProjectConfig(_ context.Context, projectID string, expectedVersion int64, configJSON string) (string, int64, error) {
	if _, ok := f.config[projectID]; !ok {
		return "", 0, ErrNotFound
	}
	if f.version[projectID] != expectedVersion {
		return "", 0, ErrProjectConfigConflict
	}
	f.writes++
	f.config[projectID] = configJSON
	f.version[projectID]++
	return configJSON, f.version[projectID], nil
}

type consoleFixture struct {
	svc      *ProjectConsoleService
	members  *fakeProjectMembers
	settings *fakeProjectSettings
	projects *fakeConsoleProjects
	users    *fakeUserDirectory
	dbs      *projectDBs
	repos    *projectRepos
	mail     *recordingMailer
	resets   *fakeResetSender
	audit    *recordingAuditWriter
	now      time.Time
}

// auditDetails decodes the details of the i-th recorded audit event.
func (f *consoleFixture) auditDetails(t *testing.T, i int) map[string]any {
	t.Helper()
	return decodeForTest(t, f.audit.details[i])
}

// setConsole stores section as the console section of the developer
// project's config, which the service reads on its next call.
func (f *consoleFixture) setConsole(section string) {
	f.settings.config[testConsoleProject] = `{"access": {"mode": "invite"}, "console": ` + section + `}`
}

// addProject makes projectID a project the console can name.
func (f *consoleFixture) addProject(projectID string, access ProjectAccessConfig) {
	f.projects.byID[projectID] = &ResolvedProject{ID: projectID, StorageScopeID: projectID, Access: access, Links: hostLinksChoice}
	if _, ok := f.settings.config[projectID]; !ok {
		f.settings.config[projectID] = "{}"
	}
}

func newConsoleFixture(t *testing.T, selfService bool) *consoleFixture {
	t.Helper()
	f := &consoleFixture{
		members:  newFakeProjectMembers(),
		settings: newFakeProjectSettings(),
		projects: &fakeConsoleProjects{byID: map[string]*ResolvedProject{}},
		users:    newFakeUserDirectory(),
		dbs:      &projectDBs{byProject: map[string]*fakeDB{}},
		repos:    &projectRepos{fakeRepo: newFakeRepo(), byProject: map[string]*fakeRepo{}},
		mail:     &recordingMailer{},
		resets:   &fakeResetSender{},
		audit:    newRecordingAuditWriter(),
		now:      time.UnixMilli(1_700_000_000_000),
	}
	f.setConsole(`{"max_projects_per_account": ` + strconv.Itoa(testConsoleMaxOwn) + `, "self_service_projects": ` + strconv.FormatBool(selfService) + `}`)
	f.addProject(testConsoleProject, ProjectAccessConfig{Mode: AccessModeInvite})
	f.users.put(testConsoleProject, testConsoleOwner, "owner@example.com")
	// As the app wires it: an event lands under the project its request, or
	// the service acting on a project, is scoped to.
	auditLog := audit.NewLogger(f.audit, testConsoleProject, zap.NewNop()).
		WithProjectScoper(func(ctx context.Context) (audit.NodeWriter, string) {
			return f.audit, requestProjectID(ctx, testConsoleProject)
		})
	// The console project is the host's own, so it takes the host's link
	// defaults without having chosen them.
	cfg := config.Load()
	cfg.DeveloperProjectID = testConsoleProject
	accounts := NewAdminService(f.repos, f.dbs, testConsoleProject, auditLog, cfg, f.mail, zap.NewNop())
	f.svc = NewProjectConsoleService(ProjectConsoleDeps{
		DeveloperProjectID: testConsoleProject,
		// The developer project is the host's own, so it sends through the
		// host's relay without saying so.
		ServerConfig: &config.Config{DeveloperProjectID: testConsoleProject},
		Members:      f.members,
		Settings:     f.settings,
		AuthDomains:  f.settings,
		Projects:     f.projects,
		Scopes:       f.projects,
		Users:        f.users,
		Accounts:     accounts,
		Resets:       f.resets,
		Repo:         f.repos,
		MailDelivers: true,
		Audit:        auditLog,
		Logger:       zap.NewNop(),
	})
	f.svc.nowFunc = func() time.Time { return f.now }
	return f
}

// consoleCtx is a request that resolved to the console project.
func consoleCtx() context.Context {
	return WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{Links: hostLinksChoice, ProjectID: testConsoleProject}))
}

// passwordSignIn is a session a password opened: one no recovery hold binds.
func passwordSignIn() SessionSignIn {
	return SessionSignIn{AMR: []string{"pwd"}, SessionID: "session-1"}
}

func TestProjectConsole_CreateProject(t *testing.T) {
	f := newConsoleFixture(t, true)

	project, err := f.svc.CreateProject(consoleCtx(), testConsoleOwner, passwordSignIn(), "  Acme Storefront  ", "203.0.113.7", "test-non-human-identity")
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if project.Name != "Acme Storefront" || project.Role != ProjectRoleOwner {
		t.Errorf("project = %+v, want trimmed name and the owner role", project)
	}
	if len(f.members.created) != 1 {
		t.Fatalf("store creates = %d, want 1", len(f.members.created))
	}
	req := f.members.created[0]
	if req.OwnerID != testConsoleOwner || req.MaxOwned != testConsoleMaxOwn {
		t.Errorf("request = %+v, want the caller as owner under the configured limit", req)
	}
	if !strings.HasPrefix(req.PublishableKey, publishableKeyPrefix) || len(req.PublishableKey) <= len(publishableKeyPrefix) {
		t.Errorf("publishable key = %q, want a %s key", req.PublishableKey, publishableKeyPrefix)
	}
	if !reflect.DeepEqual(f.audit.events, []string{string(audit.EventProjectCreated)}) {
		t.Fatalf("audit events = %v, want [project_created]", f.audit.events)
	}
	if !f.audit.successes[0] || f.audit.actors[0] != testConsoleOwner || f.auditDetails(t, 0)["project_id"] != project.ID {
		t.Errorf("audit = success %v actor %q details %s, want a successful project_created by the caller naming the project",
			f.audit.successes[0], f.audit.actors[0], f.audit.details[0])
	}
	if got := f.audit.clientsOf(string(audit.EventProjectCreated)); !reflect.DeepEqual(got, [][2]string{{"203.0.113.7", "test-non-human-identity"}}) {
		t.Errorf("audit client = %v, want the caller's address and user agent", got)
	}
}

func TestProjectConsole_CreateProject_Refusals(t *testing.T) {
	t.Run("self-service off", func(t *testing.T) {
		f := newConsoleFixture(t, false)
		_, err := f.svc.CreateProject(consoleCtx(), testConsoleOwner, passwordSignIn(), "Acme", "", "")
		if !errors.Is(err, ErrSelfServiceProjectsDisabled) {
			t.Fatalf("err = %v, want ErrSelfServiceProjectsDisabled", err)
		}
		if len(f.members.created) != 0 {
			t.Error("a project was created with self-service off")
		}
	})
	t.Run("blank name", func(t *testing.T) {
		f := newConsoleFixture(t, true)
		if _, err := f.svc.CreateProject(consoleCtx(), testConsoleOwner, passwordSignIn(), "   ", "", ""); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("err = %v, want ErrInvalidArgument", err)
		}
	})
	t.Run("name too long", func(t *testing.T) {
		f := newConsoleFixture(t, true)
		name := strings.Repeat("a", projectNameMaxRunes+1)
		if _, err := f.svc.CreateProject(consoleCtx(), testConsoleOwner, passwordSignIn(), name, "", ""); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("err = %v, want ErrInvalidArgument", err)
		}
	})
	t.Run("limit reached is audited as a failure", func(t *testing.T) {
		f := newConsoleFixture(t, true)
		f.members.createErr = ErrProjectCreationLimited
		if _, err := f.svc.CreateProject(consoleCtx(), testConsoleOwner, passwordSignIn(), "Acme", "", ""); !errors.Is(err, ErrProjectCreationLimited) {
			t.Fatalf("err = %v, want ErrProjectCreationLimited", err)
		}
		if len(f.audit.events) != 1 || f.audit.successes[0] || f.auditDetails(t, 0)["reason"] != auditReasonProjectLimit {
			t.Errorf("audit = %v success %v details %v, want one failed project_created with the limit reason",
				f.audit.events, f.audit.successes, f.audit.details)
		}
	})
}

// Every console RPC admits only a signed-in, active human of the console
// project whose email is verified.
func TestProjectConsole_AdmitsOnlyConsoleAccounts(t *testing.T) {
	cases := []struct {
		name    string
		ctx     context.Context
		caller  string
		prepare func(f *consoleFixture)
		want    error
	}{
		{name: "no session", ctx: consoleCtx(), caller: "", want: ErrUnauthenticated},
		{name: "no project scope", ctx: context.Background(), caller: testConsoleOwner, want: ErrPermissionDenied},
		{
			name: "token of another project", caller: testConsoleOwner, want: ErrPermissionDenied,
			ctx: WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{ProjectID: testOtherProject})),
			prepare: func(f *consoleFixture) {
				// The same id exists in the other project: it must not be read
				// as the console account of that id.
				f.users.put(testOtherProject, testConsoleOwner, "someone@example.com")
			},
		},
		{name: "unknown account", ctx: consoleCtx(), caller: "user-missing", want: ErrPermissionDenied},
		{
			name: "unverified email", ctx: consoleCtx(), caller: "user-unverified", want: ErrEmailVerificationRequired,
			prepare: func(f *consoleFixture) {
				f.users.set(testConsoleProject, &User{ID: "user-unverified", Email: "new@example.com"})
			},
		},
		{
			name: "deactivated account", ctx: consoleCtx(), caller: "user-off", want: ErrPermissionDenied,
			prepare: func(f *consoleFixture) {
				f.users.set(testConsoleProject, &User{ID: "user-off", Email: "off@example.com", EmailVerified: true, Status: StatusDeactivated})
			},
		},
		{
			name: "non-human identity", ctx: consoleCtx(), caller: "user-agent", want: ErrPermissionDenied,
			prepare: func(f *consoleFixture) {
				f.users.set(testConsoleProject, &User{ID: "user-agent", Kind: UserKindNonHuman, Status: StatusActive, EmailVerified: true})
			},
		},
		{
			name: "anonymous account", ctx: consoleCtx(), caller: "user-anon", want: ErrPermissionDenied,
			prepare: func(f *consoleFixture) {
				f.users.set(testConsoleProject, &User{ID: "user-anon", IsAnonymous: true})
			},
		},
		{
			name: "tenant-managed account", ctx: consoleCtx(), caller: "user-managed", want: ErrManagedAccount,
			prepare: func(f *consoleFixture) {
				f.users.set(testConsoleProject, &User{ID: "user-managed", Email: "m@acme.example", EmailVerified: true, ManagedByTenantID: "tenant-1"})
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newConsoleFixture(t, true)
			f.members.add(testOtherProject, tc.caller, ProjectRoleOwner)
			f.settings.config[testOtherProject] = `{}`
			if tc.prepare != nil {
				tc.prepare(f)
			}
			calls := map[string]func() error{
				"CreateProject": func() error {
					_, err := f.svc.CreateProject(tc.ctx, tc.caller, passwordSignIn(), "Acme", "", "")
					return err
				},
				"ListMyProjects": func() error {
					_, _, err := f.svc.ListMyProjects(tc.ctx, tc.caller)
					return err
				},
				"GetProjectSettings": func() error {
					_, _, _, err := f.svc.GetProjectSettings(tc.ctx, tc.caller, testOtherProject)
					return err
				},
				"UpdateProjectSettings": func() error {
					_, _, err := f.svc.UpdateProjectSettings(tc.ctx, tc.caller, passwordSignIn(), testOtherProject, `{"access":{"mode":"open"}}`, 0, "", "")
					return err
				},
			}
			for name, call := range calls {
				if err := call(); !errors.Is(err, tc.want) {
					t.Errorf("%s: err = %v, want %v", name, err, tc.want)
				}
			}
			if len(f.members.created) != 0 || f.settings.writes != 0 {
				t.Errorf("a refused caller changed state: creates=%d writes=%d", len(f.members.created), f.settings.writes)
			}
		})
	}
}

// A change outlasts the session that made it, so a session that may have
// been opened by a recovery email is checked against its hold: with no way
// to read the hold the change fails closed, while reads are not held.
func TestProjectConsole_ChangesAreFencedToUnheldSessions(t *testing.T) {
	f := newConsoleFixture(t, true)
	f.svc.repo = nil
	f.members.add(testOtherProject, testConsoleOwner, ProjectRoleOwner)
	f.settings.config[testOtherProject] = `{}`
	recovery := SessionSignIn{AMR: []string{AMRRecoveryEmail}, RecoveryEmailID: "recovery-1", SessionID: "session-2"}

	if _, err := f.svc.CreateProject(consoleCtx(), testConsoleOwner, recovery, "Acme", "", ""); !errors.Is(err, ErrServiceUnavailable) {
		t.Errorf("CreateProject: err = %v, want ErrServiceUnavailable", err)
	}
	if _, _, err := f.svc.UpdateProjectSettings(consoleCtx(), testConsoleOwner, recovery, testOtherProject, `{"access":{"mode":"open"}}`, 0, "", ""); !errors.Is(err, ErrServiceUnavailable) {
		t.Errorf("UpdateProjectSettings: err = %v, want ErrServiceUnavailable", err)
	}
	if len(f.members.created) != 0 || f.settings.writes != 0 {
		t.Errorf("a held session changed state: creates=%d writes=%d", len(f.members.created), f.settings.writes)
	}
	if _, _, err := f.svc.ListMyProjects(consoleCtx(), testConsoleOwner); err != nil {
		t.Errorf("ListMyProjects: %v", err)
	}
}

func TestProjectConsole_ListMyProjects(t *testing.T) {
	f := newConsoleFixture(t, true)
	f.members.add("project-a", testConsoleOwner, ProjectRoleOwner)
	f.members.add("project-b", "user-someone-else", ProjectRoleOwner)

	projects, canCreate, err := f.svc.ListMyProjects(consoleCtx(), testConsoleOwner)
	if err != nil {
		t.Fatalf("ListMyProjects: %v", err)
	}
	if len(projects) != 1 || projects[0].ID != "project-a" {
		t.Fatalf("projects = %+v, want only project-a", projects)
	}
	if !canCreate {
		t.Error("canCreate = false with console.self_service_projects on")
	}

	// The switch is read from the developer project's config on each call.
	f.setConsole(`{"self_service_projects": false}`)
	if _, canCreate, err = f.svc.ListMyProjects(consoleCtx(), testConsoleOwner); err != nil || canCreate {
		t.Errorf("after the setting is turned off: canCreate=%v err=%v", canCreate, err)
	}
}

// CreateProject reads the console section from the developer project's
// stored config on every call: the switch and the limit an operator saved a
// moment ago govern the next creation, and no other project's console section
// counts.
func TestProjectConsole_CreateProject_ReadsSettingsLive(t *testing.T) {
	f := newConsoleFixture(t, false)
	create := func() error {
		_, err := f.svc.CreateProject(consoleCtx(), testConsoleOwner, passwordSignIn(), "Acme", "", "")
		return err
	}
	if err := create(); !errors.Is(err, ErrSelfServiceProjectsDisabled) {
		t.Fatalf("with the setting off: err = %v, want ErrSelfServiceProjectsDisabled", err)
	}

	// Another project's console section is not the console's.
	f.settings.config[testOtherProject] = `{"console": {"self_service_projects": true}}`
	if err := create(); !errors.Is(err, ErrSelfServiceProjectsDisabled) {
		t.Fatalf("with another project's setting on: err = %v, want ErrSelfServiceProjectsDisabled", err)
	}

	f.setConsole(`{"self_service_projects": true, "max_projects_per_account": 7}`)
	if err := create(); err != nil {
		t.Fatalf("with the setting on: %v", err)
	}
	if got := f.members.created[len(f.members.created)-1].MaxOwned; got != 7 {
		t.Errorf("limit passed to the store = %d, want the stored 7", got)
	}

	f.setConsole(`{"self_service_projects": true}`)
	if err := create(); err != nil {
		t.Fatalf("with no limit set: %v", err)
	}
	if got := f.members.created[len(f.members.created)-1].MaxOwned; got != defaultConsoleMaxProjectsPerAccount {
		t.Errorf("limit passed to the store = %d, want the default %d", got, defaultConsoleMaxProjectsPerAccount)
	}
}

// Members read and write the sections the developer project lists, read on
// each call.
func TestProjectConsole_SettingsFollowOwnerEditableSettings(t *testing.T) {
	f := newConsoleFixture(t, true)
	f.addProject(testOtherProject, ProjectAccessConfig{})
	f.members.add(testOtherProject, testConsoleOwner, ProjectRoleOwner)
	f.settings.config[testOtherProject] = `{"access": {"mode": "open"}, "branding": {"product_name": "Acme"}}`

	settings, _, editable, err := f.svc.GetProjectSettings(consoleCtx(), testConsoleOwner, testOtherProject)
	if err != nil {
		t.Fatalf("GetProjectSettings: %v", err)
	}
	if want := map[string]any{
		"access":   map[string]any{"mode": "open"},
		"branding": map[string]any{"product_name": "Acme"},
	}; !reflect.DeepEqual(decodeForTest(t, settings), want) {
		t.Fatalf("default list: settings = %s, want %v", settings, want)
	}
	if !reflect.DeepEqual(editable, defaultOwnerEditableSettings) {
		t.Errorf("editable sections = %v, want the default %v", editable, defaultOwnerEditableSettings)
	}

	f.setConsole(`{"owner_editable_settings": ["branding"]}`)
	settings, version, editable, err := f.svc.GetProjectSettings(consoleCtx(), testConsoleOwner, testOtherProject)
	if err != nil {
		t.Fatalf("GetProjectSettings: %v", err)
	}
	if !reflect.DeepEqual(editable, []string{"branding"}) {
		t.Errorf("editable sections = %v, want [branding]", editable)
	}
	if want := map[string]any{"branding": map[string]any{"product_name": "Acme"}}; !reflect.DeepEqual(decodeForTest(t, settings), want) {
		t.Fatalf("narrowed list: settings = %s, want %v", settings, want)
	}
	update := func(settingsJSON string) error {
		_, _, err := f.svc.UpdateProjectSettings(consoleCtx(), testConsoleOwner, passwordSignIn(), testOtherProject, settingsJSON, version, "", "")
		return err
	}
	if err := update(`{"access": {"mode": "closed"}}`); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("a section the list dropped: err = %v, want ErrInvalidArgument", err)
	}
	if err := update(`{"branding": {"product_name": "Acme Files"}}`); err != nil {
		t.Errorf("a section the list added: %v", err)
	}
}

// A project the caller does not belong to is refused exactly as one that
// does not exist.
func TestProjectConsole_SettingsRefuseNonMembers(t *testing.T) {
	f := newConsoleFixture(t, true)
	f.members.add("project-theirs", "user-someone-else", ProjectRoleOwner)
	f.settings.config["project-theirs"] = `{"access":{"mode":"closed"}}`

	var refusals []string
	for _, projectID := range []string{"project-theirs", "project-missing"} {
		_, _, _, err := f.svc.GetProjectSettings(consoleCtx(), testConsoleOwner, projectID)
		if !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("GetProjectSettings(%s): err = %v, want ErrPermissionDenied", projectID, err)
		}
		refusals = append(refusals, err.Error())
		_, _, err = f.svc.UpdateProjectSettings(consoleCtx(), testConsoleOwner, passwordSignIn(), projectID, `{"access":{"mode":"open"}}`, 0, "", "")
		if !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("UpdateProjectSettings(%s): err = %v, want ErrPermissionDenied", projectID, err)
		}
	}
	if refusals[0] != refusals[1] {
		t.Errorf("refusals differ: %q vs %q", refusals[0], refusals[1])
	}
	if f.settings.config["project-theirs"] != `{"access":{"mode":"closed"}}` {
		t.Error("a non-member changed the project's config")
	}
	if _, _, _, err := f.svc.GetProjectSettings(consoleCtx(), testConsoleOwner, "  "); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("blank project_id: err = %v, want ErrInvalidArgument", err)
	}
}

func TestProjectConsole_GetAndUpdateSettings(t *testing.T) {
	f := newConsoleFixture(t, true)
	const projectID = "project-a"
	f.members.add(projectID, testConsoleOwner, ProjectRoleAdmin)
	f.settings.config[projectID] = `{"oauth":{"hub":true},"accounts":{"domain":"accounts.example.com"},"tenants":{"self_service":true}}`
	f.settings.version[projectID] = 4

	settings, version, _, err := f.svc.GetProjectSettings(consoleCtx(), testConsoleOwner, projectID)
	if err != nil {
		t.Fatalf("GetProjectSettings: %v", err)
	}
	if version != 4 {
		t.Errorf("version = %d, want 4", version)
	}
	if want := map[string]any{"tenants": map[string]any{"self_service": true}}; !reflect.DeepEqual(decodeForTest(t, settings), want) {
		t.Fatalf("settings = %s, want %v: the operator's sections are not a member's to read", settings, want)
	}

	stored, version, err := f.svc.UpdateProjectSettings(
		consoleCtx(), testConsoleOwner, passwordSignIn(), projectID,
		`{"access":{"mode":"open"},"tenants":{"self_service":false}}`, 4, "203.0.113.7", "test-non-human-identity",
	)
	if err != nil {
		t.Fatalf("UpdateProjectSettings: %v", err)
	}
	if version != 5 {
		t.Errorf("version = %d, want 5", version)
	}
	// A setting turned off is at its default, so it is absent from what a
	// member is shown and from the stored config alike.
	wantSettings := map[string]any{"access": map[string]any{"mode": "open"}}
	if !reflect.DeepEqual(decodeForTest(t, stored), wantSettings) {
		t.Fatalf("returned settings = %s, want %v", stored, wantSettings)
	}
	wantConfig := map[string]any{
		"oauth":    map[string]any{"hub": true},
		"accounts": map[string]any{"domain": "accounts.example.com"},
		"access":   map[string]any{"mode": "open"},
	}
	if !reflect.DeepEqual(decodeForTest(t, f.settings.config[projectID]), wantConfig) {
		t.Fatalf("stored config = %s, want %v", f.settings.config[projectID], wantConfig)
	}
	if !reflect.DeepEqual(f.audit.events, []string{string(audit.EventProjectSettingsUpdated)}) {
		t.Fatalf("audit events = %v, want [project_settings_updated]", f.audit.events)
	}
	details := f.auditDetails(t, 0)
	if details["project_id"] != projectID || !reflect.DeepEqual(details["sections"], []any{"access", "tenants"}) {
		t.Errorf("audit details = %v, want the project and the sections changed", details)
	}
	if strings.Contains(f.audit.details[0], "open") {
		t.Errorf("audit details carry a setting's value: %s", f.audit.details[0])
	}
}

// A save that changes nothing is not a write: the config keeps its version,
// so nobody else's pending save is invalidated, and no change is audited.
func TestProjectConsole_UpdateSettings_NothingChanged(t *testing.T) {
	f := newConsoleFixture(t, true)
	const projectID = "project-a"
	const stored = `{"access":{"mode":"open"}}`
	f.members.add(projectID, testConsoleOwner, ProjectRoleOwner)
	f.settings.config[projectID] = stored
	f.settings.version[projectID] = 2

	settings, version, err := f.svc.UpdateProjectSettings(
		consoleCtx(), testConsoleOwner, passwordSignIn(), projectID,
		`{"access":{"mode":"open"},"tenants":{"self_service":false},"login":null}`, 2, "", "",
	)
	if err != nil {
		t.Fatalf("UpdateProjectSettings: %v", err)
	}
	if version != 2 || f.settings.version[projectID] != 2 || f.settings.writes != 0 {
		t.Errorf("version = %d (stored %d, writes %d), want the version unchanged and no write",
			version, f.settings.version[projectID], f.settings.writes)
	}
	if want := map[string]any{"access": map[string]any{"mode": "open"}}; !reflect.DeepEqual(decodeForTest(t, settings), want) {
		t.Errorf("settings = %s, want %v", settings, want)
	}
	if len(f.audit.events) != 0 {
		t.Errorf("a save that changed nothing was audited: %v", f.audit.events)
	}

	// It is still held to the version the member read.
	_, _, err = f.svc.UpdateProjectSettings(consoleCtx(), testConsoleOwner, passwordSignIn(), projectID, `{"access":{"mode":"open"}}`, 1, "", "")
	if !errors.Is(err, ErrProjectConfigConflict) {
		t.Errorf("a stale version: err = %v, want ErrProjectConfigConflict", err)
	}
}

func TestProjectConsole_UpdateSettings_Refusals(t *testing.T) {
	const projectID = "project-a"
	const stored = `{"access":{"mode":"closed"}}`
	cases := []struct {
		name     string
		settings string
		version  int64
		want     error
	}{
		{name: "stale version", settings: `{"access":{"mode":"open"}}`, version: 1, want: ErrProjectConfigConflict},
		{name: "operator section", settings: `{"oauth":{"hub":true}}`, version: 2, want: ErrInvalidArgument},
		{name: "config rules refuse the result", settings: `{"access":{"mode":"no-such-mode"}}`, version: 2, want: ErrInvalidArgument},
		{name: "invalid cors origin", settings: `{"cors":{"allowed_origins":["not a url"]}}`, version: 2, want: ErrInvalidArgument},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newConsoleFixture(t, true)
			f.members.add(projectID, testConsoleOwner, ProjectRoleOwner)
			f.settings.config[projectID] = stored
			f.settings.version[projectID] = 2

			_, _, err := f.svc.UpdateProjectSettings(consoleCtx(), testConsoleOwner, passwordSignIn(), projectID, tc.settings, tc.version, "", "")
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if f.settings.config[projectID] != stored || f.settings.writes != 0 {
				t.Errorf("a refused update changed the config: %s", f.settings.config[projectID])
			}
			if len(f.audit.events) != 0 {
				t.Errorf("a refused update was audited as a change: %v", f.audit.events)
			}
		})
	}
}
