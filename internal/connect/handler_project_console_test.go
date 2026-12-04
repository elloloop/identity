package connect

import (
	"context"
	"fmt"
	"strconv"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
)

const (
	consoleTestProject = "console-project"
	consoleTestOwner   = "user-owner"
	consoleTestLimit   = 2
	// consoleTestPasswordAMR marks a session a password opened, which no
	// recovery hold binds.
	consoleTestPasswordAMR = "pwd"
)

// consoleStore is an in-memory ProjectMemberStore and ProjectSettingsStore
// for the console handler tests: one owner per project, a per-owner limit,
// and the config store's compare-and-swap. A project exists when it has a
// config. The store methods no handler test reaches are left to the embedded
// interface.
type consoleStore struct {
	service.ProjectMemberStore
	projects []*service.MemberProject
	owners   map[string]string
	pending  []*service.OwnerAdmission
	config   map[string]string
	version  map[string]int64
}

func newConsoleStore() *consoleStore {
	return &consoleStore{owners: map[string]string{}, config: map[string]string{}, version: map[string]int64{}}
}

// addProject adds a project, owned by ownerID when one is given.
func (s *consoleStore) addProject(projectID, ownerID string) {
	s.projects = append(s.projects, &service.MemberProject{ID: projectID, Name: projectID, Role: service.ProjectRoleOwner})
	s.config[projectID] = "{}"
	if ownerID != "" {
		s.owners[projectID] = ownerID
	}
}

func (s *consoleStore) ResolveByID(_ context.Context, projectID string) (*service.ResolvedProject, error) {
	if _, ok := s.config[projectID]; !ok {
		return nil, nil
	}
	return &service.ResolvedProject{Links: service.ProjectLinksConfig{Source: service.IntegrationSourceHostDefault}, ID: projectID, StorageScopeID: projectID, Access: service.ProjectAccessConfig{Mode: service.AccessModeOpen}, EmailDelivery: service.ProjectEmailDeliveryConfig{Source: service.IntegrationSourceHostDefault}}, nil
}

func (s *consoleStore) ActiveProjectByID(_ context.Context, projectID string) (*service.AdminProject, error) {
	if _, ok := s.config[projectID]; !ok {
		return nil, nil
	}
	return &service.AdminProject{ID: projectID, Name: projectID}, nil
}

func (s *consoleStore) ProjectPublishableKey(context.Context, string) (string, error) {
	return "pk_console", nil
}

func (s *consoleStore) AppointProjectOwner(_ context.Context, projectID, userID string, _ int64) (bool, error) {
	if s.owners[projectID] == userID {
		return false, nil
	}
	s.owners[projectID] = userID
	return true, nil
}

func (s *consoleStore) ListProjectMembers(_ context.Context, projectID string) ([]*service.ProjectMember, error) {
	owner, ok := s.owners[projectID]
	if !ok {
		return nil, nil
	}
	return []*service.ProjectMember{{ProjectID: projectID, UserID: owner, Role: service.ProjectRoleOwner, CreatedAtMs: 1_700_000_000_000}}, nil
}

func (s *consoleStore) RemoveProjectMember(_ context.Context, projectID, userID string) (*service.ProjectMember, error) {
	if s.owners[projectID] != userID {
		return nil, nil
	}
	delete(s.owners, projectID)
	return &service.ProjectMember{ProjectID: projectID, UserID: userID, Role: service.ProjectRoleOwner}, nil
}

func (s *consoleStore) SaveOwnerAdmission(_ context.Context, adm *service.OwnerAdmission) error {
	adm.ID = "admission-1"
	s.pending = append(s.pending, adm)
	return nil
}

func (s *consoleStore) ListOwnerAdmissions(context.Context, string) ([]*service.OwnerAdmission, error) {
	return s.pending, nil
}

func (s *consoleStore) RemoveOwnerAdmission(_ context.Context, _, admissionID string) (*service.OwnerAdmission, error) {
	for i, adm := range s.pending {
		if adm.ID == admissionID {
			s.pending = append(s.pending[:i], s.pending[i+1:]...)
			return adm, nil
		}
	}
	return nil, nil
}

func (s *consoleStore) CreateOwnedProject(_ context.Context, req service.OwnedProjectRequest) (*service.MemberProject, error) {
	owned := 0
	for _, owner := range s.owners {
		if owner == req.OwnerID {
			owned++
		}
	}
	if owned >= req.MaxOwned {
		return nil, service.ErrProjectCreationLimited
	}
	p := &service.MemberProject{
		ID: "project-" + req.PublishableKey, Name: req.Name, Role: service.ProjectRoleOwner,
		PublishableKey: req.PublishableKey, CreatedAtMs: req.NowMs,
	}
	s.projects = append(s.projects, p)
	s.owners[p.ID] = req.OwnerID
	s.config[p.ID] = "{}"
	return p, nil
}

func (s *consoleStore) ListMemberProjects(_ context.Context, userID string) ([]*service.MemberProject, error) {
	var out []*service.MemberProject
	for _, p := range s.projects {
		if s.owners[p.ID] == userID {
			out = append(out, p)
		}
	}
	return out, nil
}

func (s *consoleStore) GetMemberProject(_ context.Context, projectID, userID string) (*service.MemberProject, error) {
	for _, p := range s.projects {
		if p.ID == projectID && s.owners[p.ID] == userID {
			return p, nil
		}
	}
	return nil, nil
}

func (s *consoleStore) VerifiedAuthHostnames(context.Context, string) ([]string, error) {
	return nil, nil
}

func (s *consoleStore) AnotherProjectVerifiedUnder(context.Context, string, string) (bool, error) {
	return false, nil
}

func (s *consoleStore) GetProjectConfig(_ context.Context, projectID string) (string, int64, error) {
	return s.config[projectID], s.version[projectID], nil
}

func (s *consoleStore) UpdateProjectConfig(_ context.Context, projectID string, expectedVersion int64, configJSON string) (string, int64, error) {
	if s.version[projectID] != expectedVersion {
		return "", 0, service.ErrProjectConfigConflict
	}
	s.config[projectID] = configJSON
	s.version[projectID]++
	return configJSON, s.version[projectID], nil
}

// consoleUsers is a UserDirectory of console accounts.
type consoleUsers map[string]*service.User

func (u consoleUsers) GetUserInProject(_ context.Context, projectID, userID string) (*service.User, error) {
	if projectID != consoleTestProject {
		return nil, nil
	}
	return u[userID], nil
}

// consoleTestSecret is the operator's admin secret in the console handler
// tests.
const consoleTestSecret = "operator-secret"

// consoleHandlerFixture is a handler with the console and the operator's
// project-member RPCs behind it, over in-memory stores.
type consoleHandlerFixture struct {
	h     *IdentityHandler
	store *consoleStore
	// db holds the accounts every project's users are read from: the fake
	// keeps one set, whichever project a call names.
	db *fakeDB
}

func newConsoleHandlerFixture(console string) *consoleHandlerFixture {
	return newConsoleHandlerFixtureWith(console, nil)
}

// newConsoleHandlerFixtureWith is newConsoleHandlerFixture with the service
// that acts on a project's non-human identities, built over the repository
// the console reads; nil leaves it unwired.
func newConsoleHandlerFixtureWith(console string, nonHumanIdentities func(*fakeRepo) *service.AuthService) *consoleHandlerFixture {
	repo := newFakeRepo()
	var identities *service.AuthService
	if nonHumanIdentities != nil {
		identities = nonHumanIdentities(repo)
	}
	return newConsoleHandlerFixtureOver(console, repo, identities)
}

// newConsoleHandlerFixtureOver is newConsoleHandlerFixture over repo, the
// repository the console reads, with identities the service that acts on a
// project's non-human identities (nil leaves it unwired).
func newConsoleHandlerFixtureOver(console string, repo service.Repository, identities *service.AuthService) *consoleHandlerFixture {
	store := newConsoleStore()
	store.config[consoleTestProject] = `{"console": ` + console + `}`
	users := consoleUsers{
		consoleTestOwner:  {ID: consoleTestOwner, Email: "owner@example.com", EmailVerified: true},
		"user-unverified": {ID: "user-unverified", Email: "new@example.com"},
		"user-other":      {ID: "user-other", Email: "other@example.com", EmailVerified: true},
	}
	db := newFakeDB()
	auditLog := audit.NewLogger(nil, consoleTestProject, zap.NewNop())
	secrets := service.NewProjectSecrets(store, service.NewProjectSecretVault(handlerSecretsKey()), auditLog)
	svc := service.NewProjectConsoleService(service.ProjectConsoleDeps{
		DeveloperProjectID: consoleTestProject,
		NonHumanIdentities: identities,
		Members:            store,
		Settings:           store,
		Projects:           store,
		Scopes:             store,
		Users:              users,
		Accounts:           service.NewAdminService(repo, db, consoleTestProject, auditLog, testConfig(), nil, zap.NewNop()),
		Repo:               repo,
		MailDelivers:       true,
		Secrets:            secrets,
		ServerConfig:       testConfig(),
		Audit:              auditLog,
	})
	admin := service.NewControlPlaneAdminService(consoleTestSecret, false, nil, nil, nil, nil, users, nil, nil, nil, nil, nil).WithProjectConsole(svc).WithProjectSecrets(secrets)
	h := NewIdentityHandler(nil, nil, nil, nil, nil, nil, nil, nil, admin, nil, testConfig()).WithProjectConsole(svc)
	return &consoleHandlerFixture{h: h, store: store, db: db}
}

func newConsoleHandler(selfService bool) (*IdentityHandler, *consoleStore) {
	f := newConsoleHandlerFixture(fmt.Sprintf(`{"self_service_projects": %t, "max_projects_per_account": %d}`, selfService, consoleTestLimit))
	return f.h, f.store
}

// consoleRequest is an authenticated request from a session a password
// opened a moment ago, as the auth middleware would have marked it.
func consoleRequest[T any](msg *T, userID string) *connect.Request[T] {
	req := withAuth(msg, userID)
	req.Header().Set(middleware.AuthenticatedAMRHeader, consoleTestPasswordAMR)
	req.Header().Set(middleware.AuthenticatedAuthTimeHeader, strconv.FormatInt(time.Now().Unix(), 10))
	return req
}

func consoleContext() context.Context {
	return service.WithProjectScope(context.Background(), &service.ProjectScope{ProjectID: consoleTestProject, EmailDelivery: service.ProjectEmailDeliveryConfig{Source: service.IntegrationSourceHostDefault}})
}

func TestProjectConsoleRPCs_NoConsole_ReturnUnimplemented(t *testing.T) {
	t.Parallel()
	h := NewIdentityHandler(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, testConfig())
	ctx := consoleContext()

	_, err := h.CreateProject(ctx, consoleRequest(&identitypb.CreateProjectRequest{Name: "Acme"}, consoleTestOwner))
	requireCode(t, err, connect.CodeUnimplemented)
	_, err = h.ListMyProjects(ctx, consoleRequest(&identitypb.ListMyProjectsRequest{}, consoleTestOwner))
	requireCode(t, err, connect.CodeUnimplemented)
	_, err = h.GetProjectSettings(ctx, consoleRequest(&identitypb.GetProjectSettingsRequest{ProjectId: "p"}, consoleTestOwner))
	requireCode(t, err, connect.CodeUnimplemented)
	_, err = h.UpdateProjectSettings(ctx, consoleRequest(&identitypb.UpdateProjectSettingsRequest{ProjectId: "p"}, consoleTestOwner))
	requireCode(t, err, connect.CodeUnimplemented)
}

func TestProjectConsoleRPCs_NoSession_ReturnUnauthenticated(t *testing.T) {
	t.Parallel()
	h, _ := newConsoleHandler(true)
	ctx := consoleContext()

	_, err := h.CreateProject(ctx, connect.NewRequest(&identitypb.CreateProjectRequest{Name: "Acme"}))
	requireCode(t, err, connect.CodeUnauthenticated)
	_, err = h.ListMyProjects(ctx, connect.NewRequest(&identitypb.ListMyProjectsRequest{}))
	requireCode(t, err, connect.CodeUnauthenticated)
	_, err = h.GetProjectSettings(ctx, connect.NewRequest(&identitypb.GetProjectSettingsRequest{ProjectId: "p"}))
	requireCode(t, err, connect.CodeUnauthenticated)
	_, err = h.UpdateProjectSettings(ctx, connect.NewRequest(&identitypb.UpdateProjectSettingsRequest{ProjectId: "p"}))
	requireCode(t, err, connect.CodeUnauthenticated)
}

// TestProjectConsoleRPCs_OwnerManagesAProject walks the console's whole
// path: create a project, see it listed, read its settings and change them.
func TestProjectConsoleRPCs_OwnerManagesAProject(t *testing.T) {
	t.Parallel()
	h, store := newConsoleHandler(true)
	ctx := consoleContext()

	created, err := h.CreateProject(ctx, consoleRequest(&identitypb.CreateProjectRequest{Name: " Acme Storefront "}, consoleTestOwner))
	require.NoError(t, err)
	project := created.Msg.GetProject()
	assert.Equal(t, "Acme Storefront", project.GetName())
	assert.Equal(t, service.ProjectRoleOwner, project.GetRole())
	assert.NotEmpty(t, project.GetPublishableKey())
	assert.NotNil(t, project.GetCreatedAt())

	listed, err := h.ListMyProjects(ctx, consoleRequest(&identitypb.ListMyProjectsRequest{}, consoleTestOwner))
	require.NoError(t, err)
	assert.True(t, listed.Msg.GetCanCreateProject())
	require.Len(t, listed.Msg.GetProjects(), 1)
	assert.Equal(t, project.GetProjectId(), listed.Msg.GetProjects()[0].GetProjectId())
	assert.Equal(t, project.GetPublishableKey(), listed.Msg.GetProjects()[0].GetPublishableKey())

	read, err := h.GetProjectSettings(ctx, consoleRequest(&identitypb.GetProjectSettingsRequest{ProjectId: project.GetProjectId()}, consoleTestOwner))
	require.NoError(t, err)
	assert.JSONEq(t, "{}", read.Msg.GetSettingsJson(), "a new project has no settings: no access mode, so it admits nobody")

	updated, err := h.UpdateProjectSettings(ctx, consoleRequest(&identitypb.UpdateProjectSettingsRequest{
		ProjectId:       project.GetProjectId(),
		SettingsJson:    `{"access":{"mode":"open"},"tenants":{"self_service":true}}`,
		ExpectedVersion: read.Msg.GetVersion(),
	}, consoleTestOwner))
	require.NoError(t, err)
	assert.JSONEq(t, `{"access":{"mode":"open"},"tenants":{"self_service":true}}`, updated.Msg.GetSettingsJson())
	assert.Equal(t, read.Msg.GetVersion()+1, updated.Msg.GetVersion())
	assert.JSONEq(t, `{"access":{"mode":"open"},"tenants":{"self_service":true}}`, store.config[project.GetProjectId()])
}

func TestProjectConsoleRPCs_RefusalCodes(t *testing.T) {
	t.Parallel()
	ctx := consoleContext()

	t.Run("creation off is FailedPrecondition and the list says so", func(t *testing.T) {
		t.Parallel()
		h, _ := newConsoleHandler(false)
		_, err := h.CreateProject(ctx, consoleRequest(&identitypb.CreateProjectRequest{Name: "Acme"}, consoleTestOwner))
		requireCode(t, err, connect.CodeFailedPrecondition)
		listed, err := h.ListMyProjects(ctx, consoleRequest(&identitypb.ListMyProjectsRequest{}, consoleTestOwner))
		require.NoError(t, err)
		assert.False(t, listed.Msg.GetCanCreateProject())
	})

	t.Run("past the project limit is ResourceExhausted", func(t *testing.T) {
		t.Parallel()
		h, _ := newConsoleHandler(true)
		for range consoleTestLimit {
			_, err := h.CreateProject(ctx, consoleRequest(&identitypb.CreateProjectRequest{Name: "Acme"}, consoleTestOwner))
			require.NoError(t, err)
		}
		_, err := h.CreateProject(ctx, consoleRequest(&identitypb.CreateProjectRequest{Name: "Acme"}, consoleTestOwner))
		requireCode(t, err, connect.CodeResourceExhausted)
	})

	t.Run("a blank name is InvalidArgument", func(t *testing.T) {
		t.Parallel()
		h, _ := newConsoleHandler(true)
		_, err := h.CreateProject(ctx, consoleRequest(&identitypb.CreateProjectRequest{Name: "  "}, consoleTestOwner))
		requireCode(t, err, connect.CodeInvalidArgument)
	})

	t.Run("an unverified account is FailedPrecondition", func(t *testing.T) {
		t.Parallel()
		h, _ := newConsoleHandler(true)
		_, err := h.ListMyProjects(ctx, consoleRequest(&identitypb.ListMyProjectsRequest{}, "user-unverified"))
		requireCode(t, err, connect.CodeFailedPrecondition)
	})

	t.Run("a token of another project is PermissionDenied", func(t *testing.T) {
		t.Parallel()
		h, _ := newConsoleHandler(true)
		elsewhere := service.WithProjectScope(context.Background(), &service.ProjectScope{ProjectID: "acme-project"})
		_, err := h.ListMyProjects(elsewhere, consoleRequest(&identitypb.ListMyProjectsRequest{}, consoleTestOwner))
		requireCode(t, err, connect.CodePermissionDenied)
	})

	t.Run("settings of someone else's project", func(t *testing.T) {
		t.Parallel()
		h, store := newConsoleHandler(true)
		created, err := h.CreateProject(ctx, consoleRequest(&identitypb.CreateProjectRequest{Name: "Acme"}, consoleTestOwner))
		require.NoError(t, err)
		projectID := created.Msg.GetProject().GetProjectId()

		_, err = h.GetProjectSettings(ctx, consoleRequest(&identitypb.GetProjectSettingsRequest{ProjectId: projectID}, "user-other"))
		requireCode(t, err, connect.CodePermissionDenied)
		_, err = h.UpdateProjectSettings(ctx, consoleRequest(&identitypb.UpdateProjectSettingsRequest{
			ProjectId: projectID, SettingsJson: `{"access":{"mode":"open"}}`,
		}, "user-other"))
		requireCode(t, err, connect.CodePermissionDenied)
		assert.JSONEq(t, "{}", store.config[projectID])
	})

	t.Run("update refusals", func(t *testing.T) {
		t.Parallel()
		h, store := newConsoleHandler(true)
		created, err := h.CreateProject(ctx, consoleRequest(&identitypb.CreateProjectRequest{Name: "Acme"}, consoleTestOwner))
		require.NoError(t, err)
		projectID := created.Msg.GetProject().GetProjectId()
		update := func(settings string, version int64) error {
			_, err := h.UpdateProjectSettings(ctx, consoleRequest(&identitypb.UpdateProjectSettingsRequest{
				ProjectId: projectID, SettingsJson: settings, ExpectedVersion: version,
			}, consoleTestOwner))
			return err
		}
		requireCode(t, update(`{"access":{"mode":"open"}}`, 7), connect.CodeAborted)
		requireCode(t, update(`{"oauth":{"hub":true}}`, 0), connect.CodeInvalidArgument)
		requireCode(t, update(`{"accounts":{"domain":"example.com"}}`, 0), connect.CodeInvalidArgument)
		requireCode(t, update(`{"access":{"mode":"no-such-mode"}}`, 0), connect.CodeInvalidArgument)
		requireCode(t, update(``, 0), connect.CodeInvalidArgument)
		assert.JSONEq(t, "{}", store.config[projectID], "no refused update reached the store")
	})

	t.Run("a section the stored config spells two ways is FailedPrecondition", func(t *testing.T) {
		t.Parallel()
		h, store := newConsoleHandler(true)
		created, err := h.CreateProject(ctx, consoleRequest(&identitypb.CreateProjectRequest{Name: "Acme"}, consoleTestOwner))
		require.NoError(t, err)
		projectID := created.Msg.GetProject().GetProjectId()
		const stored = `{"Accounts":{"domain":"accounts.example.com"},"accounts":{"email_signup":"self"}}`
		store.config[projectID] = stored

		_, err = h.UpdateProjectSettings(ctx, consoleRequest(&identitypb.UpdateProjectSettingsRequest{
			ProjectId: projectID, SettingsJson: `{"accounts":{"email_signup":"admin"}}`,
		}, consoleTestOwner))
		requireCode(t, err, connect.CodeFailedPrecondition)
		assert.Equal(t, stored, store.config[projectID], "the refused write left the config as it was")
	})
}
