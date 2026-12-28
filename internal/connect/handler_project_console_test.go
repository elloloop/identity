package connect

import (
	"context"
	"strconv"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
)

const (
	consoleTestProject = "console-project"
	consoleTestOwner   = "user-owner"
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
	return &service.ResolvedProject{ID: projectID, StorageScopeID: projectID, Access: service.ProjectAccessConfig{Mode: service.AccessModeOpen}, EmailDelivery: service.ProjectEmailDeliveryConfig{Source: service.IntegrationSourceHostDefault}}, nil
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

// consoleOwners finds the console account that signs in by an address. The
// handler tests invite nobody.
type consoleOwners struct {
	service.OwnerAccounts
	users consoleUsers
}

func (o consoleOwners) AccountByAddress(_ context.Context, address string) (*service.User, error) {
	for _, user := range o.users {
		if user.EmailVerified && user.Email == address {
			return user, nil
		}
	}
	return nil, nil
}

// consoleHandlerFixture is a handler with the console and the operator's
// project-member RPCs behind it, over in-memory stores.
type consoleHandlerFixture struct {
	h     *IdentityHandler
	store *consoleStore
}

func newConsoleHandlerFixture(console string) *consoleHandlerFixture {
	store := newConsoleStore()
	store.config[consoleTestProject] = `{"console": ` + console + `}`
	users := consoleUsers{
		consoleTestOwner:  {ID: consoleTestOwner, Email: "owner@example.com", EmailVerified: true},
		"user-unverified": {ID: "user-unverified", Email: "new@example.com"},
		"user-other":      {ID: "user-other", Email: "other@example.com", EmailVerified: true},
	}
	auditLog := audit.NewLogger(nil, consoleTestProject, zap.NewNop())
	secrets := service.NewProjectSecrets(store, service.NewProjectSecretVault(handlerSecretsKey()), auditLog)
	svc := service.NewProjectConsoleService(service.ProjectConsoleDeps{
		DeveloperProjectID: consoleTestProject,
		Members:            store,
		Settings:           store,
		Projects:           store,
		Scopes:             store,
		Users:              users,
		Owners:             consoleOwners{users: users},
		MailDelivers:       true,
		Secrets:            secrets,
		ServerConfig:       testConfig(),
		Audit:              auditLog,
	})
	admin := service.NewControlPlaneAdminService(nil, nil, nil, nil, nil).WithProjectConsole(svc).WithProjectSecrets(secrets)
	h := NewIdentityHandler(nil, admin, testConfig()).WithProjectConsole(svc)
	return &consoleHandlerFixture{h: h, store: store}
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
