package connect

import (
	"context"
	"sort"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

// resourceServerURL is the resource the handler tests register.
const resourceServerURL = "https://files.example.com"

// resourceServerStore is an in-memory store of the projects' resource
// servers, scoped by project as the Postgres one is, holding only the
// projects it knows.
type resourceServerStore struct {
	mu       sync.Mutex
	projects map[string]bool
	recs     map[string]map[string]*service.ResourceServerRecord
}

func newResourceServerStore(projects ...string) *resourceServerStore {
	s := &resourceServerStore{projects: map[string]bool{}, recs: map[string]map[string]*service.ResourceServerRecord{}}
	for _, p := range projects {
		s.projects[p] = true
	}
	return s
}

func (s *resourceServerStore) ResourceServer(_ context.Context, projectID, id string) (*service.ResourceServerRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recs[projectID][id], nil
}

func (s *resourceServerStore) ResourceServerFor(_ context.Context, projectID, resource string) (*service.ResourceServerRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rec := range s.recs[projectID] {
		if rec.Resource == resource {
			return rec, nil
		}
	}
	return nil, nil
}

func (s *resourceServerStore) CreateResourceServer(_ context.Context, rec *service.ResourceServerRecord, limit int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.projects[rec.ProjectID] {
		return service.ErrNotFound
	}
	if len(s.recs[rec.ProjectID]) >= limit {
		return service.ErrResourceServerLimit
	}
	if s.recs[rec.ProjectID] == nil {
		s.recs[rec.ProjectID] = map[string]*service.ResourceServerRecord{}
	}
	c := *rec
	s.recs[rec.ProjectID][rec.ID] = &c
	return nil
}

func (s *resourceServerStore) ListResourceServers(_ context.Context, projectID string) ([]*service.ResourceServerRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []*service.ResourceServerRecord{}
	for _, rec := range s.recs[projectID] {
		c := *rec
		out = append(out, &c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *resourceServerStore) DeleteResourceServer(_ context.Context, projectID, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, had := s.recs[projectID][id]
	delete(s.recs[projectID], id)
	return had, nil
}

func (s *resourceServerStore) SetResourceServerSecret(_ context.Context, projectID, id string, digest []byte, setAtMs int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.recs[projectID][id]
	if rec == nil {
		return false, nil
	}
	rec.SecretSHA256, rec.SecretSetAtMs = digest, setAtMs
	return true, nil
}

func (s *resourceServerStore) ImportResourceServers(context.Context, string, []*service.ResourceServerRecord, int64) (bool, error) {
	return false, nil
}

func (s *resourceServerStore) count(projectID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.recs[projectID])
}

// newResourceServersConsole is the console of newSecretsConsole with the
// projects' resource servers wired to the operator's and the console's calls.
func newResourceServersConsole(ctx context.Context, t *testing.T) (*consoleHandlerFixture, *resourceServerStore) {
	t.Helper()
	f := newSecretsConsole(ctx, t, true)
	store := newResourceServerStore(usersTestProject, consoleTestProject)
	manager := service.NewProjectResourceServers(store, nil)
	f.h.controlAdmin.WithResourceServers(manager, f.store)
	f.h.console.WithResourceServers(manager)
	return f, store
}

// The operator registers, lists, re-keys and deletes a project's resource
// servers, each secret returned only by the call that makes it.
func TestResourceServerRPCs_OperatorManagesAProjectsResourceServers(t *testing.T) {
	ctx := context.Background()
	f, store := newResourceServersConsole(ctx, t)

	registered, err := f.h.AdminRegisterResourceServer(ctx, withAdminSecret(&identitypb.AdminRegisterResourceServerRequest{
		ProjectId: usersTestProject, Resource: resourceServerURL,
	}, consoleTestSecret))
	require.NoError(t, err)
	rs := registered.Msg.GetResourceServer()
	require.NotEmpty(t, rs.GetResourceServerId())
	assert.Equal(t, resourceServerURL, rs.GetResource())
	require.NotEmpty(t, registered.Msg.GetSecret())

	listed, err := f.h.AdminListResourceServers(ctx, withAdminSecret(&identitypb.AdminListResourceServersRequest{ProjectId: usersTestProject}, consoleTestSecret))
	require.NoError(t, err)
	require.Len(t, listed.Msg.GetResourceServers(), 1)
	assert.NotContains(t, listed.Msg.String(), registered.Msg.GetSecret(), "a list never carries a secret")

	rotated, err := f.h.AdminRotateResourceServerSecret(ctx, withAdminSecret(&identitypb.AdminRotateResourceServerSecretRequest{
		ProjectId: usersTestProject, ResourceServerId: rs.GetResourceServerId(),
	}, consoleTestSecret))
	require.NoError(t, err)
	assert.NotEqual(t, registered.Msg.GetSecret(), rotated.Msg.GetSecret())
	assert.Equal(t, rs.GetResourceServerId(), rotated.Msg.GetResourceServer().GetResourceServerId())

	_, err = f.h.AdminDeleteResourceServer(ctx, withAdminSecret(&identitypb.AdminDeleteResourceServerRequest{
		ProjectId: usersTestProject, ResourceServerId: rs.GetResourceServerId(),
	}, consoleTestSecret))
	require.NoError(t, err)
	assert.Zero(t, store.count(usersTestProject))
}

// The operator's calls are refused without the admin secret, answer that an
// unknown project or another project's resource server is not found, and are
// a failed precondition where the server does not manage resource servers.
func TestResourceServerRPCs_OperatorRefusals(t *testing.T) {
	ctx := context.Background()
	f, store := newResourceServersConsole(ctx, t)

	_, err := f.h.AdminRegisterResourceServer(ctx, withAdminSecret(&identitypb.AdminRegisterResourceServerRequest{
		ProjectId: usersTestProject, Resource: resourceServerURL,
	}, "wrong-secret"))
	requireCode(t, err, connect.CodePermissionDenied)
	_, err = f.h.AdminListResourceServers(ctx, withAdminSecret(&identitypb.AdminListResourceServersRequest{ProjectId: "project-unknown"}, consoleTestSecret))
	requireCode(t, err, connect.CodeNotFound)
	_, err = f.h.AdminRegisterResourceServer(ctx, withAdminSecret(&identitypb.AdminRegisterResourceServerRequest{
		ProjectId: usersTestProject, Resource: "not a resource",
	}, consoleTestSecret))
	requireCode(t, err, connect.CodeInvalidArgument)

	registered, err := f.h.AdminRegisterResourceServer(ctx, withAdminSecret(&identitypb.AdminRegisterResourceServerRequest{
		ProjectId: usersTestProject, Resource: resourceServerURL,
	}, consoleTestSecret))
	require.NoError(t, err)
	id := registered.Msg.GetResourceServer().GetResourceServerId()
	_, err = f.h.AdminRotateResourceServerSecret(ctx, withAdminSecret(&identitypb.AdminRotateResourceServerSecretRequest{
		ProjectId: consoleTestProject, ResourceServerId: id,
	}, consoleTestSecret))
	requireCode(t, err, connect.CodeNotFound)
	_, err = f.h.AdminDeleteResourceServer(ctx, withAdminSecret(&identitypb.AdminDeleteResourceServerRequest{
		ProjectId: consoleTestProject, ResourceServerId: id,
	}, consoleTestSecret))
	requireCode(t, err, connect.CodeNotFound)
	assert.Equal(t, 1, store.count(usersTestProject), "another project's call changes nothing")

	unwired := newSecretsConsole(ctx, t, true)
	_, err = unwired.h.AdminListResourceServers(ctx, withAdminSecret(&identitypb.AdminListResourceServersRequest{ProjectId: usersTestProject}, consoleTestSecret))
	requireCode(t, err, connect.CodeFailedPrecondition)
}

// A project's owner registers, lists, re-keys and deletes its resource
// servers from the console; another project's resource server is not found.
func TestResourceServerRPCs_ConsoleManagesItsProjectsResourceServers(t *testing.T) {
	ctx := consoleContext()
	f, store := newResourceServersConsole(ctx, t)

	registered, err := f.h.RegisterProjectResourceServer(ctx, secretsCall(&identitypb.RegisterProjectResourceServerRequest{
		ProjectId: usersTestProject, Resource: resourceServerURL,
	}))
	require.NoError(t, err)
	id := registered.Msg.GetResourceServer().GetResourceServerId()
	require.NotEmpty(t, id)
	require.NotEmpty(t, registered.Msg.GetSecret())

	listed, err := f.h.ListProjectResourceServers(ctx, secretsCall(&identitypb.ListProjectResourceServersRequest{ProjectId: usersTestProject}))
	require.NoError(t, err)
	require.Len(t, listed.Msg.GetResourceServers(), 1)
	assert.NotContains(t, listed.Msg.String(), registered.Msg.GetSecret())

	rotated, err := f.h.RotateProjectResourceServerSecret(ctx, secretsCall(&identitypb.RotateProjectResourceServerSecretRequest{
		ProjectId: usersTestProject, ResourceServerId: id,
	}))
	require.NoError(t, err)
	assert.NotEqual(t, registered.Msg.GetSecret(), rotated.Msg.GetSecret())

	_, err = f.h.DeleteProjectResourceServer(ctx, secretsCall(&identitypb.DeleteProjectResourceServerRequest{
		ProjectId: usersTestProject, ResourceServerId: "rs-unknown",
	}))
	requireCode(t, err, connect.CodeNotFound)
	_, err = f.h.DeleteProjectResourceServer(ctx, secretsCall(&identitypb.DeleteProjectResourceServerRequest{
		ProjectId: usersTestProject, ResourceServerId: id,
	}))
	require.NoError(t, err)
	assert.Zero(t, store.count(usersTestProject))
}

// Every console call needs a signed-in console account, and on a console
// that does not manage resource servers each is a failed precondition.
func TestResourceServerRPCs_ConsoleRefusals(t *testing.T) {
	ctx := consoleContext()
	f := newSecretsConsole(ctx, t, true)

	for name, call := range map[string]func(bool) error{
		"register": func(signedIn bool) error {
			req := &identitypb.RegisterProjectResourceServerRequest{ProjectId: usersTestProject, Resource: resourceServerURL}
			_, err := f.h.RegisterProjectResourceServer(ctx, resourceServerRequest(req, signedIn))
			return err
		},
		"list": func(signedIn bool) error {
			_, err := f.h.ListProjectResourceServers(ctx, resourceServerRequest(&identitypb.ListProjectResourceServersRequest{ProjectId: usersTestProject}, signedIn))
			return err
		},
		"delete": func(signedIn bool) error {
			req := &identitypb.DeleteProjectResourceServerRequest{ProjectId: usersTestProject, ResourceServerId: "rs"}
			_, err := f.h.DeleteProjectResourceServer(ctx, resourceServerRequest(req, signedIn))
			return err
		},
		"rotate": func(signedIn bool) error {
			req := &identitypb.RotateProjectResourceServerSecretRequest{ProjectId: usersTestProject, ResourceServerId: "rs"}
			_, err := f.h.RotateProjectResourceServerSecret(ctx, resourceServerRequest(req, signedIn))
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			requireCode(t, call(false), connect.CodeUnauthenticated)
			requireCode(t, call(true), connect.CodeFailedPrecondition)
		})
	}
}

// resourceServerRequest is a console request, signed in or carrying no
// console account at all.
func resourceServerRequest[T any](msg *T, signedIn bool) *connect.Request[T] {
	if signedIn {
		return secretsCall(msg)
	}
	return connect.NewRequest(msg)
}

func TestResourceServerRPCs_OperatorSurfaceOff(t *testing.T) {
	ctx := context.Background()
	h := NewIdentityHandler(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, testConfig())
	for _, call := range []func() error{
		func() error {
			_, err := h.AdminRegisterResourceServer(ctx, withAdminSecret(&identitypb.AdminRegisterResourceServerRequest{ProjectId: "p"}, consoleTestSecret))
			return err
		},
		func() error {
			_, err := h.AdminListResourceServers(ctx, withAdminSecret(&identitypb.AdminListResourceServersRequest{ProjectId: "p"}, consoleTestSecret))
			return err
		},
		func() error {
			_, err := h.AdminDeleteResourceServer(ctx, withAdminSecret(&identitypb.AdminDeleteResourceServerRequest{ProjectId: "p"}, consoleTestSecret))
			return err
		},
		func() error {
			_, err := h.AdminRotateResourceServerSecret(ctx, withAdminSecret(&identitypb.AdminRotateResourceServerSecretRequest{ProjectId: "p"}, consoleTestSecret))
			return err
		},
	} {
		requireCode(t, call(), connect.CodeUnimplemented)
	}
}
