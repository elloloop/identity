package connect

import (
	"context"
	"errors"
	"sort"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/events"
)

// registrationsEndpoint is a webhook endpoint the handler tests register.
const registrationsEndpoint = "https://hooks.example.com/identity"

// registrationsStore is an in-memory store of the projects' webhook
// subscriptions and SCIM token digests, scoped by project as the Postgres one
// is, holding only the projects it knows.
type registrationsStore struct {
	mu       sync.Mutex
	projects map[string]bool
	subs     map[string]map[string]*service.WebhookSubscriptionRecord
	tokens   map[string][]byte
}

func newRegistrationsStore(projects ...string) *registrationsStore {
	s := &registrationsStore{projects: map[string]bool{}, subs: map[string]map[string]*service.WebhookSubscriptionRecord{}, tokens: map[string][]byte{}}
	for _, p := range projects {
		s.projects[p] = true
	}
	return s
}

func (s *registrationsStore) CreateWebhookSubscription(_ context.Context, rec *service.WebhookSubscriptionRecord, limit int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.projects[rec.ProjectID] {
		return service.ErrNotFound
	}
	if len(s.subs[rec.ProjectID]) >= limit {
		return service.ErrWebhookSubscriptionLimit
	}
	if s.subs[rec.ProjectID] == nil {
		s.subs[rec.ProjectID] = map[string]*service.WebhookSubscriptionRecord{}
	}
	c := *rec
	s.subs[rec.ProjectID][rec.ID] = &c
	return nil
}

func (s *registrationsStore) ListWebhookSubscriptions(_ context.Context, projectID string) ([]*service.WebhookSubscriptionRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []*service.WebhookSubscriptionRecord{}
	for _, rec := range s.subs[projectID] {
		c := *rec
		out = append(out, &c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *registrationsStore) GetWebhookSubscription(_ context.Context, projectID, id string) (*service.WebhookSubscriptionRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.subs[projectID][id]
	if rec == nil {
		return nil, nil
	}
	c := *rec
	return &c, nil
}

func (s *registrationsStore) DeleteWebhookSubscription(_ context.Context, projectID, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, had := s.subs[projectID][id]
	delete(s.subs[projectID], id)
	return had, nil
}

func (s *registrationsStore) SetWebhookSubscriptionSecret(_ context.Context, projectID, id, secretEnc string, setAtMs int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.subs[projectID][id]
	if rec == nil {
		return false, nil
	}
	rec.SecretEnc, rec.SecretSetAtMs = secretEnc, setAtMs
	return true, nil
}

func (s *registrationsStore) ImportWebhookSubscriptions(context.Context, string, []*service.WebhookSubscriptionRecord, int64) (bool, error) {
	return false, errors.New("not used by the handler tests")
}

func (s *registrationsStore) SCIMTokenDigest(_ context.Context, projectID string) ([]byte, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tokens[projectID] == nil {
		return nil, 0, nil
	}
	return s.tokens[projectID], 1, nil
}

func (s *registrationsStore) SetSCIMToken(_ context.Context, projectID string, digest []byte, _ int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.projects[projectID] {
		return service.ErrNotFound
	}
	s.tokens[projectID] = digest
	return nil
}

func (s *registrationsStore) DeleteSCIMToken(_ context.Context, projectID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, had := s.tokens[projectID]
	delete(s.tokens, projectID)
	return had, nil
}

func (s *registrationsStore) ImportSCIMToken(context.Context, string, string, []byte, int64) (bool, error) {
	return false, errors.New("not used by the handler tests")
}

func (s *registrationsStore) count(projectID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.subs[projectID])
}

// hostsAllowing is an outbound guard that lets the server reach every host
// but the one it names.
type hostsAllowing struct{ refused string }

func (h hostsAllowing) CheckHost(_ context.Context, host string) error {
	if host == h.refused {
		return errors.New("blocked")
	}
	return nil
}

// refusedHost is the host the tests' guard refuses.
const refusedHost = "internal.example.com"

// newRegistrationsConsole is the console of newSecretsConsole with the
// projects' webhook subscriptions and SCIM token wired to the operator's and
// the console's calls.
func newRegistrationsConsole(ctx context.Context, t *testing.T, secondFactor bool) (*consoleHandlerFixture, *registrationsStore) {
	t.Helper()
	f := newSecretsConsole(ctx, t, secondFactor)
	store := newRegistrationsStore(usersTestProject, consoleTestProject)
	webhooks := service.NewProjectWebhooks(store, service.NewProjectSecretVault(handlerSecretsKey()), hostsAllowing{refused: refusedHost}, nil, zap.NewNop())
	scim := service.NewProjectSCIM(store, nil)
	f.h.controlAdmin.WithProjectRegistrations(webhooks, scim, f.store)
	f.h.console.WithProjectRegistrations(webhooks, scim)
	return f, store
}

// The operator registers, lists, re-keys and deletes a project's webhook
// subscriptions, and issues, reads and revokes its SCIM token, each secret
// returned only by the call that makes it.
func TestProjectRegistrationRPCs_OperatorManagesAProjectsRegistrations(t *testing.T) {
	ctx := context.Background()
	f, store := newRegistrationsConsole(ctx, t, true)

	created, err := f.h.AdminCreateWebhookSubscription(ctx, withAdminSecret(&identitypb.AdminCreateWebhookSubscriptionRequest{
		ProjectId: usersTestProject, Url: registrationsEndpoint, EventTypes: []string{string(events.EventUserDeleted)},
	}, consoleTestSecret))
	require.NoError(t, err)
	sub := created.Msg.GetSubscription()
	require.NotEmpty(t, sub.GetSubscriptionId())
	assert.Equal(t, registrationsEndpoint, sub.GetUrl())
	assert.Equal(t, []string{string(events.EventUserDeleted)}, sub.GetEventTypes())
	require.NotEmpty(t, created.Msg.GetSigningSecret())

	listed, err := f.h.AdminListWebhookSubscriptions(ctx, withAdminSecret(&identitypb.AdminListWebhookSubscriptionsRequest{ProjectId: usersTestProject}, consoleTestSecret))
	require.NoError(t, err)
	require.Len(t, listed.Msg.GetSubscriptions(), 1)
	assert.NotContains(t, listed.Msg.String(), created.Msg.GetSigningSecret(), "a list never carries a secret")

	rotated, err := f.h.AdminRotateWebhookSubscriptionSecret(ctx, withAdminSecret(&identitypb.AdminRotateWebhookSubscriptionSecretRequest{
		ProjectId: usersTestProject, SubscriptionId: sub.GetSubscriptionId(),
	}, consoleTestSecret))
	require.NoError(t, err)
	assert.NotEqual(t, created.Msg.GetSigningSecret(), rotated.Msg.GetSigningSecret())
	assert.Equal(t, sub.GetSubscriptionId(), rotated.Msg.GetSubscription().GetSubscriptionId())

	_, err = f.h.AdminDeleteWebhookSubscription(ctx, withAdminSecret(&identitypb.AdminDeleteWebhookSubscriptionRequest{
		ProjectId: usersTestProject, SubscriptionId: sub.GetSubscriptionId(),
	}, consoleTestSecret))
	require.NoError(t, err)
	assert.Zero(t, store.count(usersTestProject))

	issued, err := f.h.AdminRotateProjectSCIMToken(ctx, withAdminSecret(&identitypb.AdminRotateProjectSCIMTokenRequest{ProjectId: usersTestProject}, consoleTestSecret))
	require.NoError(t, err)
	require.NotEmpty(t, issued.Msg.GetToken())
	assert.True(t, issued.Msg.GetStatus().GetSet())
	status, err := f.h.AdminGetProjectSCIMToken(ctx, withAdminSecret(&identitypb.AdminGetProjectSCIMTokenRequest{ProjectId: usersTestProject}, consoleTestSecret))
	require.NoError(t, err)
	assert.True(t, status.Msg.GetStatus().GetSet())
	assert.NotZero(t, status.Msg.GetStatus().GetSetAtMs())
	assert.NotContains(t, status.Msg.String(), issued.Msg.GetToken())
	_, err = f.h.AdminRevokeProjectSCIMToken(ctx, withAdminSecret(&identitypb.AdminRevokeProjectSCIMTokenRequest{ProjectId: usersTestProject}, consoleTestSecret))
	require.NoError(t, err)
	status, err = f.h.AdminGetProjectSCIMToken(ctx, withAdminSecret(&identitypb.AdminGetProjectSCIMTokenRequest{ProjectId: usersTestProject}, consoleTestSecret))
	require.NoError(t, err)
	assert.False(t, status.Msg.GetStatus().GetSet())
}

// The operator's calls are refused without the admin secret, answer that a
// project or a subscription of another project is not found, refuse an
// endpoint the guard would not reach, and are off where the server does not
// serve them.
func TestProjectRegistrationRPCs_OperatorRefusals(t *testing.T) {
	ctx := context.Background()
	f, store := newRegistrationsConsole(ctx, t, true)

	_, err := f.h.AdminCreateWebhookSubscription(ctx, withAdminSecret(&identitypb.AdminCreateWebhookSubscriptionRequest{
		ProjectId: usersTestProject, Url: registrationsEndpoint,
	}, "wrong-secret"))
	requireCode(t, err, connect.CodePermissionDenied)
	_, err = f.h.AdminGetProjectSCIMToken(ctx, withAdminSecret(&identitypb.AdminGetProjectSCIMTokenRequest{ProjectId: usersTestProject}, "wrong-secret"))
	requireCode(t, err, connect.CodePermissionDenied)

	_, err = f.h.AdminListWebhookSubscriptions(ctx, withAdminSecret(&identitypb.AdminListWebhookSubscriptionsRequest{ProjectId: "project-unknown"}, consoleTestSecret))
	requireCode(t, err, connect.CodeNotFound)
	_, err = f.h.AdminRotateProjectSCIMToken(ctx, withAdminSecret(&identitypb.AdminRotateProjectSCIMTokenRequest{ProjectId: "project-unknown"}, consoleTestSecret))
	requireCode(t, err, connect.CodeNotFound)

	_, err = f.h.AdminCreateWebhookSubscription(ctx, withAdminSecret(&identitypb.AdminCreateWebhookSubscriptionRequest{
		ProjectId: usersTestProject, Url: "https://" + refusedHost + "/hook",
	}, consoleTestSecret))
	requireCode(t, err, connect.CodeInvalidArgument)
	assert.Zero(t, store.count(usersTestProject))

	created, err := f.h.AdminCreateWebhookSubscription(ctx, withAdminSecret(&identitypb.AdminCreateWebhookSubscriptionRequest{
		ProjectId: usersTestProject, Url: registrationsEndpoint,
	}, consoleTestSecret))
	require.NoError(t, err)
	id := created.Msg.GetSubscription().GetSubscriptionId()
	_, err = f.h.AdminRotateWebhookSubscriptionSecret(ctx, withAdminSecret(&identitypb.AdminRotateWebhookSubscriptionSecretRequest{
		ProjectId: consoleTestProject, SubscriptionId: id,
	}, consoleTestSecret))
	requireCode(t, err, connect.CodeNotFound)
	_, err = f.h.AdminDeleteWebhookSubscription(ctx, withAdminSecret(&identitypb.AdminDeleteWebhookSubscriptionRequest{
		ProjectId: consoleTestProject, SubscriptionId: id,
	}, consoleTestSecret))
	requireCode(t, err, connect.CodeNotFound)
	assert.Equal(t, 1, store.count(usersTestProject), "another project's call changes nothing")
	_, err = f.h.AdminRevokeProjectSCIMToken(ctx, withAdminSecret(&identitypb.AdminRevokeProjectSCIMTokenRequest{ProjectId: usersTestProject}, consoleTestSecret))
	requireCode(t, err, connect.CodeNotFound)

	unwired := newSecretsConsole(ctx, t, true)
	_, err = unwired.h.AdminListWebhookSubscriptions(ctx, withAdminSecret(&identitypb.AdminListWebhookSubscriptionsRequest{ProjectId: usersTestProject}, consoleTestSecret))
	requireCode(t, err, connect.CodeFailedPrecondition)
	_, err = unwired.h.AdminGetProjectSCIMToken(ctx, withAdminSecret(&identitypb.AdminGetProjectSCIMTokenRequest{ProjectId: usersTestProject}, consoleTestSecret))
	requireCode(t, err, connect.CodeFailedPrecondition)
}

func TestProjectRegistrationRPCs_OperatorSurfaceOff(t *testing.T) {
	ctx := context.Background()
	h := NewIdentityHandler(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, testConfig())
	for _, call := range map[string]func() error{
		"create": func() error {
			_, err := h.AdminCreateWebhookSubscription(ctx, withAdminSecret(&identitypb.AdminCreateWebhookSubscriptionRequest{ProjectId: "p"}, consoleTestSecret))
			return err
		},
		"list": func() error {
			_, err := h.AdminListWebhookSubscriptions(ctx, withAdminSecret(&identitypb.AdminListWebhookSubscriptionsRequest{ProjectId: "p"}, consoleTestSecret))
			return err
		},
		"delete": func() error {
			_, err := h.AdminDeleteWebhookSubscription(ctx, withAdminSecret(&identitypb.AdminDeleteWebhookSubscriptionRequest{ProjectId: "p"}, consoleTestSecret))
			return err
		},
		"rotate": func() error {
			_, err := h.AdminRotateWebhookSubscriptionSecret(ctx, withAdminSecret(&identitypb.AdminRotateWebhookSubscriptionSecretRequest{ProjectId: "p"}, consoleTestSecret))
			return err
		},
		"scim rotate": func() error {
			_, err := h.AdminRotateProjectSCIMToken(ctx, withAdminSecret(&identitypb.AdminRotateProjectSCIMTokenRequest{ProjectId: "p"}, consoleTestSecret))
			return err
		},
		"scim revoke": func() error {
			_, err := h.AdminRevokeProjectSCIMToken(ctx, withAdminSecret(&identitypb.AdminRevokeProjectSCIMTokenRequest{ProjectId: "p"}, consoleTestSecret))
			return err
		},
		"scim get": func() error {
			_, err := h.AdminGetProjectSCIMToken(ctx, withAdminSecret(&identitypb.AdminGetProjectSCIMTokenRequest{ProjectId: "p"}, consoleTestSecret))
			return err
		},
	} {
		requireCode(t, call(), connect.CodeUnimplemented)
	}
}

// A project's owner registers, lists, re-keys and deletes its webhook
// subscriptions and issues, reads and revokes its SCIM token from the
// console, each secret returned only by the call that makes it.
func TestProjectRegistrationRPCs_ConsoleManagesItsProjectsRegistrations(t *testing.T) {
	ctx := consoleContext()
	f, store := newRegistrationsConsole(ctx, t, true)

	created, err := f.h.CreateProjectWebhookSubscription(ctx, secretsCall(&identitypb.CreateProjectWebhookSubscriptionRequest{
		ProjectId: usersTestProject, Url: registrationsEndpoint,
	}))
	require.NoError(t, err)
	id := created.Msg.GetSubscription().GetSubscriptionId()
	require.NotEmpty(t, id)
	require.NotEmpty(t, created.Msg.GetSigningSecret())

	listed, err := f.h.ListProjectWebhookSubscriptions(ctx, secretsCall(&identitypb.ListProjectWebhookSubscriptionsRequest{ProjectId: usersTestProject}))
	require.NoError(t, err)
	require.Len(t, listed.Msg.GetSubscriptions(), 1)
	assert.Empty(t, listed.Msg.GetSubscriptions()[0].GetEventTypes(), "no filter delivers every type")

	rotated, err := f.h.RotateProjectWebhookSubscriptionSecret(ctx, secretsCall(&identitypb.RotateProjectWebhookSubscriptionSecretRequest{
		ProjectId: usersTestProject, SubscriptionId: id,
	}))
	require.NoError(t, err)
	assert.NotEqual(t, created.Msg.GetSigningSecret(), rotated.Msg.GetSigningSecret())

	_, err = f.h.DeleteProjectWebhookSubscription(ctx, secretsCall(&identitypb.DeleteProjectWebhookSubscriptionRequest{
		ProjectId: usersTestProject, SubscriptionId: id,
	}))
	require.NoError(t, err)
	assert.Zero(t, store.count(usersTestProject))

	issued, err := f.h.RotateProjectSCIMToken(ctx, secretsCall(&identitypb.RotateProjectSCIMTokenRequest{ProjectId: usersTestProject}))
	require.NoError(t, err)
	require.NotEmpty(t, issued.Msg.GetToken())
	status, err := f.h.GetProjectSCIMToken(ctx, secretsCall(&identitypb.GetProjectSCIMTokenRequest{ProjectId: usersTestProject}))
	require.NoError(t, err)
	assert.True(t, status.Msg.GetStatus().GetSet())
	assert.NotContains(t, status.Msg.String(), issued.Msg.GetToken())
	_, err = f.h.RevokeProjectSCIMToken(ctx, secretsCall(&identitypb.RevokeProjectSCIMTokenRequest{ProjectId: usersTestProject}))
	require.NoError(t, err)
	assert.Empty(t, store.tokens)
}

// The console's calls are refused without a session, for a project the
// caller is not a member of, for a change without a second factor or that
// the operator keeps from owners, for an endpoint the guard would not reach,
// and past the limit; and they are off without the console.
func TestProjectRegistrationRPCs_ConsoleRefusals(t *testing.T) {
	ctx := consoleContext()

	t.Run("no session", func(t *testing.T) {
		f, _ := newRegistrationsConsole(ctx, t, true)
		_, err := f.h.CreateProjectWebhookSubscription(ctx, connect.NewRequest(&identitypb.CreateProjectWebhookSubscriptionRequest{ProjectId: usersTestProject, Url: registrationsEndpoint}))
		requireCode(t, err, connect.CodeUnauthenticated)
		_, err = f.h.ListProjectWebhookSubscriptions(ctx, connect.NewRequest(&identitypb.ListProjectWebhookSubscriptionsRequest{ProjectId: usersTestProject}))
		requireCode(t, err, connect.CodeUnauthenticated)
		_, err = f.h.DeleteProjectWebhookSubscription(ctx, connect.NewRequest(&identitypb.DeleteProjectWebhookSubscriptionRequest{ProjectId: usersTestProject}))
		requireCode(t, err, connect.CodeUnauthenticated)
		_, err = f.h.RotateProjectWebhookSubscriptionSecret(ctx, connect.NewRequest(&identitypb.RotateProjectWebhookSubscriptionSecretRequest{ProjectId: usersTestProject}))
		requireCode(t, err, connect.CodeUnauthenticated)
		_, err = f.h.RotateProjectSCIMToken(ctx, connect.NewRequest(&identitypb.RotateProjectSCIMTokenRequest{ProjectId: usersTestProject}))
		requireCode(t, err, connect.CodeUnauthenticated)
		_, err = f.h.RevokeProjectSCIMToken(ctx, connect.NewRequest(&identitypb.RevokeProjectSCIMTokenRequest{ProjectId: usersTestProject}))
		requireCode(t, err, connect.CodeUnauthenticated)
		_, err = f.h.GetProjectSCIMToken(ctx, connect.NewRequest(&identitypb.GetProjectSCIMTokenRequest{ProjectId: usersTestProject}))
		requireCode(t, err, connect.CodeUnauthenticated)
	})
	t.Run("a project the caller is not a member of", func(t *testing.T) {
		f, store := newRegistrationsConsole(ctx, t, true)
		_, err := f.h.CreateProjectWebhookSubscription(ctx, secretsCall(&identitypb.CreateProjectWebhookSubscriptionRequest{ProjectId: "project-not-mine", Url: registrationsEndpoint}))
		requireCode(t, err, connect.CodePermissionDenied)
		_, err = f.h.GetProjectSCIMToken(ctx, secretsCall(&identitypb.GetProjectSCIMTokenRequest{ProjectId: "project-not-mine"}))
		requireCode(t, err, connect.CodePermissionDenied)
		assert.Zero(t, store.count("project-not-mine"))
	})
	t.Run("no second factor", func(t *testing.T) {
		f, store := newRegistrationsConsole(ctx, t, false)
		_, err := f.h.CreateProjectWebhookSubscription(ctx, secretsCall(&identitypb.CreateProjectWebhookSubscriptionRequest{ProjectId: usersTestProject, Url: registrationsEndpoint}))
		requireCode(t, err, connect.CodeFailedPrecondition)
		_, err = f.h.RotateProjectSCIMToken(ctx, secretsCall(&identitypb.RotateProjectSCIMTokenRequest{ProjectId: usersTestProject}))
		requireCode(t, err, connect.CodeFailedPrecondition)
		_, err = f.h.ListProjectWebhookSubscriptions(ctx, secretsCall(&identitypb.ListProjectWebhookSubscriptionsRequest{ProjectId: usersTestProject}))
		require.NoError(t, err, "a read needs no second factor")
		assert.Zero(t, store.count(usersTestProject))
	})
	t.Run("an integration the operator keeps", func(t *testing.T) {
		f, store := newRegistrationsConsole(ctx, t, true)
		f.store.config[consoleTestProject] = `{"console": {"owner_editable_settings": ["phone"], "owner_integrations": []}}`
		_, err := f.h.CreateProjectWebhookSubscription(ctx, secretsCall(&identitypb.CreateProjectWebhookSubscriptionRequest{ProjectId: usersTestProject, Url: registrationsEndpoint}))
		requireCode(t, err, connect.CodeFailedPrecondition)
		_, err = f.h.RevokeProjectSCIMToken(ctx, secretsCall(&identitypb.RevokeProjectSCIMTokenRequest{ProjectId: usersTestProject}))
		requireCode(t, err, connect.CodeFailedPrecondition)
		assert.Zero(t, store.count(usersTestProject))
	})
	t.Run("an endpoint the guard would not reach", func(t *testing.T) {
		f, store := newRegistrationsConsole(ctx, t, true)
		_, err := f.h.CreateProjectWebhookSubscription(ctx, secretsCall(&identitypb.CreateProjectWebhookSubscriptionRequest{ProjectId: usersTestProject, Url: "https://" + refusedHost + "/hook"}))
		requireCode(t, err, connect.CodeInvalidArgument)
		assert.Zero(t, store.count(usersTestProject))
	})
	t.Run("past the limit", func(t *testing.T) {
		f, store := newRegistrationsConsole(ctx, t, true)
		for range service.MaxWebhookSubscriptionsPerProject {
			_, err := f.h.CreateProjectWebhookSubscription(ctx, secretsCall(&identitypb.CreateProjectWebhookSubscriptionRequest{ProjectId: usersTestProject, Url: registrationsEndpoint}))
			require.NoError(t, err)
		}
		_, err := f.h.CreateProjectWebhookSubscription(ctx, secretsCall(&identitypb.CreateProjectWebhookSubscriptionRequest{ProjectId: usersTestProject, Url: registrationsEndpoint}))
		requireCode(t, err, connect.CodeResourceExhausted)
		assert.Equal(t, service.MaxWebhookSubscriptionsPerProject, store.count(usersTestProject))
	})
	t.Run("a subscription that is gone", func(t *testing.T) {
		f, _ := newRegistrationsConsole(ctx, t, true)
		_, err := f.h.RotateProjectWebhookSubscriptionSecret(ctx, secretsCall(&identitypb.RotateProjectWebhookSubscriptionSecretRequest{ProjectId: usersTestProject, SubscriptionId: "whs_gone"}))
		requireCode(t, err, connect.CodeNotFound)
		_, err = f.h.DeleteProjectWebhookSubscription(ctx, secretsCall(&identitypb.DeleteProjectWebhookSubscriptionRequest{ProjectId: usersTestProject, SubscriptionId: "whs_gone"}))
		requireCode(t, err, connect.CodeNotFound)
	})
	t.Run("no console", func(t *testing.T) {
		h := NewIdentityHandler(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, testConfig())
		_, err := h.CreateProjectWebhookSubscription(ctx, secretsCall(&identitypb.CreateProjectWebhookSubscriptionRequest{ProjectId: usersTestProject}))
		requireCode(t, err, connect.CodeUnimplemented)
		_, err = h.GetProjectSCIMToken(ctx, secretsCall(&identitypb.GetProjectSCIMTokenRequest{ProjectId: usersTestProject}))
		requireCode(t, err, connect.CodeUnimplemented)
	})
}
