package app

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/repo/memory"
	"github.com/elloloop/identity/internal/service"
)

const recordsProject = "acme"

// memResourceServerStore is an in-memory service.ResourceServerStore whose
// import records its step the way a control plane does, in the same step.
type memResourceServerStore struct {
	mu    sync.Mutex
	steps *stepRecorder
	recs  map[string]*service.ResourceServerRecord
	fail  error
}

func newMemResourceServerStore(steps *stepRecorder) *memResourceServerStore {
	return &memResourceServerStore{steps: steps, recs: map[string]*service.ResourceServerRecord{}}
}

func (s *memResourceServerStore) ResourceServer(_ context.Context, projectID, id string) (*service.ResourceServerRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recs[projectID+"/"+id], nil
}

func (s *memResourceServerStore) ResourceServerFor(_ context.Context, projectID, resource string) (*service.ResourceServerRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rec := range s.recs {
		if rec.ProjectID == projectID && rec.Resource == resource {
			return rec, nil
		}
	}
	return nil, nil
}

func (s *memResourceServerStore) CreateResourceServer(_ context.Context, rec *service.ResourceServerRecord, _ int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recs[rec.ProjectID+"/"+rec.ID] = rec
	return nil
}

func (s *memResourceServerStore) ListResourceServers(_ context.Context, projectID string) ([]*service.ResourceServerRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*service.ResourceServerRecord
	for _, rec := range s.recs {
		if rec.ProjectID == projectID {
			out = append(out, rec)
		}
	}
	return out, nil
}

func (s *memResourceServerStore) DeleteResourceServer(_ context.Context, projectID, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, had := s.recs[projectID+"/"+id]
	delete(s.recs, projectID+"/"+id)
	return had, nil
}

func (s *memResourceServerStore) SetResourceServerSecret(context.Context, string, string, []byte, int64) (bool, error) {
	return false, nil
}

func (s *memResourceServerStore) ImportResourceServers(ctx context.Context, step string, recs []*service.ResourceServerRecord, doneAtMs int64) (bool, error) {
	if s.fail != nil {
		return false, s.fail
	}
	if _, done, _ := s.steps.UpgradeStepDoneAt(ctx, step); done {
		return false, nil
	}
	for _, rec := range recs {
		_ = s.CreateResourceServer(ctx, rec, 0)
	}
	return true, s.steps.MarkUpgradeStepDone(ctx, step, doneAtMs)
}

func controlPlaneResourceServerDeps(store *memResourceServerStore, steps *stepRecorder) Deps {
	return Deps{
		Config: &config.Config{
			DefaultProjectID: recordsProject, NonHumanIdentityDelegationEnabled: true,
			NonHumanIdentityDelegationResourceCredentialsJSON: resourceServerCredentialsJSON(recordsProject),
		},
		ResourceServers: store,
		UpgradeSteps:    steps,
		ActiveProjects:  activeProjectSet{recordsProject: true},
	}
}

// With a control plane the environment's resource servers are imported into
// their projects at the first boot, logged, and then served and managed from
// the store; a later boot imports nothing again.
func TestBuildResourceServers_WithAControlPlaneImportsTheEnvironmentOnce(t *testing.T) {
	steps := &stepRecorder{done: map[string]int64{}}
	store := newMemResourceServerStore(steps)
	deps := controlPlaneResourceServerDeps(store, steps)
	core, logs := observer.New(zapcore.InfoLevel)

	built, err := buildResourceServers(deps, nil, zap.New(core))
	require.NoError(t, err)
	require.NotNil(t, built.manager, "a control plane manages its projects' resource servers")
	rec, err := built.resolver.ResourceServer(context.Background(), recordsProject, "files")
	require.NoError(t, err)
	require.NotNil(t, rec, "the imported resource server is served from the store")
	assert.Equal(t, 1, logs.FilterMessage("resource_servers_import_done").Len())

	again, err := buildResourceServers(deps, nil, zap.New(core))
	require.NoError(t, err)
	assert.NotNil(t, again.manager)
	assert.Equal(t, 1, logs.FilterMessage("resource_servers_import_done").Len(), "the import runs once")
}

// An import that cannot finish refuses the boot rather than serve without the
// resource servers the environment declared.
func TestBuildResourceServers_ImportFailureRefusesTheBoot(t *testing.T) {
	steps := &stepRecorder{done: map[string]int64{}}
	store := newMemResourceServerStore(steps)
	store.fail = errors.New("store down")
	_, err := buildResourceServers(controlPlaneResourceServerDeps(store, steps), nil, zap.NewNop())
	require.ErrorContains(t, err, "store down")

	deps := controlPlaneResourceServerDeps(newMemResourceServerStore(steps), steps)
	deps.ActiveProjects = activeProjectSet{}
	_, err = buildResourceServers(deps, nil, zap.NewNop())
	require.ErrorContains(t, err, "not an active project")
}

// wireProjectRecords returns the resource servers it built, and a failure to
// build them fails the wiring; without an operator or console service it
// only builds.
func TestWireProjectRecords(t *testing.T) {
	steps := &stepRecorder{done: map[string]int64{}}
	built, err := wireProjectRecords(controlPlaneResourceServerDeps(newMemResourceServerStore(steps), steps), projectRegistrations{}, nil, nil, nil, zap.NewNop())
	require.NoError(t, err)
	assert.NotNil(t, built.manager)

	failing := newMemResourceServerStore(&stepRecorder{done: map[string]int64{}})
	failing.fail = errors.New("store down")
	_, err = wireProjectRecords(controlPlaneResourceServerDeps(failing, failing.steps), projectRegistrations{}, nil, nil, nil, zap.NewNop())
	require.ErrorContains(t, err, "store down")
}

// memWebhookStore is an in-memory service.WebhookSubscriptionStore whose
// import records its step in the same call.
type memWebhookStore struct {
	mu    sync.Mutex
	steps *stepRecorder
	recs  []*service.WebhookSubscriptionRecord
}

func (s *memWebhookStore) CreateWebhookSubscription(_ context.Context, rec *service.WebhookSubscriptionRecord, _ int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recs = append(s.recs, rec)
	return nil
}

func (s *memWebhookStore) ListWebhookSubscriptions(_ context.Context, projectID string) ([]*service.WebhookSubscriptionRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*service.WebhookSubscriptionRecord
	for _, rec := range s.recs {
		if rec.ProjectID == projectID {
			out = append(out, rec)
		}
	}
	return out, nil
}

func (s *memWebhookStore) GetWebhookSubscription(context.Context, string, string) (*service.WebhookSubscriptionRecord, error) {
	return nil, nil
}

func (s *memWebhookStore) DeleteWebhookSubscription(context.Context, string, string) (bool, error) {
	return false, nil
}

func (s *memWebhookStore) SetWebhookSubscriptionSecret(context.Context, string, string, string, int64) (bool, error) {
	return false, nil
}

func (s *memWebhookStore) ImportWebhookSubscriptions(ctx context.Context, step string, recs []*service.WebhookSubscriptionRecord, doneAtMs int64) (bool, error) {
	if _, done, _ := s.steps.UpgradeStepDoneAt(ctx, step); done {
		return false, nil
	}
	s.mu.Lock()
	s.recs = append(s.recs, recs...)
	s.mu.Unlock()
	return true, s.steps.MarkUpgradeStepDone(ctx, step, doneAtMs)
}

func controlPlaneRegistrationDeps(subscriptions string) (Deps, *memWebhookStore) {
	steps := &stepRecorder{done: map[string]int64{}}
	webhooks := &memWebhookStore{steps: steps}
	cfg := &config.Config{DefaultProjectID: recordsProject, WebhookSubscriptions: subscriptions, SCIMEnabled: true}
	enableWebhooks(cfg)
	return Deps{
		Config:               cfg,
		ProjectSecretsKey:    make([]byte, 32),
		WebhookSubscriptions: webhooks,
		SCIMTokens:           newMemSCIMTokenStore(),
		UpgradeSteps:         steps,
		ActiveProjects:       activeProjectSet{recordsProject: true},
	}, webhooks
}

// With a control plane, the environment's webhook subscriptions are imported
// into their project once and logged, and the projects' subscriptions and
// SCIM tokens are then managed and read from the stores.
func TestBuildProjectRegistrations_WithAControlPlane(t *testing.T) {
	deps, webhooks := controlPlaneRegistrationDeps(`[{"url":"https://hooks.example.com/identity","secret":"0123456789abcdef0123456789abcdef","project_id":"` + recordsProject + `"}]`)
	core, logs := observer.New(zapcore.InfoLevel)

	regs, err := buildProjectRegistrations(deps, nil, zap.New(core))
	require.NoError(t, err)
	assert.NotNil(t, regs.webhooks, "a control plane manages each project's subscriptions")
	assert.NotNil(t, regs.scim, "and each project's SCIM token")
	assert.NotNil(t, regs.scimTokens)
	assert.NotNil(t, regs.subscriptions)
	assert.NotNil(t, regs.sender)
	assert.Len(t, webhooks.recs, 1, "the environment's subscription is the project's own now")
	assert.Equal(t, 1, logs.FilterMessage("webhook_subscriptions_import_done").Len())

	_, err = buildProjectRegistrations(deps, nil, zap.New(core))
	require.NoError(t, err)
	assert.Len(t, webhooks.recs, 1, "a later boot imports nothing again")
}

// A subscription naming a project the control plane does not hold refuses
// the boot.
func TestBuildProjectRegistrations_ImportOfAnUnknownProjectRefusesTheBoot(t *testing.T) {
	deps, _ := controlPlaneRegistrationDeps(`[{"url":"https://hooks.example.com/identity","secret":"0123456789abcdef0123456789abcdef","project_id":"globex"}]`)
	_, err := buildProjectRegistrations(deps, nil, zap.NewNop())
	require.Error(t, err)
}

// The auth service's dispatch options register their metrics in the given
// registry; one that already holds them refuses, and the boot with it.
func TestWithAuthDispatch(t *testing.T) {
	registry := prometheus.NewRegistry()
	cfg := newTestConfig()
	cfg.ManagedAccountsEnabled = true
	deps := Deps{Config: cfg, MetricsRegistry: registry}
	auth := wiringAuth(t, memory.New())

	got, err := withAuthDispatch(auth, deps)
	require.NoError(t, err)
	require.NotNil(t, got)

	_, err = withAuthDispatch(wiringAuth(t, memory.New()), deps)
	require.Error(t, err, "the async email metrics are already registered")

	deps.SynchronousEmailSend = true
	_, err = withAuthDispatch(wiringAuth(t, memory.New()), deps)
	require.Error(t, err, "the managed-help metrics are already registered")

	cfg.ManagedAccountsEnabled = false
	got, err = withAuthDispatch(wiringAuth(t, memory.New()), deps)
	require.NoError(t, err, "a synchronous server without managed accounts registers nothing")
	require.NotNil(t, got)
}

// A boot that cannot read the outbound guard, or the webhook subscriptions of
// a server with no control plane, is refused; so is a SCIM token the
// environment gives a project other than the default one, on a server that
// serves only that project.
func TestBuildProjectRegistrations_RefusesAnUnreadableEnvironment(t *testing.T) {
	guard := &config.Config{DefaultProjectID: recordsProject, OutboundAllowCIDRs: "not-a-cidr"}
	enableWebhooks(guard)
	_, err := buildProjectRegistrations(Deps{Config: guard}, nil, zap.NewNop())
	require.Error(t, err, "an outbound guard that does not parse")

	subscriptions := &config.Config{DefaultProjectID: recordsProject, WebhookSubscriptions: "not json"}
	enableWebhooks(subscriptions)
	_, err = buildProjectRegistrations(Deps{Config: subscriptions}, nil, zap.NewNop())
	require.Error(t, err, "subscriptions that do not parse")

	scim := &config.Config{
		DefaultProjectID: recordsProject, SCIMEnabled: true,
		SCIMBearerToken: "0123456789abcdef0123456789abcdef", SCIMProjectID: "globex",
	}
	_, err = buildProjectRegistrations(Deps{Config: scim}, nil, zap.NewNop())
	require.ErrorContains(t, err, "is not the default project")
}
