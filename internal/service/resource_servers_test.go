package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/config"
)

const (
	rsProjectA      = "proj"
	rsProjectB      = "proj-b"
	rsResource      = "https://files.example.test"
	rsOtherResource = "urn:example:reports"
	rsImportAtMs    = 1_700_000_000_000
)

// fakeResourceServerStore is an in-memory ResourceServerStore whose import
// is atomic and records its step, scoped by project as the Postgres one is.
type fakeResourceServerStore struct {
	mu       sync.Mutex
	rows     map[string]map[string]*ResourceServerRecord
	steps    map[string]int64
	projects map[string]bool
}

func newFakeResourceServerStore(projects ...string) *fakeResourceServerStore {
	s := &fakeResourceServerStore{rows: map[string]map[string]*ResourceServerRecord{}, steps: map[string]int64{}, projects: map[string]bool{}}
	for _, p := range projects {
		s.projects[p] = true
	}
	return s
}

func cloneResourceServer(rec *ResourceServerRecord) *ResourceServerRecord {
	c := *rec
	c.SecretSHA256 = slices.Clone(rec.SecretSHA256)
	return &c
}

func (s *fakeResourceServerStore) insert(rec *ResourceServerRecord) error {
	if !s.projects[rec.ProjectID] {
		return ErrNotFound
	}
	for _, held := range s.rows[rec.ProjectID] {
		if held.Resource == rec.Resource {
			return ErrResourceServerResourceTaken
		}
	}
	if s.rows[rec.ProjectID] == nil {
		s.rows[rec.ProjectID] = map[string]*ResourceServerRecord{}
	}
	s.rows[rec.ProjectID][rec.ID] = cloneResourceServer(rec)
	return nil
}

func (s *fakeResourceServerStore) CreateResourceServer(_ context.Context, rec *ResourceServerRecord, limit int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.rows[rec.ProjectID]) >= limit {
		return ErrResourceServerLimit
	}
	return s.insert(rec)
}

func (s *fakeResourceServerStore) ListResourceServers(_ context.Context, projectID string) ([]*ResourceServerRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []*ResourceServerRecord{}
	for _, rec := range s.rows[projectID] {
		out = append(out, cloneResourceServer(rec))
	}
	slices.SortFunc(out, func(a, b *ResourceServerRecord) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

func (s *fakeResourceServerStore) ResourceServer(_ context.Context, projectID, id string) (*ResourceServerRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec := s.rows[projectID][id]; rec != nil {
		return cloneResourceServer(rec), nil
	}
	return nil, nil
}

func (s *fakeResourceServerStore) ResourceServerFor(_ context.Context, projectID, resource string) (*ResourceServerRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rec := range s.rows[projectID] {
		if rec.Resource == resource {
			return cloneResourceServer(rec), nil
		}
	}
	return nil, nil
}

func (s *fakeResourceServerStore) DeleteResourceServer(_ context.Context, projectID, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, had := s.rows[projectID][id]
	delete(s.rows[projectID], id)
	return had, nil
}

func (s *fakeResourceServerStore) SetResourceServerSecret(_ context.Context, projectID, id string, digest []byte, at int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.rows[projectID][id]
	if rec == nil {
		return false, nil
	}
	rec.SecretSHA256, rec.SecretSetAtMs = slices.Clone(digest), at
	return true, nil
}

func (s *fakeResourceServerStore) ImportResourceServers(_ context.Context, step string, recs []*ResourceServerRecord, doneAtMs int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, done := s.steps[step]; done {
		return false, nil
	}
	saved := map[string]map[string]*ResourceServerRecord{}
	for p, rows := range s.rows {
		saved[p] = map[string]*ResourceServerRecord{}
		for id, rec := range rows {
			saved[p][id] = rec
		}
	}
	for _, rec := range recs {
		if err := s.insert(rec); err != nil {
			s.rows = saved
			return false, err
		}
	}
	s.steps[step] = doneAtMs
	return true, nil
}

func (s *fakeResourceServerStore) UpgradeStepDoneAt(_ context.Context, name string) (int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	at, ok := s.steps[name]
	return at, ok, nil
}

func (s *fakeResourceServerStore) MarkUpgradeStepDone(_ context.Context, name string, at int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.steps[name] = at
	return nil
}

func (s *fakeResourceServerStore) ActiveProjectByID(_ context.Context, id string) (*AdminProject, error) {
	if !s.projects[id] {
		return nil, nil
	}
	return &AdminProject{ID: id}, nil
}

func (s *fakeResourceServerStore) count(projectID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.rows[projectID])
}

// delegationOver is a delegated OAuth service reading resource servers from
// resources, enough to authenticate a resource server and to ask whether a
// resource is registered.
func delegationOver(resources ResourceServers) *NonHumanIdentityDelegationService {
	return &NonHumanIdentityDelegationService{
		auth:      &AuthService{cfg: &config.Config{DefaultProjectID: rsProjectA}},
		resources: resources,
		logger:    zap.NewNop(),
	}
}

func rsInProject(projectID string) context.Context {
	return WithProjectScope(context.Background(), &ProjectScope{ProjectID: projectID})
}

// A secret is returned once, kept only as its digest, and authenticates the
// resource server in its own project and nowhere else.
func TestResourceServers_SecretIsShownOnceAndOnlyAuthenticatesInItsProject(t *testing.T) {
	store := newFakeResourceServerStore(rsProjectA, rsProjectB)
	m := NewProjectResourceServers(store, nil)
	rs, secret, err := m.Register(context.Background(), rsProjectA, rsResource)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(secret, resourceServerSecretPrefix))
	require.True(t, strings.HasPrefix(rs.ID, resourceServerIDPrefix))
	stored, err := store.ResourceServer(context.Background(), rsProjectA, rs.ID)
	require.NoError(t, err)
	assert.Equal(t, resourceServerSecretDigest(secret), stored.SecretSHA256)
	assert.NotContains(t, string(stored.SecretSHA256), secret)

	svc := delegationOver(store)
	resource, err := svc.AuthenticateResource(rsInProject(rsProjectA), rs.ID, secret)
	require.NoError(t, err)
	assert.Equal(t, rsResource, resource)
	_, err = svc.AuthenticateResource(rsInProject(rsProjectB), rs.ID, secret)
	require.ErrorIs(t, err, ErrUnauthenticated, "project A's credential does not authenticate in project B")
	_, err = svc.AuthenticateResource(rsInProject(rsProjectA), rs.ID, secret+"x")
	require.ErrorIs(t, err, ErrUnauthenticated)
	_, err = svc.AuthenticateResource(rsInProject(rsProjectA), "rs_unknown", secret)
	require.ErrorIs(t, err, ErrUnauthenticated)

	assert.True(t, svc.resourceConfigured(rsInProject(rsProjectA), rsResource))
	assert.False(t, svc.resourceConfigured(rsInProject(rsProjectB), rsResource), "project A's resource is not project B's")

	listed, err := m.List(context.Background(), rsProjectB)
	require.NoError(t, err)
	assert.Empty(t, listed)
}

func TestResourceServers_RotateEndsTheOldSecretAndDeleteEndsTheCredential(t *testing.T) {
	store := newFakeResourceServerStore(rsProjectA, rsProjectB)
	m := NewProjectResourceServers(store, nil)
	rs, old, err := m.Register(context.Background(), rsProjectA, rsResource)
	require.NoError(t, err)
	_, _, err = m.RotateSecret(context.Background(), rsProjectB, rs.ID)
	require.ErrorIs(t, err, ErrNotFound, "another project cannot rotate it")
	require.ErrorIs(t, m.Delete(context.Background(), rsProjectB, rs.ID), ErrNotFound, "nor delete it")

	_, fresh, err := m.RotateSecret(context.Background(), rsProjectA, rs.ID)
	require.NoError(t, err)
	svc := delegationOver(store)
	_, err = svc.AuthenticateResource(rsInProject(rsProjectA), rs.ID, old)
	require.ErrorIs(t, err, ErrUnauthenticated)
	_, err = svc.AuthenticateResource(rsInProject(rsProjectA), rs.ID, fresh)
	require.NoError(t, err)

	require.NoError(t, m.Delete(context.Background(), rsProjectA, rs.ID))
	_, err = svc.AuthenticateResource(rsInProject(rsProjectA), rs.ID, fresh)
	require.ErrorIs(t, err, ErrUnauthenticated)
	assert.False(t, svc.resourceConfigured(rsInProject(rsProjectA), rsResource))
}

func TestResourceServers_RegistrationRefusals(t *testing.T) {
	store := newFakeResourceServerStore(rsProjectA, rsProjectB)
	m := NewProjectResourceServers(store, nil)
	for _, bad := range []string{
		"", "http://files.example.test", "https://files.example.test/#x", "https://user@files.example.test", "files",
		"https://files.example.test/" + strings.Repeat("a", config.MaxNonHumanIdentityDelegationResourceBytes),
		"https://files.example.test/a\x00b", "https://files.example.test/a\u202eb", "urn:example:a b", "urn:example:a\u00a0b",
	} {
		_, _, err := m.Register(context.Background(), rsProjectA, bad)
		require.ErrorIs(t, err, ErrInvalidArgument, "%q", bad)
	}
	assert.Zero(t, store.count(rsProjectA), "a refused resource is not stored")
	atCap, _, err := m.Register(context.Background(), rsProjectA, "https://files.example.test/"+strings.Repeat("a", config.MaxNonHumanIdentityDelegationResourceBytes-len("https://files.example.test/")))
	require.NoError(t, err, "a resource of exactly the cap is taken")
	require.NoError(t, m.Delete(context.Background(), rsProjectA, atCap.ID))
	_, _, err = m.Register(context.Background(), rsProjectA, rsResource)
	require.NoError(t, err)
	_, _, err = m.Register(context.Background(), rsProjectA, rsResource)
	require.ErrorIs(t, err, ErrResourceServerResourceTaken, "a resource is registered once per project")
	_, _, err = m.Register(context.Background(), rsProjectB, rsResource)
	require.NoError(t, err, "another project may register the same resource")

	for i := store.count(rsProjectA); i < MaxResourceServersPerProject; i++ {
		_, _, err = m.Register(context.Background(), rsProjectA, "urn:example:r"+strconv.Itoa(i))
		require.NoError(t, err)
	}
	_, _, err = m.Register(context.Background(), rsProjectA, rsOtherResource)
	require.ErrorIs(t, err, ErrResourceServerLimit)
	_, _, err = m.Register(context.Background(), "proj-missing", rsOtherResource)
	require.ErrorIs(t, err, ErrNotFound)
}

func envCredential(projectID, id, resource, secret string) config.NonHumanIdentityDelegationResourceCredential {
	sum := sha256.Sum256([]byte(secret))
	return config.NonHumanIdentityDelegationResourceCredential{ID: id, ProjectID: projectID, Resource: resource, SecretSHA256: hex.EncodeToString(sum[:])}
}

func newResourceServerImport(store *fakeResourceServerStore, logger *zap.Logger) ResourceServerImport {
	return ResourceServerImport{Store: store, Steps: store, Projects: store, Logger: logger, Now: func() time.Time { return time.UnixMilli(rsImportAtMs) }}
}

// The import moves each credential into the project it names, keeping its
// id and digest, so a resource server keeps authenticating with the secret
// it holds; it runs once, and a value changed afterwards is never read.
func TestResourceServerImport_KeepsCredentialsAndRunsOnce(t *testing.T) {
	store := newFakeResourceServerStore(rsProjectA, rsProjectB)
	core, logs := observer.New(zapcore.InfoLevel)
	im := newResourceServerImport(store, zap.New(core))
	declared := []config.NonHumanIdentityDelegationResourceCredential{
		envCredential(rsProjectA, "files", rsResource, "secret-a"),
		envCredential(rsProjectB, "files", rsResource, "secret-b"),
	}
	n, err := im.Run(context.Background(), declaring(declared...))
	require.NoError(t, err)
	assert.Equal(t, 2, n)

	svc := delegationOver(store)
	_, err = svc.AuthenticateResource(rsInProject(rsProjectA), "files", "secret-a")
	require.NoError(t, err)
	_, err = svc.AuthenticateResource(rsInProject(rsProjectB), "files", "secret-a")
	require.ErrorIs(t, err, ErrUnauthenticated, "project A's secret is not project B's, though the ids are the same")
	_, err = svc.AuthenticateResource(rsInProject(rsProjectB), "files", "secret-b")
	require.NoError(t, err)

	changed := []config.NonHumanIdentityDelegationResourceCredential{envCredential(rsProjectA, "files", rsResource, "secret-new")}
	n, err = im.Run(context.Background(), declaring(changed...))
	require.NoError(t, err)
	assert.Zero(t, n)
	_, err = svc.AuthenticateResource(rsInProject(rsProjectA), "files", "secret-new")
	require.ErrorIs(t, err, ErrUnauthenticated, "a value changed after the import is never read")
	assert.Equal(t, 1, logs.FilterMessage("resource_servers_environment_ignored").Len())

	// Once imported, the variable is not even parsed: a value that no longer
	// parses, or declares what the import would refuse, warns and boots.
	for _, stale := range []string{"not json", `[{"id":"x","project_id":"proj-gone","resource":"http://bad","secret_sha256":"zz"}]`} {
		n, err = im.Run(context.Background(), &config.Config{NonHumanIdentityDelegationResourceCredentialsJSON: stale})
		require.NoError(t, err, "a stale value after the import never stops the server")
		assert.Zero(t, n)
	}
	assert.Equal(t, 3, logs.FilterMessage("resource_servers_environment_ignored").Len())
}

// Before the import has run, a value that does not parse refuses the boot,
// naming the variable, and records nothing.
func TestResourceServerImport_RefusesAValueThatDoesNotParse(t *testing.T) {
	store := newFakeResourceServerStore(rsProjectA)
	_, err := newResourceServerImport(store, zap.NewNop()).Run(context.Background(), &config.Config{NonHumanIdentityDelegationResourceCredentialsJSON: "not json"})
	require.ErrorContains(t, err, config.EnvNonHumanIdentityDelegationResourceCredentialsJson)
	_, done, _ := store.UpgradeStepDoneAt(context.Background(), resourceServerImportStep)
	assert.False(t, done)
}

// declaring is a server configuration whose environment declares
// credentials.
func declaring(credentials ...config.NonHumanIdentityDelegationResourceCredential) *config.Config {
	raw, err := json.Marshal(credentials)
	if err != nil {
		panic(err)
	}
	return &config.Config{NonHumanIdentityDelegationResourceCredentialsJSON: string(raw)}
}

// An entry the import cannot place refuses the boot with a message naming
// it, and nothing is imported or recorded.
func TestResourceServerImport_RefusesWhatItCannotPlace(t *testing.T) {
	many := make([]config.NonHumanIdentityDelegationResourceCredential, 0, MaxResourceServersPerProject+1)
	for i := range MaxResourceServersPerProject + 1 {
		many = append(many, envCredential(rsProjectA, "id"+strconv.Itoa(i), "urn:example:r"+strconv.Itoa(i), "s"))
	}
	for name, tc := range map[string]struct {
		declared []config.NonHumanIdentityDelegationResourceCredential
		want     string
	}{
		"inactive project": {[]config.NonHumanIdentityDelegationResourceCredential{
			envCredential(rsProjectA, "files", rsResource, "s"), envCredential("proj-gone", "x", rsResource, "s"),
		}, `names project "proj-gone"`},
		"resource twice in a project": {[]config.NonHumanIdentityDelegationResourceCredential{
			envCredential(rsProjectA, "files", rsResource, "s"), envCredential(rsProjectA, "other", rsResource, "s"),
		}, "a second time"},
		"over the limit": {many, "at most 64"},
	} {
		t.Run(name, func(t *testing.T) {
			store := newFakeResourceServerStore(rsProjectA, rsProjectB)
			_, err := newResourceServerImport(store, zap.NewNop()).Run(context.Background(), declaring(tc.declared...))
			require.ErrorContains(t, err, tc.want)
			require.ErrorContains(t, err, config.EnvNonHumanIdentityDelegationResourceCredentialsJson)
			assert.Zero(t, store.count(rsProjectA))
			_, done, _ := store.UpgradeStepDoneAt(context.Background(), resourceServerImportStep)
			assert.False(t, done, "a refused import records nothing")
		})
	}
}

// Without a control plane the environment is the default project's
// resource servers and no other project's.
func TestSingleProjectResourceServers(t *testing.T) {
	_, err := NewSingleProjectResourceServers(rsProjectA, []config.NonHumanIdentityDelegationResourceCredential{envCredential(rsProjectB, "files", rsResource, "s")})
	require.ErrorContains(t, err, "no control plane")
	_, err = NewSingleProjectResourceServers(rsProjectA, []config.NonHumanIdentityDelegationResourceCredential{
		envCredential(rsProjectA, "files", rsResource, "s"), envCredential(rsProjectA, "other", rsResource, "s"),
	})
	require.ErrorContains(t, err, "a second time")

	resources, err := NewSingleProjectResourceServers(rsProjectA, []config.NonHumanIdentityDelegationResourceCredential{envCredential(rsProjectA, "files", rsResource, "secret")})
	require.NoError(t, err)
	svc := delegationOver(resources)
	_, err = svc.AuthenticateResource(rsInProject(rsProjectA), "files", "secret")
	require.NoError(t, err)
	_, err = svc.AuthenticateResource(rsInProject(rsProjectB), "files", "secret")
	require.ErrorIs(t, err, ErrUnauthenticated)
	assert.False(t, svc.resourceConfigured(rsInProject(rsProjectB), rsResource))

	none, err := NewSingleProjectResourceServers(rsProjectA, nil)
	require.NoError(t, err)
	assert.False(t, delegationOver(none).resourceConfigured(rsInProject(rsProjectA), rsResource), "no resource server, no delegated resource")
}

// resourceServersOperator is the operator surface over projects "proj" and
// "proj-b" with their resource servers wired.
func resourceServersOperator(t *testing.T) (*tenantOperatorFixture, *fakeResourceServerStore) {
	t.Helper()
	f := newTenantOperatorFixture(t, testAdminSecret)
	store := newFakeResourceServerStore(rsProjectA, rsProjectB)
	f.svc.WithResourceServers(NewProjectResourceServers(store, f.svc.audit), oidcScopes{rsProjectA: {ID: rsProjectA}, rsProjectB: {ID: rsProjectB}})
	return f, store
}

// The operator's calls admit the admin secret, never a tenant_operator
// credential, run in the project they name, as the scope resolved it, and
// reach nothing of another project. Their audit events carry no secret.
func TestAdminResourceServers_Authority(t *testing.T) {
	f, store := resourceServersOperator(t)
	ctx := context.Background()
	admin := OperatorCall{Credentials: asAdmin(testAdminSecret), ProjectID: "  " + rsProjectA + " "}

	rs, secret, err := f.svc.AdminRegisterResourceServer(ctx, admin, rsResource)
	require.NoError(t, err)
	require.NotEmpty(t, secret)
	assert.Equal(t, 1, store.count(rsProjectA), "a padded project id reaches the project the scope resolved")
	for _, e := range f.records.entries {
		assert.Equal(t, rsProjectA, e.project, "%s lands in the project's own log", e.event)
		for _, v := range e.details {
			assert.NotContains(t, v, secret, "no secret in %s", e.event)
		}
	}

	tenantKey := OperatorCall{Credentials: asTenantOperator(f.key.RawKey), ProjectID: rsProjectA}
	_, _, err = f.svc.AdminRegisterResourceServer(ctx, tenantKey, rsOtherResource)
	require.ErrorIs(t, err, ErrPermissionDenied, "a tenant_operator key registers no resource server")
	_, err = f.svc.AdminListResourceServers(ctx, tenantKey)
	require.ErrorIs(t, err, ErrPermissionDenied)
	_, err = f.svc.AdminListResourceServers(ctx, OperatorCall{Credentials: asAdmin(testAdminSecret), ProjectID: "missing"})
	require.ErrorIs(t, err, ErrNotFound)

	other := OperatorCall{Credentials: asAdmin(testAdminSecret), ProjectID: rsProjectB}
	require.ErrorIs(t, f.svc.AdminDeleteResourceServer(ctx, other, rs.ID), ErrNotFound)
	_, _, err = f.svc.AdminRotateResourceServerSecret(ctx, other, rs.ID)
	require.ErrorIs(t, err, ErrNotFound)
	listed, err := f.svc.AdminListResourceServers(ctx, other)
	require.NoError(t, err)
	assert.Empty(t, listed)
	_, _, err = f.svc.AdminRotateResourceServerSecret(ctx, admin, rs.ID)
	require.NoError(t, err)
	require.NoError(t, f.svc.AdminDeleteResourceServer(ctx, admin, rs.ID))
}

func TestAdminResourceServers_UnwiredAreUnmanagedAfterTheAuthorityCheck(t *testing.T) {
	f := newTenantOperatorFixture(t, testAdminSecret)
	ctx := context.Background()
	_, err := f.svc.AdminListResourceServers(ctx, OperatorCall{Credentials: asAdmin(testAdminSecret), ProjectID: rsProjectA})
	require.ErrorIs(t, err, ErrResourceServersUnmanaged)
	_, err = f.svc.AdminListResourceServers(ctx, OperatorCall{Credentials: asAdmin("wrong"), ProjectID: rsProjectA})
	require.ErrorIs(t, err, ErrPermissionDenied)
}

// newResourceServersConsole is the console fixture holding the owner's live
// session, which proved a second factor, with resource servers wired.
func newResourceServersConsole(t *testing.T) (*consoleFixture, ConsoleCall, *fakeResourceServerStore) {
	t.Helper()
	nhi := newNonHumanIdentityConsoleFixture(t)
	nhi.openConsoleSession(true)
	f := nhi.consoleFixture
	store := newFakeResourceServerStore(testUsersProject, testOtherProject)
	f.svc.WithResourceServers(NewProjectResourceServers(store, nil))
	return f, ConsoleCall{CallerID: testConsoleOwner, SignIn: f.recentSignIn(), ProjectID: testUsersProject}, store
}

// A resource server's secret is a credential, held to what a project secret
// is: a change needs a recent sign-in in a live session of the caller's own
// that proved a second factor, and manage_resource_servers among the owners'
// non-human identity actions. A read needs none of these, and a project the
// caller is no member of is refused before anything else.
func TestConsoleResourceServers_Authority(t *testing.T) {
	ctx := consoleCtx()
	t.Run("an owner with a second factor", func(t *testing.T) {
		f, call, store := newResourceServersConsole(t)
		rs, secret, err := f.svc.RegisterProjectResourceServer(ctx, call, rsResource)
		require.NoError(t, err)
		require.NotEmpty(t, secret)
		_, _, err = f.svc.RotateProjectResourceServerSecret(ctx, call, rs.ID)
		require.NoError(t, err)
		require.NoError(t, f.svc.DeleteProjectResourceServer(ctx, call, rs.ID))
		assert.Zero(t, store.count(testOtherProject))
	})
	t.Run("no second factor", func(t *testing.T) {
		f, call, store := newResourceServersConsole(t)
		f.repos.of(testConsoleProject).sessions["node-session"].SecondFactor = false
		_, _, err := f.svc.RegisterProjectResourceServer(ctx, call, rsResource)
		require.ErrorIs(t, err, ErrProjectSecretSecondFactorRequired)
		_, err = f.svc.ListProjectResourceServers(ctx, call)
		require.NoError(t, err, "a read needs no second factor")
		assert.Zero(t, store.count(testUsersProject))
	})
	t.Run("the operator keeps it from owners", func(t *testing.T) {
		f, call, store := newResourceServersConsole(t)
		f.settings.config[testConsoleProject] = `{"access": {"mode": "invite"}, "console": {"owner_non_human_identity_actions": ["create"]}}`
		_, _, err := f.svc.RegisterProjectResourceServer(ctx, call, rsResource)
		require.ErrorIs(t, err, ErrOwnerNonHumanIdentityActionDisabled)
		_, err = f.svc.ListProjectResourceServers(ctx, call)
		require.NoError(t, err)
		assert.Zero(t, store.count(testUsersProject))
	})
	t.Run("another project", func(t *testing.T) {
		f, call, _ := newResourceServersConsole(t)
		f.svc.WithResourceServers(nil)
		foreign := call
		foreign.ProjectID = testOtherProject
		_, err := f.svc.ListProjectResourceServers(ctx, foreign)
		require.ErrorIs(t, err, ErrPermissionDenied, "admission comes before the unmanaged answer")
		_, err = f.svc.ListProjectResourceServers(ctx, call)
		require.ErrorIs(t, err, ErrResourceServersUnmanaged)
	})
}

// Without the auth service no console session can be told to have a second
// factor, so a change is unimplemented, never let through, and a read still
// answers.
func TestConsoleResourceServers_ChangesWithoutTheAuthServiceAreUnimplemented(t *testing.T) {
	f, call, store := newResourceServersConsole(t)
	f.svc.nonHumanIdentities = nil
	_, _, err := f.svc.RegisterProjectResourceServer(consoleCtx(), call, rsResource)
	require.ErrorIs(t, err, ErrUnimplemented)
	_, err = f.svc.ListProjectResourceServers(consoleCtx(), call)
	require.NoError(t, err)
	assert.Zero(t, store.count(testUsersProject))
}

// The import logs the credential id of every resource server it brings
// back, so an operator who upgrades again after a rollback can see what
// returned.
func TestResourceServerImport_LogsTheIDsItBringsBack(t *testing.T) {
	store := newFakeResourceServerStore(rsProjectA)
	core, logs := observer.New(zapcore.InfoLevel)
	_, err := newResourceServerImport(store, zap.New(core)).Run(context.Background(), declaring(envCredential(rsProjectA, "files", rsResource, "s")))
	require.NoError(t, err)
	entries := logs.FilterMessage("resource_servers_imported").All()
	require.Len(t, entries, 1)
	assert.Equal(t, []any{"files"}, entries[0].ContextMap()["resource_server_ids"])
}

// manage_resource_servers is an owner's by default, as every non-human
// identity action but delete is.
func TestConsoleResourceServers_OwnersManageThemByDefault(t *testing.T) {
	assert.True(t, ProjectConsoleConfig{}.allowsNonHumanIdentityAction(NonHumanIdentityActionManageResourceServers))
	require.NoError(t, ProjectConsoleConfig{OwnerNonHumanIdentityActions: []string{NonHumanIdentityActionManageResourceServers}}.validate())
}
