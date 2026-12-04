package service

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
)

// registrationsOperator is the operator surface over projects "proj" and
// "proj-b", with their webhook subscriptions and SCIM tokens wired.
func registrationsOperator(t *testing.T) (*tenantOperatorFixture, *fakeWebhookStore, *memoryRegistrationTokens) {
	t.Helper()
	f := newTenantOperatorFixture(t, testAdminSecret)
	store := newFakeWebhookStore("proj", "proj-b")
	resolver := &staticResolver{}
	resolver.set("93.184.216.34")
	tokens := newMemoryRegistrationTokens()
	f.svc.WithProjectRegistrations(
		NewProjectWebhooks(store, testSecretVault(), guardFor(resolver), f.svc.audit, zap.NewNop()),
		NewProjectSCIM(tokens, f.svc.audit),
		oidcScopes{"proj": {ID: "proj"}, "proj-b": {ID: "proj-b"}},
	)
	return f, store, tokens
}

// memoryRegistrationTokens is an in-memory SCIMTokenStore whose import is
// atomic and records its step.
type memoryRegistrationTokens struct {
	digests  map[string][]byte
	steps    map[string]int64
	projects map[string]bool
}

func newMemoryRegistrationTokens(projects ...string) *memoryRegistrationTokens {
	m := &memoryRegistrationTokens{digests: map[string][]byte{}, steps: map[string]int64{}, projects: map[string]bool{}}
	for _, p := range projects {
		m.projects[p] = true
	}
	return m
}

func (m *memoryRegistrationTokens) SCIMTokenDigest(_ context.Context, projectID string) ([]byte, int64, error) {
	return m.digests[projectID], 1, nil
}

func (m *memoryRegistrationTokens) SetSCIMToken(_ context.Context, projectID string, digest []byte, _ int64) error {
	m.digests[projectID] = digest
	return nil
}

func (m *memoryRegistrationTokens) DeleteSCIMToken(_ context.Context, projectID string) (bool, error) {
	_, had := m.digests[projectID]
	delete(m.digests, projectID)
	return had, nil
}

func (m *memoryRegistrationTokens) ImportSCIMToken(_ context.Context, step, projectID string, digest []byte, doneAtMs int64) (bool, error) {
	if _, done := m.steps[step]; done {
		return false, nil
	}
	if digest != nil {
		m.digests[projectID] = digest
	}
	m.steps[step] = doneAtMs
	return true, nil
}

func (m *memoryRegistrationTokens) UpgradeStepDoneAt(_ context.Context, name string) (int64, bool, error) {
	at, ok := m.steps[name]
	return at, ok, nil
}

func (m *memoryRegistrationTokens) MarkUpgradeStepDone(_ context.Context, name string, at int64) error {
	m.steps[name] = at
	return nil
}

func (m *memoryRegistrationTokens) ActiveProjectByID(_ context.Context, id string) (*AdminProject, error) {
	if !m.projects[id] {
		return nil, nil
	}
	return &AdminProject{ID: id}, nil
}

// The operator's calls on a project's webhooks and SCIM token admit the
// admin secret, never a tenant_operator credential, run in the project they
// name, and reach nothing of another project.
func TestAdminRegistrations_Authority(t *testing.T) {
	f, store, _ := registrationsOperator(t)
	ctx := context.Background()
	admin := OperatorCall{Credentials: asAdmin(testAdminSecret), ProjectID: "proj"}

	sub, secret, err := f.svc.AdminCreateWebhookSubscription(ctx, admin, webhookEndpoint, nil)
	require.NoError(t, err)
	require.NotEmpty(t, secret)
	token, status, err := f.svc.AdminRotateProjectSCIMToken(ctx, admin)
	require.NoError(t, err)
	require.NotEmpty(t, token)
	require.True(t, status.Set)
	for _, e := range f.records.entries {
		assert.Equal(t, "proj", e.project, "%s lands in the project's own log", e.event)
		assert.NotContains(t, e.details, "secret", "no secret in %s", e.event)
	}

	tenantKey := OperatorCall{Credentials: asTenantOperator(f.key.RawKey), ProjectID: "proj"}
	_, _, err = f.svc.AdminCreateWebhookSubscription(ctx, tenantKey, webhookEndpoint, nil)
	require.ErrorIs(t, err, ErrPermissionDenied, "a tenant_operator key registers no webhook")
	_, err = f.svc.AdminListWebhookSubscriptions(ctx, tenantKey)
	require.ErrorIs(t, err, ErrPermissionDenied)
	_, _, err = f.svc.AdminRotateProjectSCIMToken(ctx, tenantKey)
	require.ErrorIs(t, err, ErrPermissionDenied, "a tenant_operator key issues no SCIM token")
	_, err = f.svc.AdminGetProjectSCIMToken(ctx, tenantKey)
	require.ErrorIs(t, err, ErrPermissionDenied)

	wrong := OperatorCall{Credentials: asAdmin("wrong"), ProjectID: "proj"}
	_, err = f.svc.AdminListWebhookSubscriptions(ctx, wrong)
	require.ErrorIs(t, err, ErrPermissionDenied)
	_, err = f.svc.AdminListWebhookSubscriptions(ctx, OperatorCall{Credentials: asAdmin(testAdminSecret), ProjectID: "missing"})
	require.ErrorIs(t, err, ErrNotFound)

	other := OperatorCall{Credentials: asAdmin(testAdminSecret), ProjectID: "proj-b"}
	require.ErrorIs(t, f.svc.AdminDeleteWebhookSubscription(ctx, other, sub.ID), ErrNotFound, "another project's id is not found")
	_, _, err = f.svc.AdminRotateWebhookSubscriptionSecret(ctx, other, sub.ID)
	require.ErrorIs(t, err, ErrNotFound)
	listed, err := f.svc.AdminListWebhookSubscriptions(ctx, other)
	require.NoError(t, err)
	assert.Empty(t, listed)
	status, err = f.svc.AdminGetProjectSCIMToken(ctx, other)
	require.NoError(t, err)
	assert.False(t, status.Set, "one project's token is not another's")
	require.ErrorIs(t, f.svc.AdminRevokeProjectSCIMToken(ctx, other), ErrNotFound)
	assert.Equal(t, 1, store.count("proj"))

	require.NoError(t, f.svc.AdminDeleteWebhookSubscription(ctx, admin, sub.ID))
	require.NoError(t, f.svc.AdminRevokeProjectSCIMToken(ctx, admin))
}

// Without the auth service no console session can be told to have a second
// factor, so every console change is unimplemented, never let through, and
// a read still answers.
func TestConsoleRegistrations_ChangesWithoutTheAuthServiceAreUnimplemented(t *testing.T) {
	f, call := newRegistrationsConsole(t)
	store, tokens := wireRegistrations(f)
	f.svc.nonHumanIdentities = nil
	ctx := consoleCtx()
	_, _, err := f.svc.CreateProjectWebhookSubscription(ctx, call, webhookEndpoint, nil)
	require.ErrorIs(t, err, ErrUnimplemented)
	_, _, err = f.svc.RotateProjectSCIMToken(ctx, call)
	require.ErrorIs(t, err, ErrUnimplemented)
	require.ErrorIs(t, f.svc.RevokeProjectSCIMToken(ctx, call), ErrUnimplemented)
	_, err = f.svc.SetProjectSecret(ctx, call, ProjectSecretWhatsAppAccessToken, "token")
	require.ErrorIs(t, err, ErrUnimplemented)
	_, err = f.svc.ListProjectWebhookSubscriptions(ctx, call)
	require.NoError(t, err, "a read needs no session check")
	assert.Zero(t, store.count(testUsersProject))
	assert.Empty(t, tokens.digests)
}

// A call acts on the project its admission resolved, not the id as the
// request spelled it: a padded id reaches the project it names, and nothing
// is stored or looked up under the padded spelling.
func TestRegistrations_ActOnTheProjectTheAdmissionResolved(t *testing.T) {
	ctx := context.Background()
	f, store, tokens := registrationsOperator(t)
	padded := OperatorCall{Credentials: asAdmin(testAdminSecret), ProjectID: "  proj "}
	_, _, err := f.svc.AdminCreateWebhookSubscription(ctx, padded, webhookEndpoint, nil)
	require.NoError(t, err)
	assert.Equal(t, 1, store.count("proj"))
	assert.Zero(t, store.count("  proj "))
	_, _, err = f.svc.AdminRotateProjectSCIMToken(ctx, padded)
	require.NoError(t, err)
	assert.Contains(t, tokens.digests, "proj")
	assert.NotContains(t, tokens.digests, "  proj ")
	listed, err := f.svc.AdminListWebhookSubscriptions(ctx, padded)
	require.NoError(t, err)
	assert.Len(t, listed, 1)

	c, call := newRegistrationsConsole(t)
	consoleStore, consoleTokens := wireRegistrations(c)
	call.ProjectID = " " + testUsersProject + " "
	_, _, err = c.svc.CreateProjectWebhookSubscription(consoleCtx(), call, webhookEndpoint, nil)
	if err == nil {
		assert.Equal(t, 1, consoleStore.count(testUsersProject))
	}
	_, _, _ = c.svc.RotateProjectSCIMToken(consoleCtx(), call)
	assert.Zero(t, consoleStore.count(call.ProjectID), "nothing is stored under the padded spelling")
	assert.NotContains(t, consoleTokens.digests, call.ProjectID)
}

func TestAdminRegistrations_UnwiredAreDisabled(t *testing.T) {
	f := newTenantOperatorFixture(t, testAdminSecret)
	ctx := context.Background()
	call := OperatorCall{Credentials: asAdmin(testAdminSecret), ProjectID: "proj"}
	_, err := f.svc.AdminListWebhookSubscriptions(ctx, call)
	require.ErrorIs(t, err, ErrWebhooksDisabled)
	_, err = f.svc.AdminGetProjectSCIMToken(ctx, call)
	require.ErrorIs(t, err, ErrSCIMDisabled)
	_, err = f.svc.AdminGetProjectSCIMToken(ctx, OperatorCall{Credentials: asAdmin("wrong"), ProjectID: "proj"})
	require.ErrorIs(t, err, ErrPermissionDenied, "authority is checked before the surface is reported off")
}

// newRegistrationsConsole is the console fixture holding the owner's live
// session, which proved a second factor.
func newRegistrationsConsole(t *testing.T) (*consoleFixture, ConsoleCall) {
	t.Helper()
	nhi := newNonHumanIdentityConsoleFixture(t)
	nhi.openConsoleSession(true)
	f := nhi.consoleFixture
	return f, ConsoleCall{CallerID: testConsoleOwner, SignIn: f.recentSignIn(), ProjectID: testUsersProject}
}

func wireRegistrations(f *consoleFixture) (*fakeWebhookStore, *memoryRegistrationTokens) {
	store := newFakeWebhookStore(testUsersProject, testOtherProject)
	resolver := &staticResolver{}
	resolver.set("93.184.216.34")
	tokens := newMemoryRegistrationTokens()
	f.svc.WithProjectRegistrations(NewProjectWebhooks(store, testSecretVault(), guardFor(resolver), nil, zap.NewNop()), NewProjectSCIM(tokens, nil))
	return store, tokens
}

// The console's calls admit an owner or admin of the project, and a change
// needs a recent sign-in.
func TestConsoleRegistrations_AdmitOnlyARecentMember(t *testing.T) {
	f, call := newRegistrationsConsole(t)
	ctx := consoleCtx()

	_, _, err := f.svc.CreateProjectWebhookSubscription(ctx, call, webhookEndpoint, nil)
	require.ErrorIs(t, err, ErrWebhooksDisabled, "unwired, the calls are off")
	_, _, err = f.svc.RotateProjectSCIMToken(ctx, call)
	require.ErrorIs(t, err, ErrSCIMDisabled)

	store, _ := wireRegistrations(f)

	sub, _, err := f.svc.CreateProjectWebhookSubscription(ctx, call, webhookEndpoint, nil)
	require.NoError(t, err)
	_, _, err = f.svc.RotateProjectSCIMToken(ctx, call)
	require.NoError(t, err)

	stale := call
	stale.SignIn.AuthTimeSec = f.now.Add(-24 * time.Hour).Unix()
	_, _, err = f.svc.CreateProjectWebhookSubscription(ctx, stale, webhookEndpoint, nil)
	require.ErrorIs(t, err, ErrConsoleReauthenticationRequired)
	_, _, err = f.svc.RotateProjectWebhookSubscriptionSecret(ctx, stale, sub.ID)
	require.ErrorIs(t, err, ErrConsoleReauthenticationRequired)
	require.ErrorIs(t, f.svc.DeleteProjectWebhookSubscription(ctx, stale, sub.ID), ErrConsoleReauthenticationRequired)
	_, _, err = f.svc.RotateProjectSCIMToken(ctx, stale)
	require.ErrorIs(t, err, ErrConsoleReauthenticationRequired)
	require.ErrorIs(t, f.svc.RevokeProjectSCIMToken(ctx, stale), ErrConsoleReauthenticationRequired)
	_, err = f.svc.ListProjectWebhookSubscriptions(ctx, stale)
	require.NoError(t, err, "a read needs no recent sign-in")
	_, err = f.svc.GetProjectSCIMToken(ctx, stale)
	require.NoError(t, err)

	foreign := call
	foreign.ProjectID = testOtherProject
	_, err = f.svc.ListProjectWebhookSubscriptions(ctx, foreign)
	require.ErrorIs(t, err, ErrPermissionDenied, "a project the account is no member of")
	_, _, err = f.svc.RotateProjectSCIMToken(ctx, foreign)
	require.ErrorIs(t, err, ErrPermissionDenied)
	require.ErrorIs(t, f.svc.DeleteProjectWebhookSubscription(ctx, foreign, sub.ID), ErrPermissionDenied)

	anonymous := call
	anonymous.CallerID = ""
	_, err = f.svc.GetProjectSCIMToken(ctx, anonymous)
	require.ErrorIs(t, err, ErrUnauthenticated)
	assert.Equal(t, 1, store.count(testUsersProject))
	assert.Zero(t, store.count(testOtherProject))
}

// A signing secret and a SCIM token are credentials, held to what a project
// secret is: a change needs a live session of the caller's own that proved a
// second factor. A read needs neither.
func TestConsoleRegistrations_AChangeNeedsALiveSessionWithASecondFactor(t *testing.T) {
	sessionOf := func(f *consoleFixture) *SessionRecord {
		return f.repos.of(testConsoleProject).sessions["node-session"]
	}
	changes := func(f *consoleFixture, call ConsoleCall) []error {
		_, _, createErr := f.svc.CreateProjectWebhookSubscription(consoleCtx(), call, webhookEndpoint, nil)
		_, _, rotateErr := f.svc.RotateProjectSCIMToken(consoleCtx(), call)
		return []error{createErr, rotateErr}
	}
	cases := []struct {
		name  string
		alter func(f *consoleFixture, call *ConsoleCall)
		want  error
	}{
		{"no second factor", func(f *consoleFixture, _ *ConsoleCall) { sessionOf(f).SecondFactor = false }, ErrProjectSecretSecondFactorRequired},
		{"a revoked session", func(f *consoleFixture, _ *ConsoleCall) { sessionOf(f).RevokedAtMs = 1 }, ErrConsoleReauthenticationRequired},
		{"a call that names no session", func(_ *consoleFixture, call *ConsoleCall) { call.SignIn.SessionID = "" }, ErrConsoleReauthenticationRequired},
		{"another account's session", func(f *consoleFixture, _ *ConsoleCall) { sessionOf(f).UserID = "user-someone-else" }, ErrConsoleReauthenticationRequired},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, call := newRegistrationsConsole(t)
			store, tokens := wireRegistrations(f)
			tc.alter(f, &call)
			for _, err := range changes(f, call) {
				require.ErrorIs(t, err, tc.want)
			}
			assert.Zero(t, store.count(testUsersProject))
			assert.Empty(t, tokens.digests)
			_, err := f.svc.ListProjectWebhookSubscriptions(consoleCtx(), call)
			require.NoError(t, err, "a read needs no second factor")
		})
	}
	t.Run("a session with a second factor", func(t *testing.T) {
		f, call := newRegistrationsConsole(t)
		wireRegistrations(f)
		for _, err := range changes(f, call) {
			require.NoError(t, err)
		}
	})
}

// The operator keeps an integration from owners with
// console.owner_integrations: a change to one it leaves out is refused and
// writes nothing, a read is not, and the other integration is unaffected.
func TestConsoleRegistrations_TheOperatorDecidesWhichIntegrationsOwnersChange(t *testing.T) {
	f, call := newRegistrationsConsole(t)
	store, tokens := wireRegistrations(f)
	f.settings.config[testConsoleProject] = `{"access": {"mode": "invite"}, "console": {"owner_integrations": ["scim"]}}`
	ctx := consoleCtx()

	_, _, err := f.svc.CreateProjectWebhookSubscription(ctx, call, webhookEndpoint, nil)
	require.ErrorIs(t, err, ErrOwnerIntegrationDisabled)
	_, err = f.svc.ListProjectWebhookSubscriptions(ctx, call)
	require.NoError(t, err, "reading needs no permission to change")
	_, _, err = f.svc.RotateProjectSCIMToken(ctx, call)
	require.NoError(t, err, "scim is still the owners'")
	assert.Zero(t, store.count(testUsersProject))

	f.settings.config[testConsoleProject] = `{"access": {"mode": "invite"}, "console": {"owner_integrations": []}}`
	_, _, err = f.svc.RotateProjectSCIMToken(ctx, call)
	require.ErrorIs(t, err, ErrOwnerIntegrationDisabled)
	require.ErrorIs(t, f.svc.RevokeProjectSCIMToken(ctx, call), ErrOwnerIntegrationDisabled)
	assert.Len(t, tokens.digests, 1, "the token issued while allowed stays")

	require.NoError(t, ProjectConsoleConfig{OwnerIntegrations: []string{OwnerIntegrationWebhooks}}.validate())
	require.ErrorIs(t, ProjectConsoleConfig{OwnerIntegrations: []string{"slack"}}.validate(), ErrInvalidArgument)
}

// Whether the server serves an integration is told only to a caller
// admitted to the project: anyone else gets the refusal they would get on
// a server that serves it.
func TestConsoleRegistrations_AdmissionComesBeforeTheDisabledAnswer(t *testing.T) {
	f, call := newRegistrationsConsole(t)
	ctx := consoleCtx()
	foreign := call
	foreign.ProjectID = testOtherProject
	_, err := f.svc.ListProjectWebhookSubscriptions(ctx, foreign)
	require.ErrorIs(t, err, ErrPermissionDenied)
	_, err = f.svc.GetProjectSCIMToken(ctx, foreign)
	require.ErrorIs(t, err, ErrPermissionDenied)
	anonymous := call
	anonymous.CallerID = ""
	_, _, err = f.svc.RotateProjectSCIMToken(ctx, anonymous)
	require.ErrorIs(t, err, ErrUnauthenticated)

	_, err = f.svc.ListProjectWebhookSubscriptions(ctx, call)
	require.ErrorIs(t, err, ErrWebhooksDisabled)
	_, err = f.svc.GetProjectSCIMToken(ctx, call)
	require.ErrorIs(t, err, ErrSCIMDisabled)
}

func TestProjectSCIM_RotateRevokeAndStatus(t *testing.T) {
	tokens := newMemoryRegistrationTokens()
	scim := NewProjectSCIM(tokens, nil)
	ctx := context.Background()
	first, _, err := scim.Rotate(ctx, "proj")
	require.NoError(t, err)
	second, _, err := scim.Rotate(ctx, "proj")
	require.NoError(t, err)
	assert.NotEqual(t, first, second)
	digest, err := NewStoredSCIMTokens(tokens).ProjectSCIMTokenDigest(ctx, "proj")
	require.NoError(t, err)
	assert.True(t, SCIMTokenMatches(digest, second))
	assert.False(t, SCIMTokenMatches(digest, first), "rotation ends the old token")
	assert.NotContains(t, string(digest), second, "only a digest is stored")
	require.NoError(t, scim.Revoke(ctx, "proj"))
	require.ErrorIs(t, scim.Revoke(ctx, "proj"), ErrNotFound)
	status, err := scim.Status(ctx, "proj")
	require.NoError(t, err)
	assert.False(t, status.Set)
}

const importedSCIMToken = "scim-token-from-the-environment-0123456789"

func newSCIMImport(tokens *memoryRegistrationTokens, logger *zap.Logger, rec *recordingAuditWriter) SCIMTokenImport {
	var auditLog *audit.Logger
	if rec != nil {
		auditLog = audit.NewLogger(rec, "test-project", zap.NewNop())
	}
	return SCIMTokenImport{Store: tokens, Steps: tokens, Projects: tokens, Audit: auditLog, Logger: logger, Now: time.Now}
}

// The environment's token goes to the project it names, as a digest the
// identity provider's token still matches, so nothing rotates.
func TestSCIMImport_IntoTheProjectItNames(t *testing.T) {
	tokens := newMemoryRegistrationTokens("proj", "proj-b")
	rec := newRecordingAuditWriter()
	imported, err := newSCIMImport(tokens, zap.NewNop(), rec).Run(context.Background(), &config.Config{SCIMBearerToken: importedSCIMToken, SCIMProjectID: "proj-b"})
	require.NoError(t, err)
	assert.True(t, imported)
	digest, err := NewStoredSCIMTokens(tokens).ProjectSCIMTokenDigest(context.Background(), "proj-b")
	require.NoError(t, err)
	assert.True(t, SCIMTokenMatches(digest, importedSCIMToken))
	other, err := NewStoredSCIMTokens(tokens).ProjectSCIMTokenDigest(context.Background(), "proj")
	require.NoError(t, err)
	assert.Nil(t, other, "never fanned out to another project")
	require.Equal(t, []string{string(audit.EventSCIMTokenImported)}, rec.events)
	assert.NotContains(t, rec.details[0], importedSCIMToken)
}

// A later boot imports nothing and warns while the variables are set: a
// changed token never serves, the imported one still does.
func TestSCIMImport_RunsOnceAndALaterValueNeverServes(t *testing.T) {
	tokens := newMemoryRegistrationTokens("proj")
	ctx := context.Background()
	_, err := newSCIMImport(tokens, zap.NewNop(), nil).Run(ctx, &config.Config{SCIMBearerToken: importedSCIMToken, SCIMProjectID: "proj"})
	require.NoError(t, err)

	core, logs := observer.New(zapcore.WarnLevel)
	const changed = "a-different-token-set-after-the-import-000"
	imported, err := newSCIMImport(tokens, zap.New(core), nil).Run(ctx, &config.Config{SCIMBearerToken: changed, SCIMProjectID: "proj"})
	require.NoError(t, err)
	assert.False(t, imported)
	assert.Len(t, logs.FilterMessage("scim_token_environment_ignored").All(), 1)
	digest, err := NewStoredSCIMTokens(tokens).ProjectSCIMTokenDigest(ctx, "proj")
	require.NoError(t, err)
	assert.True(t, SCIMTokenMatches(digest, importedSCIMToken))
	assert.False(t, SCIMTokenMatches(digest, changed))

	// Not even checked once imported: a pair that would be refused, a token
	// too short or a project id alone, warns and never stops the server.
	for _, stale := range []*config.Config{{SCIMBearerToken: "short", SCIMProjectID: "proj"}, {SCIMProjectID: "proj"}} {
		imported, err = newSCIMImport(tokens, zap.New(core), nil).Run(ctx, stale)
		require.NoError(t, err, "a stale value after the import never stops the server")
		assert.False(t, imported)
	}
	assert.Len(t, logs.FilterMessage("scim_token_environment_ignored").All(), 3)
}

// Before the import has run, a pair the import cannot use refuses the boot
// and records nothing.
func TestSCIMImport_RefusesAMalformedPairBeforeTheImport(t *testing.T) {
	ctx := context.Background()
	for _, bad := range []*config.Config{
		{SCIMBearerToken: "short", SCIMProjectID: "proj"},
		{SCIMProjectID: "proj"},
		{SCIMBearerToken: importedSCIMToken},
	} {
		tokens := newMemoryRegistrationTokens("proj")
		_, err := newSCIMImport(tokens, zap.NewNop(), nil).Run(ctx, bad)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), importedSCIMToken, "the refusal never repeats the token")
		_, done, _ := tokens.UpgradeStepDoneAt(ctx, scimImportStep)
		assert.False(t, done)
	}
}

// With no token in the environment the step is recorded alone, so a token
// set there later is never imported.
func TestSCIMImport_NothingToImportRecordsTheStep(t *testing.T) {
	tokens := newMemoryRegistrationTokens("proj")
	ctx := context.Background()
	imported, err := newSCIMImport(tokens, zap.NewNop(), nil).Run(ctx, &config.Config{})
	require.NoError(t, err)
	assert.False(t, imported)
	_, done, _ := tokens.UpgradeStepDoneAt(ctx, scimImportStep)
	assert.True(t, done)
	_, err = newSCIMImport(tokens, zap.NewNop(), nil).Run(ctx, &config.Config{SCIMBearerToken: importedSCIMToken, SCIMProjectID: "proj"})
	require.NoError(t, err)
	digest, _ := NewStoredSCIMTokens(tokens).ProjectSCIMTokenDigest(ctx, "proj")
	assert.Nil(t, digest)
}

// A token for a project that is not active refuses the boot, naming it.
func TestSCIMImport_RefusesAProjectThatIsNotActive(t *testing.T) {
	tokens := newMemoryRegistrationTokens("proj")
	_, err := newSCIMImport(tokens, zap.NewNop(), nil).Run(context.Background(), &config.Config{SCIMBearerToken: importedSCIMToken, SCIMProjectID: "proj-typo"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), `"proj-typo"`)
	assert.Contains(t, err.Error(), config.EnvScimProjectId)
	assert.NotContains(t, err.Error(), importedSCIMToken)
	_, done, _ := tokens.UpgradeStepDoneAt(context.Background(), scimImportStep)
	assert.False(t, done)
}

// Without a control plane the environment's token is the default project's
// and no other project's.
func TestSingleProjectSCIMToken(t *testing.T) {
	tokens := NewSingleProjectSCIMToken(&config.Config{DefaultProjectID: "proj", SCIMBearerToken: importedSCIMToken, SCIMProjectID: "proj"})
	digest, err := tokens.ProjectSCIMTokenDigest(context.Background(), "proj")
	require.NoError(t, err)
	assert.True(t, SCIMTokenMatches(digest, importedSCIMToken))
	other, err := tokens.ProjectSCIMTokenDigest(context.Background(), "proj-b")
	require.NoError(t, err)
	assert.Nil(t, other)
	assert.False(t, SCIMTokenMatches(nil, ""), "no digest matches nothing, the empty token included")
}
