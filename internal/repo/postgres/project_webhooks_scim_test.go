package postgres

import (
	"context"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
)

// registrationsKey seals the test's webhook secrets (32 bytes).
var registrationsKey = []byte("0123456789abcdef0123456789abcdef")

const (
	registrationsImportStepWebhooks = "webhook_subscriptions_from_environment"
	registrationsImportStepSCIM     = "scim_token_from_environment"
)

type registrationsFixture struct {
	store    *ProjectStore
	projectA string
	projectB string
}

// newRegistrationsFixture migrates the database at GATEWAY_TEST_POSTGRES_DSN
// and creates two projects, skipping when it is unset. Each test starts
// with neither import recorded.
func newRegistrationsFixture(t *testing.T) *registrationsFixture {
	t.Helper()
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping project webhook and SCIM store tests")
	}
	ctx := context.Background()
	repo, err := New(ctx, Config{DSN: dsn, MaxConns: 5, ConnTimeout: 5 * time.Second, AutoMigrate: true, ProjectID: "control-plane"})
	require.NoError(t, err)
	t.Cleanup(repo.Close)
	store := NewProjectStore(repo, true, nil)
	a, err := store.createProject(ctx, &Project{StorageScopeID: "scope-reg-a-" + newID(), Name: "Acme"})
	require.NoError(t, err)
	b, err := store.createProject(ctx, &Project{StorageScopeID: "scope-reg-b-" + newID(), Name: "Globex"})
	require.NoError(t, err)
	_, err = store.pool.Exec(ctx, `DELETE FROM upgrade_steps WHERE name = ANY($1)`, []string{registrationsImportStepWebhooks, registrationsImportStepSCIM})
	require.NoError(t, err)
	return &registrationsFixture{store: store, projectA: a, projectB: b}
}

func registrationRecord(projectID, id string) *service.WebhookSubscriptionRecord {
	return &service.WebhookSubscriptionRecord{
		ProjectID: projectID, ID: id, URL: "https://hooks.example.com/" + id,
		EventTypes: []string{"user.deleted"}, SecretEnc: "sealed-" + id, CreatedAtMs: 1, SecretSetAtMs: 1,
	}
}

// Every statement names its project: another project's id is never read,
// changed or deleted.
func TestProjectWebhookStore_ScopedToTheProject(t *testing.T) {
	f := newRegistrationsFixture(t)
	ctx := context.Background()
	require.NoError(t, f.store.CreateWebhookSubscription(ctx, registrationRecord(f.projectA, "whs_a"), service.MaxWebhookSubscriptionsPerProject))

	got, err := f.store.GetWebhookSubscription(ctx, f.projectB, "whs_a")
	require.NoError(t, err)
	assert.Nil(t, got)
	listed, err := f.store.ListWebhookSubscriptions(ctx, f.projectB)
	require.NoError(t, err)
	assert.Empty(t, listed)
	changed, err := f.store.SetWebhookSubscriptionSecret(ctx, f.projectB, "whs_a", "sealed-x", 2)
	require.NoError(t, err)
	assert.False(t, changed)
	deleted, err := f.store.DeleteWebhookSubscription(ctx, f.projectB, "whs_a")
	require.NoError(t, err)
	assert.False(t, deleted)

	got, err = f.store.GetWebhookSubscription(ctx, f.projectA, "whs_a")
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, "sealed-whs_a", got.SecretEnc)
	assert.Equal(t, []string{"user.deleted"}, got.EventTypes)

	require.NoError(t, f.store.CreateWebhookSubscription(ctx, registrationRecord(f.projectB, "whs_a"), service.MaxWebhookSubscriptionsPerProject),
		"ids are unique within a project, not across them")
	err = f.store.CreateWebhookSubscription(ctx, registrationRecord("no-such-project", "whs_x"), service.MaxWebhookSubscriptionsPerProject)
	require.ErrorIs(t, err, service.ErrNotFound)
}

// Concurrent creates never pass the limit.
func TestProjectWebhookStore_LimitHoldsUnderConcurrency(t *testing.T) {
	f := newRegistrationsFixture(t)
	ctx := context.Background()
	const limit, attempts = 3, 12
	var wg sync.WaitGroup
	errs := make(chan error, attempts)
	for i := range attempts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- f.store.CreateWebhookSubscription(ctx, registrationRecord(f.projectA, "whs_"+strconv.Itoa(i)), limit)
		}()
	}
	wg.Wait()
	close(errs)
	created := 0
	for err := range errs {
		if err == nil {
			created++
			continue
		}
		require.ErrorIs(t, err, service.ErrWebhookSubscriptionLimit)
	}
	assert.Equal(t, limit, created)
}

// The import writes every row and its record in one transaction: a row that
// fails leaves nothing and no record, and a done step imports nothing more.
func TestProjectWebhookStore_ImportIsAllOrNothingAndOnce(t *testing.T) {
	f := newRegistrationsFixture(t)
	ctx := context.Background()
	bad := []*service.WebhookSubscriptionRecord{registrationRecord(f.projectA, "whsub_1"), registrationRecord("no-such-project", "whsub_2")}
	_, err := f.store.ImportWebhookSubscriptions(ctx, registrationsImportStepWebhooks, bad, 5)
	require.Error(t, err)
	listed, err := f.store.ListWebhookSubscriptions(ctx, f.projectA)
	require.NoError(t, err)
	assert.Empty(t, listed, "a failed import leaves nothing")
	_, done, err := f.store.UpgradeStepDoneAt(ctx, registrationsImportStepWebhooks)
	require.NoError(t, err)
	assert.False(t, done, "a failed import is not recorded")

	good := []*service.WebhookSubscriptionRecord{registrationRecord(f.projectA, "whsub_1"), registrationRecord(f.projectB, "whsub_2")}
	imported, err := f.store.ImportWebhookSubscriptions(ctx, registrationsImportStepWebhooks, good, 5)
	require.NoError(t, err)
	assert.True(t, imported)
	again, err := f.store.ImportWebhookSubscriptions(ctx, registrationsImportStepWebhooks, []*service.WebhookSubscriptionRecord{registrationRecord(f.projectA, "whsub_3")}, 6)
	require.NoError(t, err)
	assert.False(t, again)
	listed, err = f.store.ListWebhookSubscriptions(ctx, f.projectA)
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, "whsub_1", listed[0].ID)
}

// Two replicas booting at once import once.
func TestProjectWebhookStore_ConcurrentImportsRunOnce(t *testing.T) {
	f := newRegistrationsFixture(t)
	ctx := context.Background()
	var wg sync.WaitGroup
	results := make(chan bool, 4)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			imported, err := f.store.ImportWebhookSubscriptions(ctx, registrationsImportStepWebhooks,
				[]*service.WebhookSubscriptionRecord{registrationRecord(f.projectA, "whsub_1")}, 5)
			if err != nil {
				results <- false
				t.Error(err)
				return
			}
			results <- imported
		}()
	}
	wg.Wait()
	close(results)
	ran := 0
	for imported := range results {
		if imported {
			ran++
		}
	}
	assert.Equal(t, 1, ran)
}

func TestProjectSCIMTokenStore(t *testing.T) {
	f := newRegistrationsFixture(t)
	ctx := context.Background()
	digest := make([]byte, 32)
	digest[0] = 7
	require.NoError(t, f.store.SetSCIMToken(ctx, f.projectA, digest, 9))
	got, setAt, err := f.store.SCIMTokenDigest(ctx, f.projectA)
	require.NoError(t, err)
	assert.Equal(t, digest, got)
	assert.Equal(t, int64(9), setAt)
	other, _, err := f.store.SCIMTokenDigest(ctx, f.projectB)
	require.NoError(t, err)
	assert.Nil(t, other, "one project's token is not another's")
	removed, err := f.store.DeleteSCIMToken(ctx, f.projectB)
	require.NoError(t, err)
	assert.False(t, removed)
	require.ErrorIs(t, f.store.SetSCIMToken(ctx, "no-such-project", digest, 1), service.ErrNotFound)
	require.Error(t, f.store.SetSCIMToken(ctx, f.projectA, []byte("short"), 1), "a digest is 32 bytes")

	removed, err = f.store.DeleteSCIMToken(ctx, f.projectA)
	require.NoError(t, err)
	assert.True(t, removed)
}

// After the import the environment never serves: a boot with other values
// imports nothing, and the rows still hold what was imported, which still
// verifies — the subscriber's secret and the identity provider's token.
func TestRegistrationsImport_EnvironmentNeverServesAfterTheImport(t *testing.T) {
	f := newRegistrationsFixture(t)
	ctx := context.Background()
	vault := service.NewProjectSecretVault(registrationsKey)
	imp := func(raw string) int {
		subs, err := (&config.Config{WebhookSubscriptions: raw}).WebhookSubscriptionList()
		require.NoError(t, err)
		n, err := service.WebhookSubscriptionImport{
			Store: f.store, Steps: f.store, Projects: f.store, Vault: vault, DefaultProjectID: f.projectA,
			Logger: zap.NewNop(), Now: time.Now,
		}.Run(ctx, subs)
		require.NoError(t, err)
		return n
	}
	require.Equal(t, 1, imp(`[{"url":"https://a.example.com/hook","secret":"secret-imported"}]`))
	require.Zero(t, imp(`[{"url":"https://changed.example.com/hook","secret":"secret-changed"}]`))

	subs := service.NewStoredWebhookSubscriptions(f.store, vault)
	listed, err := subs.ProjectSubscriptions(ctx, f.projectA)
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, "https://a.example.com/hook", listed[0].URL)
	got, err := subs.ProjectSubscription(ctx, f.projectA, listed[0].ID)
	require.NoError(t, err)
	assert.Equal(t, "secret-imported", got.Secret)

	scimImport := func(token string) bool {
		imported, err := service.SCIMTokenImport{Store: f.store, Steps: f.store, Projects: f.store, Logger: zap.NewNop(), Now: time.Now}.
			Run(ctx, &config.Config{SCIMBearerToken: token, SCIMProjectID: f.projectB})
		require.NoError(t, err)
		return imported
	}
	const imported, changed = "scim-token-imported-0123456789abcdef", "scim-token-changed-0123456789abcdef"
	require.True(t, scimImport(imported))
	require.False(t, scimImport(changed))
	digest, err := service.NewStoredSCIMTokens(f.store).ProjectSCIMTokenDigest(ctx, f.projectB)
	require.NoError(t, err)
	assert.True(t, service.SCIMTokenMatches(digest, imported))
	assert.False(t, service.SCIMTokenMatches(digest, changed))
	digest, err = service.NewStoredSCIMTokens(f.store).ProjectSCIMTokenDigest(ctx, f.projectA)
	require.NoError(t, err)
	assert.Nil(t, digest)
}

// The default project is the host's own: the environment's subscriptions
// that name no project, and the SCIM token for it, reach it even though its
// stored config is empty. Neither import reads a project's config, so no
// source has to be chosen first.
func TestRegistrationsImport_DefaultProjectWithAnEmptyConfigTakesTheHostValues(t *testing.T) {
	f := newRegistrationsFixture(t)
	ctx := context.Background()
	stored, _, err := f.store.GetProjectConfig(ctx, f.projectA)
	require.NoError(t, err)
	require.Contains(t, []string{"", "{}"}, stored, "the default project starts with no stored config")

	subs, err := (&config.Config{WebhookSubscriptions: `[{"url":"https://hooks.example.com/default","secret":"secret-host"}]`}).WebhookSubscriptionList()
	require.NoError(t, err)
	vault := service.NewProjectSecretVault(registrationsKey)
	n, err := service.WebhookSubscriptionImport{
		Store: f.store, Steps: f.store, Projects: f.store, Vault: vault, DefaultProjectID: f.projectA,
		Logger: zap.NewNop(), Now: time.Now,
	}.Run(ctx, subs)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	const token = "scim-token-of-the-host-0123456789abcdef"
	imported, err := service.SCIMTokenImport{Store: f.store, Steps: f.store, Projects: f.store, Logger: zap.NewNop(), Now: time.Now}.
		Run(ctx, &config.Config{SCIMBearerToken: token, SCIMProjectID: f.projectA})
	require.NoError(t, err)
	require.True(t, imported)

	listed, err := service.NewStoredWebhookSubscriptions(f.store, vault).ProjectSubscriptions(ctx, f.projectA)
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, "https://hooks.example.com/default", listed[0].URL)
	digest, err := service.NewStoredSCIMTokens(f.store).ProjectSCIMTokenDigest(ctx, f.projectA)
	require.NoError(t, err)
	assert.True(t, service.SCIMTokenMatches(digest, token))
	other, err := service.NewStoredWebhookSubscriptions(f.store, vault).ProjectSubscriptions(ctx, f.projectB)
	require.NoError(t, err)
	assert.Empty(t, other, "and no other project")
}

// An import that names a project the control plane does not have refuses
// the boot and records nothing.
func TestRegistrationsImport_UnknownProjectRefusesAndRecordsNothing(t *testing.T) {
	f := newRegistrationsFixture(t)
	ctx := context.Background()
	_, refused := service.SCIMTokenImport{Store: f.store, Steps: f.store, Projects: f.store, Logger: zap.NewNop(), Now: time.Now}.
		Run(ctx, &config.Config{SCIMBearerToken: "scim-token-imported-0123456789abcdef", SCIMProjectID: "no-such-project"})
	require.Error(t, refused)
	assert.Contains(t, refused.Error(), "no-such-project")
	_, done, err := f.store.UpgradeStepDoneAt(ctx, registrationsImportStepSCIM)
	require.NoError(t, err)
	assert.False(t, done)
}
