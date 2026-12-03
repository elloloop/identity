package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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

// resourceServerImportStepName is the import's step (service.ResourceServerImport).
const resourceServerImportStepName = "resource_servers_from_environment"

type resourceServersFixture struct {
	store    *ProjectStore
	projectA string
	projectB string
}

// newResourceServersFixture migrates the database at
// GATEWAY_TEST_POSTGRES_DSN and creates two projects, skipping when it is
// unset. Each test starts with the import not recorded.
func newResourceServersFixture(t *testing.T) *resourceServersFixture {
	t.Helper()
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping project resource server store tests")
	}
	ctx := context.Background()
	repo, err := New(ctx, Config{DSN: dsn, MaxConns: 5, ConnTimeout: 5 * time.Second, AutoMigrate: true, ProjectID: "control-plane"})
	require.NoError(t, err)
	t.Cleanup(repo.Close)
	store := NewProjectStore(repo, true, nil)
	a, err := store.createProject(ctx, &Project{StorageScopeID: "scope-rs-a-" + newID(), Name: "Acme"})
	require.NoError(t, err)
	b, err := store.createProject(ctx, &Project{StorageScopeID: "scope-rs-b-" + newID(), Name: "Globex"})
	require.NoError(t, err)
	_, err = store.pool.Exec(ctx, `DELETE FROM upgrade_steps WHERE name = $1`, resourceServerImportStepName)
	require.NoError(t, err)
	return &resourceServersFixture{store: store, projectA: a, projectB: b}
}

func resourceServerRecord(projectID, id, resource string) *service.ResourceServerRecord {
	sum := sha256.Sum256([]byte("secret-" + projectID + id))
	return &service.ResourceServerRecord{ProjectID: projectID, ID: id, Resource: resource, SecretSHA256: sum[:], CreatedAtMs: 1, SecretSetAtMs: 1}
}

// Every statement names its project: another project's credential or
// resource is never read, changed or deleted.
func TestProjectResourceServerStore_ScopedToTheProject(t *testing.T) {
	f := newResourceServersFixture(t)
	ctx := context.Background()
	rec := resourceServerRecord(f.projectA, "rs_a", "https://files.example.test")
	require.NoError(t, f.store.CreateResourceServer(ctx, rec, service.MaxResourceServersPerProject))

	got, err := f.store.ResourceServer(ctx, f.projectB, "rs_a")
	require.NoError(t, err)
	assert.Nil(t, got)
	got, err = f.store.ResourceServerFor(ctx, f.projectB, "https://files.example.test")
	require.NoError(t, err)
	assert.Nil(t, got)
	listed, err := f.store.ListResourceServers(ctx, f.projectB)
	require.NoError(t, err)
	assert.Empty(t, listed)
	changed, err := f.store.SetResourceServerSecret(ctx, f.projectB, "rs_a", make([]byte, sha256.Size), 2)
	require.NoError(t, err)
	assert.False(t, changed)
	deleted, err := f.store.DeleteResourceServer(ctx, f.projectB, "rs_a")
	require.NoError(t, err)
	assert.False(t, deleted)

	got, err = f.store.ResourceServerFor(ctx, f.projectA, "https://files.example.test")
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, rec.SecretSHA256, got.SecretSHA256)

	err = f.store.CreateResourceServer(ctx, resourceServerRecord(f.projectA, "rs_other", "https://files.example.test"), service.MaxResourceServersPerProject)
	require.ErrorIs(t, err, service.ErrResourceServerResourceTaken, "one resource server per resource in a project")
	require.NoError(t, f.store.CreateResourceServer(ctx, resourceServerRecord(f.projectB, "rs_a", "https://files.example.test"), service.MaxResourceServersPerProject),
		"ids and resources are unique within a project, not across them")
	err = f.store.CreateResourceServer(ctx, resourceServerRecord("no-such-project", "rs_x", "urn:example:x"), service.MaxResourceServersPerProject)
	require.ErrorIs(t, err, service.ErrNotFound)

	changed, err = f.store.SetResourceServerSecret(ctx, f.projectA, "rs_a", make([]byte, sha256.Size), 2)
	require.NoError(t, err)
	assert.True(t, changed)
	deleted, err = f.store.DeleteResourceServer(ctx, f.projectA, "rs_a")
	require.NoError(t, err)
	assert.True(t, deleted)
}

// Concurrent registrations never pass the limit.
func TestProjectResourceServerStore_LimitHoldsUnderConcurrency(t *testing.T) {
	f := newResourceServersFixture(t)
	ctx := context.Background()
	const limit, attempts = 3, 12
	var wg sync.WaitGroup
	errs := make(chan error, attempts)
	for i := range attempts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- f.store.CreateResourceServer(ctx, resourceServerRecord(f.projectA, "rs_"+strconv.Itoa(i), "urn:example:r"+strconv.Itoa(i)), limit)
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
		require.ErrorIs(t, err, service.ErrResourceServerLimit)
	}
	assert.Equal(t, limit, created)
}

// The import writes every row and its record in one transaction: a row that
// fails leaves nothing and no record, and a done step imports nothing more,
// even when replicas boot at once.
func TestProjectResourceServerStore_ImportIsAllOrNothingAndOnce(t *testing.T) {
	f := newResourceServersFixture(t)
	ctx := context.Background()
	bad := []*service.ResourceServerRecord{
		resourceServerRecord(f.projectA, "files", "https://files.example.test"),
		resourceServerRecord("no-such-project", "files", "https://files.example.test"),
	}
	_, err := f.store.ImportResourceServers(ctx, resourceServerImportStepName, bad, 5)
	require.Error(t, err)
	listed, err := f.store.ListResourceServers(ctx, f.projectA)
	require.NoError(t, err)
	assert.Empty(t, listed, "a failed import leaves nothing")
	_, done, err := f.store.UpgradeStepDoneAt(ctx, resourceServerImportStepName)
	require.NoError(t, err)
	assert.False(t, done, "a failed import is not recorded")

	good := []*service.ResourceServerRecord{
		resourceServerRecord(f.projectA, "files", "https://files.example.test"),
		resourceServerRecord(f.projectB, "files", "https://files.example.test"),
	}
	const replicas = 4
	var wg sync.WaitGroup
	ran := make(chan bool, replicas)
	for range replicas {
		wg.Add(1)
		go func() {
			defer wg.Done()
			imported, err := f.store.ImportResourceServers(ctx, resourceServerImportStepName, good, 5)
			assert.NoError(t, err)
			ran <- imported
		}()
	}
	wg.Wait()
	close(ran)
	runs := 0
	for imported := range ran {
		if imported {
			runs++
		}
	}
	assert.Equal(t, 1, runs, "replicas booting at once import once")
	for _, project := range []string{f.projectA, f.projectB} {
		listed, err := f.store.ListResourceServers(ctx, project)
		require.NoError(t, err)
		assert.Len(t, listed, 1)
	}
}

// The service's import over Postgres: credentials land in the projects they
// name, keep authenticating with the secret their resource server holds,
// and a value changed after the import is never read.
func TestResourceServerImport_OverPostgres(t *testing.T) {
	f := newResourceServersFixture(t)
	ctx := context.Background()
	credential := func(projectID, secret string) config.NonHumanIdentityDelegationResourceCredential {
		sum := sha256.Sum256([]byte(secret))
		return config.NonHumanIdentityDelegationResourceCredential{ID: "files", ProjectID: projectID, Resource: "https://files.example.test", SecretSHA256: hex.EncodeToString(sum[:])}
	}
	im := service.ResourceServerImport{Store: f.store, Steps: f.store, Projects: f.store, Logger: zap.NewNop(), Now: time.Now}

	_, err := im.Run(ctx, []config.NonHumanIdentityDelegationResourceCredential{credential(f.projectA, "a"), credential("no-such-project", "x")})
	require.ErrorContains(t, err, "no-such-project")
	listed, err := f.store.ListResourceServers(ctx, f.projectA)
	require.NoError(t, err)
	assert.Empty(t, listed, "a refused import records nothing")

	n, err := im.Run(ctx, []config.NonHumanIdentityDelegationResourceCredential{credential(f.projectA, "secret-a")})
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	n, err = im.Run(ctx, []config.NonHumanIdentityDelegationResourceCredential{credential(f.projectA, "secret-new"), credential(f.projectB, "secret-b")})
	require.NoError(t, err)
	assert.Zero(t, n, "the import runs once")

	got, err := f.store.ResourceServer(ctx, f.projectA, "files")
	require.NoError(t, err)
	want := sha256.Sum256([]byte("secret-a"))
	assert.Equal(t, want[:], got.SecretSHA256, "the digest imported first stays")
	got, err = f.store.ResourceServer(ctx, f.projectB, "files")
	require.NoError(t, err)
	assert.Nil(t, got, "a value added after the import is never read")
}
