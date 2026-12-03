package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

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

	_, err := im.Run(ctx, declaringCredentials(credential(f.projectA, "a"), credential("no-such-project", "x")))
	require.ErrorContains(t, err, "no-such-project")
	listed, err := f.store.ListResourceServers(ctx, f.projectA)
	require.NoError(t, err)
	assert.Empty(t, listed, "a refused import records nothing")

	n, err := im.Run(ctx, declaringCredentials(credential(f.projectA, "secret-a")))
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	n, err = im.Run(ctx, declaringCredentials(credential(f.projectA, "secret-new"), credential(f.projectB, "secret-b")))
	require.NoError(t, err)
	assert.Zero(t, n, "the import runs once")

	got, err := f.store.ResourceServer(ctx, f.projectA, "files")
	require.NoError(t, err)
	want := sha256.Sum256([]byte("secret-a"))
	assert.Equal(t, want[:], got.SecretSHA256, "the digest imported first stays")
	got, err = f.store.ResourceServer(ctx, f.projectB, "files")
	require.NoError(t, err)
	assert.Nil(t, got, "a value added after the import is never read")

	n, err = im.Run(ctx, &config.Config{NonHumanIdentityDelegationResourceCredentialsJSON: "not json"})
	require.NoError(t, err, "once imported, a value that no longer parses does not stop the server")
	assert.Zero(t, n)
}

// declaringCredentials is a server configuration whose environment declares
// credentials.
func declaringCredentials(credentials ...config.NonHumanIdentityDelegationResourceCredential) *config.Config {
	raw, err := json.Marshal(credentials)
	if err != nil {
		panic(err)
	}
	return &config.Config{NonHumanIdentityDelegationResourceCredentialsJSON: string(raw)}
}

// project_resource_servers has row-level security, forced, as the project
// data tables do: under the application's role, a connection bound to one
// project sees, changes and writes only that project's resource servers,
// and the store's calls, the import's included, bind each to the project
// it names.
func TestProjectResourceServersRowLevelSecurity(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	const projectA, projectB = "rs-rls-a", "rs-rls-b"
	require.NoError(t, truncateAll(ctx, dsn))
	admin, err := New(ctx, Config{DSN: dsn, MaxConns: 2, ConnTimeout: 5 * time.Second, ProjectID: projectA})
	require.NoError(t, err)
	defer admin.Close()
	seedProject(ctx, t, admin, projectA)
	seedProject(ctx, t, admin, projectB)
	_, err = admin.pool.Exec(ctx, `DELETE FROM upgrade_steps WHERE name = $1`, resourceServerImportStepName)
	require.NoError(t, err)
	appDSN := provisionRLSAppRole(ctx, t, dsn)
	app, err := New(ctx, Config{DSN: appDSN, MaxConns: 2, ConnTimeout: 5 * time.Second, ProjectID: projectA})
	require.NoError(t, err)
	defer app.Close()
	store := NewProjectStore(app, true, nil)

	sum := sha256.Sum256([]byte("secret"))
	imported, err := service.ResourceServerImport{Store: store, Steps: store, Projects: store, Logger: zap.NewNop(), Now: time.Now}.Run(ctx, declaringCredentials(
		config.NonHumanIdentityDelegationResourceCredential{ID: "files", ProjectID: projectA, Resource: "https://files.example.test", SecretSHA256: hex.EncodeToString(sum[:])},
		config.NonHumanIdentityDelegationResourceCredential{ID: "files", ProjectID: projectB, Resource: "https://files.example.test", SecretSHA256: hex.EncodeToString(sum[:])},
	))
	require.NoError(t, err)
	require.Equal(t, 2, imported, "the import writes each project's rows under forced row-level security")
	require.NoError(t, store.CreateResourceServer(ctx, resourceServerRecord(projectB, "rs_b", "urn:example:b"), service.MaxResourceServersPerProject))
	got, err := store.ResourceServerFor(ctx, projectB, "urn:example:b")
	require.NoError(t, err)
	require.NotNil(t, got, "the store reads a project's rows on a connection bound to it")

	raw, err := pgx.Connect(ctx, appDSN)
	require.NoError(t, err)
	defer func() { _ = raw.Close(ctx) }()
	var secured bool
	require.NoError(t, raw.QueryRow(ctx, `SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE relnamespace='public'::regnamespace AND relname='project_resource_servers'`).Scan(&secured))
	require.True(t, secured, "row security is enabled and forced")
	for project, want := range map[string]int{"": 0, "rs-rls-other": 0, projectA: 1, projectB: 2} {
		_, err := raw.Exec(ctx, `SELECT set_config('app.current_project_id',$1,false)`, project)
		require.NoError(t, err)
		var count int
		require.NoError(t, raw.QueryRow(ctx, `SELECT count(*) FROM project_resource_servers`).Scan(&count))
		require.Equal(t, want, count, "rows seen bound to %q", project)
		tag, err := raw.Exec(ctx, `UPDATE project_resource_servers SET secret_sha256 = secret_sha256 WHERE project_id <> $1`, project)
		require.NoError(t, err)
		require.Zero(t, tag.RowsAffected(), "no other project's row is changed bound to %q", project)
		_, err = raw.Exec(ctx, `INSERT INTO project_resource_servers (project_id, id, resource, secret_sha256, created_at_ms, secret_set_at_ms) VALUES ($1, 'injected', 'urn:example:injected', $2, 1, 1)`, projectA, sum[:])
		if project == projectA {
			require.NoError(t, err)
			_, err = raw.Exec(ctx, `DELETE FROM project_resource_servers WHERE id = 'injected'`)
			require.NoError(t, err)
			continue
		}
		require.Error(t, err, "a write into project A is refused bound to %q", project)
	}
}

// Rolled back, migration 0089 takes the record of the import with the table,
// so upgrading again imports the environment afresh.
func TestMigration0089_DownClearsTheImportRecord(t *testing.T) {
	adminDSN := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if adminDSN == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	const version, previous = 89, 88
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	dsn := ownedScratchDatabase(ctx, t, adminDSN)
	migrateToVersion(t, dsn, version)
	conn, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	_, err = conn.Exec(ctx, `INSERT INTO upgrade_steps (name, done_at_ms) VALUES ($1, 1), ('host_default_sources', 1)`, resourceServerImportStepName)
	require.NoError(t, err)

	migrateToVersion(t, dsn, previous)
	var steps []string
	rows, err := conn.Query(ctx, `SELECT name FROM upgrade_steps ORDER BY name`)
	require.NoError(t, err)
	for rows.Next() {
		var name string
		require.NoError(t, rows.Scan(&name))
		steps = append(steps, name)
	}
	require.NoError(t, rows.Err())
	assert.Equal(t, []string{"host_default_sources"}, steps, "only the import's record goes")
	migrateToVersion(t, dsn, version)
}
