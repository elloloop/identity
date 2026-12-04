package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// newProjectStore migrates a Postgres at dsn and returns a control-plane
// ProjectStore backed by it. The owning *pgRepository is closed on cleanup,
// releasing the shared pool. Shared by the env-driven smoke test and the
// testcontainers-driven container test (see project_store_dockertest_test.go).
func newProjectStore(ctx context.Context, t *testing.T, dsn string) *ProjectStore {
	t.Helper()
	return newProjectStoreWith(ctx, t, dsn, true)
}

// newProjectStoreWith is newProjectStore with an explicit
// requireVerifiedAuthDomain, so resolver tests can exercise both the safe
// default (verified-only primary auth-domain) and the opt-in (unverified
// is_primary allowed) policy.
func newProjectStoreWith(ctx context.Context, t *testing.T, dsn string, requireVerifiedAuthDomain bool) *ProjectStore {
	t.Helper()
	repo, err := New(ctx, Config{
		DSN:         dsn,
		MaxConns:    5,
		ConnTimeout: 5 * time.Second,
		AutoMigrate: true,
		// The control plane is platform-global; TenantID only satisfies
		// the data-plane *pgRepository's config validation and is unused
		// by the ProjectStore.
		ProjectID: "control-plane",
	})
	require.NoError(t, err)
	t.Cleanup(repo.Close)
	return NewProjectStore(repo, requireVerifiedAuthDomain, nil)
}

// TestProjectStore_Smoke runs the control-plane store round-trip against a
// live Postgres pointed to by GATEWAY_TEST_POSTGRES_DSN. CI's coverage job
// sets that env var (so this is where project_store.go earns its coverage);
// it skips when unset so the default unit-test job passes without a backend.
// The testcontainers-driven TestProjectStore_Container (dockerpostgres tag)
// runs the same body locally without a pre-provisioned database.
func TestProjectStore_EnsureAuthDomain_Smoke(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping EnsureAuthDomain smoke test")
	}
	runEnsureAuthDomainSmoke(t, dsn)
}

// runEnsureAuthDomainSmoke asserts the idempotent, boot-time auth-domain
// seed: first call creates a verified primary domain; re-seeding is a no-op;
// the host resolves to its project; and seeding the same host for a
// different project is rejected.
func runEnsureAuthDomainSmoke(t *testing.T, dsn string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	require.NoError(t, truncateAll(ctx, dsn))
	store := newProjectStore(ctx, t, dsn)

	projA, err := store.createProject(ctx, &Project{StorageScopeID: "scope-ead-a", Name: "A"})
	require.NoError(t, err)
	projB, err := store.createProject(ctx, &Project{StorageScopeID: "scope-ead-b", Name: "B"})
	require.NoError(t, err)

	// Seed a verified primary auth-domain.
	require.NoError(t, store.EnsureAuthDomain(ctx, projA, "auth.appa.test", true, 12345))
	resolved, err := store.GetProjectByAuthHostname(ctx, "auth.appa.test")
	require.NoError(t, err)
	require.NotNil(t, resolved)
	require.Equal(t, projA, resolved.ID)

	// Idempotent: re-seeding the same host for the same project is a no-op.
	require.NoError(t, store.EnsureAuthDomain(ctx, projA, "AUTH.APPA.TEST", true, 99999))
	domains, err := store.ListProjectAuthDomains(ctx, projA)
	require.NoError(t, err)
	require.Len(t, domains, 1, "re-seeding must not duplicate the domain")
	require.True(t, domains[0].IsPrimary)
	require.Equal(t, int64(12345), domains[0].VerifiedAtMs, "re-seed does not overwrite the first seed")

	// A second, non-primary host for the same project.
	require.NoError(t, store.EnsureAuthDomain(ctx, projA, "login.appa.test", false, 12345))
	domains, err = store.ListProjectAuthDomains(ctx, projA)
	require.NoError(t, err)
	require.Len(t, domains, 2)

	// Seeding the same host for a DIFFERENT project is rejected.
	err = store.EnsureAuthDomain(ctx, projB, "auth.appa.test", true, 12345)
	require.Error(t, err, "a host owned by another project must not be re-seeded")

	// Argument validation.
	require.ErrorIs(t, store.EnsureAuthDomain(ctx, "", "h.test", false, 0), service.ErrInvalidArgument)
	require.ErrorIs(t, store.EnsureAuthDomain(ctx, projA, "", false, 0), service.ErrInvalidArgument)
}

func TestProjectStore_Smoke(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping ProjectStore smoke test")
	}
	runProjectStoreSmoke(t, dsn)
}

// TestProjectStore_Config_Smoke runs the project config_json round-trip
// against a live Postgres pointed to by GATEWAY_TEST_POSTGRES_DSN, skipping
// when unset. The dockerpostgres container test runs the same body locally.
func TestProjectStore_Config_Smoke(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping project config smoke test")
	}
	runProjectConfigSmoke(t, dsn)
}

// TestProjectStore_ConfigCAS_Smoke runs the concurrent config_json CAS
// regression body (issue #313) against a live Postgres pointed to by
// GATEWAY_TEST_POSTGRES_DSN, skipping when unset. The dockerpostgres container
// test runs the same body locally.
func TestProjectStore_ConfigCAS_Smoke(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping project config CAS test")
	}
	runProjectConfigCASConcurrency(t, dsn)
}

// runProjectConfigSmoke asserts the operator-authored config_json round-trips
// identically: a created project starts at "{}"/version 0, UpdateProjectConfig
// compare-and-swaps against the version and bumps it, GetProjectConfig reads
// both back, a stale-version write is rejected, an empty blob normalises to
// "{}", and an unknown project surfaces ErrNotFound.
func runProjectConfigSmoke(t *testing.T, dsn string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	require.NoError(t, truncateAll(ctx, dsn))
	store := newProjectStore(ctx, t, dsn)

	projectID, err := store.createProject(ctx, &Project{StorageScopeID: "scope-cfg", Name: "Cfg"})
	require.NoError(t, err)

	// A fresh project's config is the empty object at version 0.
	got, ver, err := store.GetProjectConfig(ctx, projectID)
	require.NoError(t, err)
	require.JSONEq(t, `{}`, got)
	require.Equal(t, int64(0), ver)

	// Update compare-and-swaps against the read version and bumps it.
	const cfg = `{"cors": {"allowed_origins": ["https://kids.example.com"]}}`
	stored, newVer, err := store.UpdateProjectConfig(ctx, projectID, ver, cfg)
	require.NoError(t, err)
	require.JSONEq(t, cfg, stored)
	require.Equal(t, ver+1, newVer)

	got, ver, err = store.GetProjectConfig(ctx, projectID)
	require.NoError(t, err)
	require.JSONEq(t, cfg, got)
	require.Equal(t, newVer, ver)
	// The stored blob decodes to the typed config the resolver consumes.
	parsed, err := service.ParseProjectConfig(got)
	require.NoError(t, err)
	require.Equal(t, []string{"https://kids.example.com"}, parsed.CORS.AllowedOrigins)

	// A write carrying a STALE version is rejected without mutating the row.
	_, _, err = store.UpdateProjectConfig(ctx, projectID, ver-1, `{"branding":{"product_name":"stale"}}`)
	require.ErrorIs(t, err, service.ErrProjectConfigConflict)
	after, afterVer, err := store.GetProjectConfig(ctx, projectID)
	require.NoError(t, err)
	require.JSONEq(t, cfg, after, "a rejected stale write must not mutate the blob")
	require.Equal(t, ver, afterVer, "a rejected stale write must not bump the version")

	// An empty blob normalises to "{}".
	stored, _, err = store.UpdateProjectConfig(ctx, projectID, ver, "")
	require.NoError(t, err)
	require.JSONEq(t, `{}`, stored)

	// Unknown project is ErrNotFound for both read and write (never a conflict).
	_, _, err = store.UpdateProjectConfig(ctx, "no-such-project", 0, cfg)
	require.ErrorIs(t, err, service.ErrNotFound)
	_, _, err = store.GetProjectConfig(ctx, "no-such-project")
	require.ErrorIs(t, err, service.ErrNotFound)
}

// runProjectConfigCASConcurrency is the regression proof for issue #313: eight
// admin writers concurrently read-modify-write DIFFERENT keys of one project's
// config_json. Without the optimistic-concurrency CAS the later writer would
// clobber the earlier one (last-writer-wins, a key vanishing); with it, exactly
// one writer wins each version and the loser observes ErrProjectConfigConflict,
// re-reads, and retries — so ALL keys are present at the end and NO write is
// lost. The read-modify-CAS-retry pattern (not the retry budget) mirrors the
// service-layer mutateProjectConfig helper.
func runProjectConfigCASConcurrency(t *testing.T, dsn string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	require.NoError(t, truncateAll(ctx, dsn))
	store := newProjectStore(ctx, t, dsn)

	projectID, err := store.createProject(ctx, &Project{StorageScopeID: "scope-cas", Name: "CAS"})
	require.NoError(t, err)

	// setKey read-modify-writes a single top-level key, retrying on a lost CAS.
	setKey := func(key, value string) error {
		for attempt := 0; attempt < 20; attempt++ {
			current, ver, gerr := store.GetProjectConfig(ctx, projectID)
			if gerr != nil {
				return gerr
			}
			top := map[string]json.RawMessage{}
			if uerr := json.Unmarshal([]byte(current), &top); uerr != nil {
				return uerr
			}
			top[key] = json.RawMessage(value)
			next, merr := json.Marshal(top)
			if merr != nil {
				return merr
			}
			_, _, uerr := store.UpdateProjectConfig(ctx, projectID, ver, string(next))
			if uerr == nil {
				return nil
			}
			if errors.Is(uerr, service.ErrProjectConfigConflict) {
				continue // a concurrent writer won this version — re-read and retry.
			}
			return uerr
		}
		return errors.New("exceeded CAS retry budget")
	}

	const writers = 8
	var wg sync.WaitGroup
	errs := make([]error, writers)
	start := make(chan struct{})
	for i := range writers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			errs[i] = setKey(fmt.Sprintf("k%d", i), fmt.Sprintf(`{"n":%d}`, i))
		}(i)
	}
	close(start)
	wg.Wait()

	for i := range writers {
		require.NoErrorf(t, errs[i], "writer %d", i)
	}

	// Every writer's key survives: no update was lost to a clobber.
	final, _, err := store.GetProjectConfig(ctx, projectID)
	require.NoError(t, err)
	var top map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(final), &top))
	for i := range writers {
		key := fmt.Sprintf("k%d", i)
		require.Containsf(t, top, key, "writer %d's key was lost to a concurrent clobber", i)
		require.JSONEq(t, fmt.Sprintf(`{"n":%d}`, i), string(top[key]))
	}
}

// TestProjectStore_EnsureDefaultProject_Smoke runs the default-project
// bootstrap against a live Postgres pointed to by GATEWAY_TEST_POSTGRES_DSN
// (CI's coverage job), skipping when unset. The dockerpostgres container test
// runs the same body locally.
func TestProjectStore_EnsureDefaultProject_Smoke(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping EnsureDefaultProject smoke test")
	}
	runEnsureDefaultProjectSmoke(t, dsn)
}

// runEnsureDefaultProjectSmoke asserts EnsureDefaultProject is idempotent,
// resolves an occupied storage scope to the existing project (even under a
// different id), and validates its arguments.
func runEnsureDefaultProjectSmoke(t *testing.T, dsn string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	require.NoError(t, truncateAll(ctx, dsn))
	store := newProjectStore(ctx, t, dsn)

	// First call creates the default project mapped onto the storage scope.
	p1, err := store.EnsureDefaultProject(ctx, "default", "local", "Default Project")
	require.NoError(t, err)
	require.NotNil(t, p1)
	require.Equal(t, "default", p1.ID)
	require.Equal(t, "local", p1.StorageScopeID)
	require.Equal(t, projectStatusActive, p1.Status)

	// Idempotent: a second identical call returns the same row, not a duplicate.
	p2, err := store.EnsureDefaultProject(ctx, "default", "local", "Default Project")
	require.NoError(t, err)
	require.Equal(t, p1.ID, p2.ID)
	ids, err := store.ListProjectIDs(ctx)
	require.NoError(t, err)
	require.Equal(t, []string{"default"}, ids, "ListProjectIDs lists the one project once")
	_, err = store.EnsureDefaultProject(ctx, "another", "another-scope", "Another")
	require.NoError(t, err)
	ids, err = store.ListProjectIDs(ctx)
	require.NoError(t, err)
	require.Equal(t, []string{"another", "default"}, ids, "every project, in id order")

	// A different id but the same storage scope resolves the existing project
	// (storage_scope_id is globally unique) rather than failing or duplicating.
	p3, err := store.EnsureDefaultProject(ctx, "other-id", "local", "Other")
	require.NoError(t, err)
	require.Equal(t, p1.ID, p3.ID)

	// Idempotent again after the existing project is found by id (not scope).
	p4, err := store.EnsureDefaultProject(ctx, "default", "other-scope", "Default Project")
	require.NoError(t, err)
	require.Equal(t, p1.ID, p4.ID)
	require.Equal(t, "local", p4.StorageScopeID, "the id lookup wins; the scope arg does not rebind")

	// Validation guards.
	_, err = store.EnsureDefaultProject(ctx, "", "local", "")
	require.ErrorIs(t, err, service.ErrInvalidArgument, "empty project id")
	_, err = store.EnsureDefaultProject(ctx, "default", "", "")
	require.ErrorIs(t, err, service.ErrInvalidArgument, "empty storage scope")

	// A dead context surfaces the lookup error rather than swallowing it.
	dead, cancelDead := context.WithCancel(ctx)
	cancelDead()
	_, err = store.EnsureDefaultProject(dead, "default", "local", "")
	require.Error(t, err, "a cancelled context must surface the lookup error")

	// Concurrent boot: many instances calling at once on a clean scope must
	// converge on a single row — exactly one wins the insert, the rest resolve
	// the ErrAlreadyExists race by re-reading. None errors; all agree.
	require.NoError(t, truncateAll(ctx, dsn))
	const racers = 8
	var wg sync.WaitGroup
	got := make([]*Project, racers)
	errs := make([]error, racers)
	for i := range racers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			got[i], errs[i] = store.EnsureDefaultProject(ctx, "default", "race-scope", "Default Project")
		}(i)
	}
	wg.Wait()
	for i := range racers {
		require.NoError(t, errs[i], "racer %d", i)
		require.NotNil(t, got[i], "racer %d", i)
		require.Equal(t, "default", got[i].ID, "racer %d resolved a different project", i)
	}
	// Exactly one project row exists for the contended scope.
	winner, err := store.GetProjectByStorageScope(ctx, "race-scope")
	require.NoError(t, err)
	require.NotNil(t, winner)
	require.Equal(t, "default", winner.ID)
}

// TestProjectResolver_Smoke runs the service.ProjectResolver round-trip
// against a live Postgres pointed to by GATEWAY_TEST_POSTGRES_DSN (CI's
// coverage job), skipping when unset. The dockerpostgres container test
// runs the same body locally.
func TestProjectResolver_Smoke(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping ProjectResolver smoke test")
	}
	runProjectResolverSmoke(t, dsn)
}

// runProjectResolverSmoke asserts credential- and hostname-based project
// resolution, including the miss cases the middleware relies on: unknown
// key/host, revoked credential, and suspended project all resolve to
// (nil, nil) rather than an error.
func runProjectResolverSmoke(t *testing.T, dsn string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	require.NoError(t, truncateAll(ctx, dsn))
	store := newProjectStore(ctx, t, dsn)

	// Active project with an active credential, a serving hostname, and a
	// per-project CORS allow-list in its config_json.
	projID, err := store.createProject(ctx, &Project{
		StorageScopeID: "scope-live", Name: "Live",
		ConfigJSON: `{"cors":{"allowed_origins":["https://app.live.test","http://localhost:5173"]}}`,
	})
	require.NoError(t, err)
	credID, err := store.createProjectCredential(ctx, &ProjectCredential{
		ProjectID: projID, Kind: "publishable", PublicID: "pk_live",
	})
	require.NoError(t, err)
	_, err = store.CreateProjectAuthDomain(ctx, &ProjectAuthDomain{
		ProjectID: projID, Hostname: "auth.live.test", IsPrimary: true, VerifiedAtMs: 1,
	})
	require.NoError(t, err)

	// ── credential resolution ───────────────────────────────────────
	got, err := store.ResolveByCredential(ctx, "pk_live")
	require.NoError(t, err)
	require.NotNil(t, got)
	require.Equal(t, projID, got.ID)
	require.Equal(t, "scope-live", got.StorageScopeID)
	require.Equal(t, "auth.live.test", got.PrimaryAuthDomain, "resolver loads the primary auth-domain for branded links")
	require.Equal(
		t,
		[]string{"https://app.live.test", "http://localhost:5173"},
		got.CORSAllowedOrigins.Exact(),
		"resolver parses+validates the per-project CORS allow-list from config_json",
	)
	require.NotEqual(t, service.IntegrationSourceHostDefault, got.CORSSource, "a project that did not choose the host's origins does not get them")
	require.Equal(t, []string{"auth.live.test"}, got.AuthDomains, "the resolver carries the project's verified auth domains, which bound its passkey relying party")

	// Unknown / blank key → clean miss.
	miss, err := store.ResolveByCredential(ctx, "pk_unknown")
	require.NoError(t, err)
	require.Nil(t, miss)
	miss, err = store.ResolveByCredential(ctx, "")
	require.NoError(t, err)
	require.Nil(t, miss)

	// Revoked credential → miss (a revoked key must not resolve).
	require.NoError(t, store.RevokeProjectCredential(ctx, projID, credID, 0))
	miss, err = store.ResolveByCredential(ctx, "pk_live")
	require.NoError(t, err)
	require.Nil(t, miss, "a revoked credential must not resolve a project")

	// ── hostname resolution (case-insensitive) ──────────────────────
	got, err = store.ResolveByHostname(ctx, "AUTH.LIVE.TEST")
	require.NoError(t, err)
	require.NotNil(t, got)
	require.Equal(t, projID, got.ID)

	// An UNVERIFIED custom domain (verified_at_ms = 0) must NOT resolve, even
	// though the row exists and is owned by the active project.
	_, err = store.CreateProjectAuthDomain(ctx, &ProjectAuthDomain{
		ProjectID: projID, Hostname: "pending.live.test",
	})
	require.NoError(t, err)
	miss, err = store.ResolveByHostname(ctx, "pending.live.test")
	require.NoError(t, err)
	require.Nil(t, miss, "an unverified custom domain must not resolve")
	noProj, err := store.GetProjectByAuthHostname(ctx, "pending.live.test")
	require.NoError(t, err)
	require.Nil(t, noProj, "GetProjectByAuthHostname must filter on verified")

	// Verifying the pending domain flips it to resolving.
	require.NoError(t, store.SetProjectAuthDomainVerified(ctx, projID, "PENDING.LIVE.TEST", 4242))
	got, err = store.ResolveByHostname(ctx, "pending.live.test")
	require.NoError(t, err)
	require.NotNil(t, got, "a verified custom domain resolves")
	require.Equal(t, projID, got.ID)
	require.Equal(t, []string{"auth.live.test", "pending.live.test"}, got.AuthDomains, "a domain counts once verified, lower-cased")

	// A project whose config chooses the host's origins resolves with them.
	hostedID, err := store.createProject(ctx, &Project{
		StorageScopeID: "scope-hosted", Name: "Hosted",
		ConfigJSON: `{"cors":{"source":"host_default"}}`,
	})
	require.NoError(t, err)
	_, err = store.CreateProjectAuthDomain(ctx, &ProjectAuthDomain{
		ProjectID: hostedID, Hostname: "auth.hosted.test", IsPrimary: true, VerifiedAtMs: 1,
	})
	require.NoError(t, err)
	hosted, err := store.ResolveByHostname(ctx, "auth.hosted.test")
	require.NoError(t, err)
	require.NotNil(t, hosted)
	require.Equal(t, service.IntegrationSourceHostDefault, hosted.CORSSource)
	require.Empty(t, hosted.CORSAllowedOrigins.Exact(), "choosing the host's origins adds none of the project's own")

	// Unknown / blank host → clean miss.
	miss, err = store.ResolveByHostname(ctx, "nope.test")
	require.NoError(t, err)
	require.Nil(t, miss)
	miss, err = store.ResolveByHostname(ctx, "")
	require.NoError(t, err)
	require.Nil(t, miss)

	// ── suspended project → miss on both paths ──────────────────────
	suspID, err := store.createProject(ctx, &Project{
		StorageScopeID: "scope-susp", Name: "Suspended", Status: "suspended",
	})
	require.NoError(t, err)
	_, err = store.createProjectCredential(ctx, &ProjectCredential{
		ProjectID: suspID, Kind: "publishable", PublicID: "pk_susp",
	})
	require.NoError(t, err)
	_, err = store.CreateProjectAuthDomain(ctx, &ProjectAuthDomain{
		ProjectID: suspID, Hostname: "auth.susp.test", IsPrimary: true, VerifiedAtMs: 1,
	})
	require.NoError(t, err)

	miss, err = store.ResolveByCredential(ctx, "pk_susp")
	require.NoError(t, err)
	require.Nil(t, miss, "a suspended project must not resolve by credential")
	miss, err = store.ResolveByHostname(ctx, "auth.susp.test")
	require.NoError(t, err)
	require.Nil(t, miss, "a suspended project must not resolve by hostname")

	// The write-time check of a passkey relying party reads the same verified
	// domains as the resolver, for any project, suspended or not.
	verified, err := store.VerifiedAuthHostnames(ctx, projID)
	require.NoError(t, err)
	require.Equal(t, []string{"auth.live.test", "pending.live.test"}, verified)
	verified, err = store.VerifiedAuthHostnames(ctx, suspID)
	require.NoError(t, err)
	require.Equal(t, []string{"auth.susp.test"}, verified, "a suspended project's domains are read the same way")
	_, err = store.CreateProjectAuthDomain(ctx, &ProjectAuthDomain{ProjectID: projID, Hostname: "Later.Live.Test"})
	require.NoError(t, err)
	verified, err = store.VerifiedAuthHostnames(ctx, projID)
	require.NoError(t, err)
	require.Equal(t, []string{"auth.live.test", "pending.live.test"}, verified, "an unverified domain is not one")
	none, err := store.VerifiedAuthHostnames(ctx, "no-such-project")
	require.NoError(t, err)
	require.Empty(t, none)

	// Another project's verified domain at or under a name is found, whatever
	// that project's status; the project's own, an unverified one, and a name
	// that merely ends the same are not.
	for name, tc := range map[string]struct {
		project, domain string
		want            bool
	}{
		"a parent of another project's domain":   {projID, "susp.test", true},
		"another project's domain itself":        {projID, "auth.susp.test", true},
		"in another case":                        {projID, "AUTH.Susp.Test", true},
		"a parent of an active project's domain": {suspID, "live.test", true},
		"a project's own domain":                 {suspID, "auth.susp.test", false},
		"a parent of only its own domain":        {projID, "live.test", false},
		"a name that only ends the same":         {projID, "usp.test", false},
		"a child of another project's domain":    {projID, "x.auth.susp.test", false},
		"an unverified domain":                   {suspID, "later.live.test", false},
		"a pattern is not a pattern":             {projID, "%", false},
		"an underscore is not a pattern":         {projID, "_uth.susp.test", false},
		"a name no project has anything under":   {projID, "globex.test", false},
		"a parent of another project's unproven": {suspID, "pending.live", false},
	} {
		got, err := store.AnotherProjectVerifiedUnder(ctx, tc.project, tc.domain)
		require.NoError(t, err, name)
		require.Equal(t, tc.want, got, name)
	}

	// A project whose own rp_id covers another project's verified domain
	// resolves flagged, and one whose rp_id covers only its own does not, so
	// a domain another project verifies later stops its passkeys; the lookup
	// runs only for a project that names an rp_id.
	passkeyProject := func(name, rpID, host string) *service.ResolvedProject {
		id, err := store.createProject(ctx, &Project{
			StorageScopeID: "scope-" + name, Name: name,
			ConfigJSON: `{"passkey":{"rp_id":"` + rpID + `","origin":"https://` + host + `"}}`,
		})
		require.NoError(t, err)
		_, err = store.CreateProjectAuthDomain(ctx, &ProjectAuthDomain{
			ProjectID: id, Hostname: host, IsPrimary: true, VerifiedAtMs: 1,
		})
		require.NoError(t, err)
		resolved, err := store.ResolveByHostname(ctx, host)
		require.NoError(t, err)
		require.NotNil(t, resolved)
		return resolved
	}
	require.True(t, passkeyProject("covers", "live.test", "auth.covers.live.test").PasskeyRPIDShared, "live.test covers another project's auth.live.test")
	require.False(t, passkeyProject("alone", "alone.test", "auth.alone.test").PasskeyRPIDShared)
	require.False(t, hosted.PasskeyRPIDShared, "a project with no rp_id is not looked up")
}

// TestPrimaryAuthDomainPolicy_Smoke runs the verified-auth-domain policy body
// against a live Postgres pointed to by GATEWAY_TEST_POSTGRES_DSN (CI's
// coverage job), skipping when unset. The dockerpostgres container test runs
// the same body locally.
func TestPrimaryAuthDomainPolicy_Smoke(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping primary auth-domain policy smoke test")
	}
	runPrimaryAuthDomainPolicySmoke(t, dsn)
}

// runPrimaryAuthDomainPolicySmoke pins the verified-auth-domain requirement:
// an UNVERIFIED is_primary custom domain must NOT become a resolved project's
// PrimaryAuthDomain when requireVerifiedAuthDomain is true (the safe default,
// so it never drives branded link URLs), but DOES when a deployer opts out by
// setting it false. The resolution path itself (which project a host maps to)
// is asserted by runProjectResolverSmoke; this body isolates the
// link-building primary-domain selection the review gate flagged.
func runPrimaryAuthDomainPolicySmoke(t *testing.T, dsn string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	require.NoError(t, truncateAll(ctx, dsn))

	// Seed once with the default store, then read back through stores built
	// under each policy. The seeding store's policy is irrelevant to writes.
	seed := newProjectStore(ctx, t, dsn)
	projID, err := seed.createProject(ctx, &Project{StorageScopeID: "scope-policy", Name: "Policy"})
	require.NoError(t, err)
	_, err = seed.createProjectCredential(ctx, &ProjectCredential{
		ProjectID: projID, Kind: "publishable", PublicID: "pk_policy",
	})
	require.NoError(t, err)
	// is_primary but UNVERIFIED (verified_at_ms = 0): a customer custom domain
	// that has been marked primary but not yet passed DNS verification.
	_, err = seed.CreateProjectAuthDomain(ctx, &ProjectAuthDomain{
		ProjectID: projID, Hostname: "unverified.primary.test", IsPrimary: true,
	})
	require.NoError(t, err)

	// Default policy (require verified): the unverified is_primary host must
	// NOT surface as PrimaryAuthDomain.
	strict := newProjectStoreWith(ctx, t, dsn, true)
	got, err := strict.ResolveByCredential(ctx, "pk_policy")
	require.NoError(t, err)
	require.NotNil(t, got)
	require.Equal(t, projID, got.ID)
	require.Empty(t, got.PrimaryAuthDomain,
		"default policy: an unverified is_primary host must not drive branded links")

	// Opt-out policy (allow unverified): the same host DOES surface.
	lax := newProjectStoreWith(ctx, t, dsn, false)
	got, err = lax.ResolveByCredential(ctx, "pk_policy")
	require.NoError(t, err)
	require.NotNil(t, got)
	require.Equal(t, "unverified.primary.test", got.PrimaryAuthDomain,
		"opt-out policy: an unverified is_primary host drives branded links")

	// Once the host is verified, both policies surface it.
	require.NoError(t, seed.SetProjectAuthDomainVerified(ctx, projID, "unverified.primary.test", 7777))
	got, err = strict.ResolveByCredential(ctx, "pk_policy")
	require.NoError(t, err)
	require.NotNil(t, got)
	require.Equal(t, "unverified.primary.test", got.PrimaryAuthDomain,
		"default policy: a verified is_primary host drives branded links")
}

// runProjectStoreSmoke is the shared driver-specific body: it wipes the
// control-plane tables, builds the store, and asserts every round-trip plus
// every control-plane uniqueness rule from migration 0013. truncateAll runs
// migrations first, so a bare (un-migrated) DSN is fine.
func runProjectStoreSmoke(t *testing.T, dsn string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	require.NoError(t, truncateAll(ctx, dsn))
	store := newProjectStore(ctx, t, dsn)

	// ── project round-trip ──────────────────────────────────────────
	projID, err := store.createProject(ctx, &Project{
		StorageScopeID: "scope-a",
		Name:           "Acme",
		ConfigJSON:     `{"login_methods":["email_otp"]}`,
	})
	require.NoError(t, err)
	require.NotEmpty(t, projID)

	byID, err := store.GetProjectByID(ctx, projID)
	require.NoError(t, err)
	require.NotNil(t, byID)
	require.Equal(t, projID, byID.ID)
	require.Equal(t, "scope-a", byID.StorageScopeID)
	require.Equal(t, "Acme", byID.Name)
	require.Equal(t, "active", byID.Status, "status defaults to active")
	require.JSONEq(t, `{"login_methods":["email_otp"]}`, byID.ConfigJSON)
	require.NotZero(t, byID.CreatedAtMs)
	require.Equal(t, byID.CreatedAtMs, byID.UpdatedAtMs)

	byScope, err := store.GetProjectByStorageScope(ctx, "scope-a")
	require.NoError(t, err)
	require.NotNil(t, byScope)
	require.Equal(t, projID, byScope.ID)

	// Misses resolve to (nil, nil), never an error.
	miss, err := store.GetProjectByID(ctx, "no-such-project")
	require.NoError(t, err)
	require.Nil(t, miss)
	miss, err = store.GetProjectByStorageScope(ctx, "no-such-scope")
	require.NoError(t, err)
	require.Nil(t, miss)

	// Default config_json is "{}" when omitted.
	bareID, err := store.createProject(ctx, &Project{StorageScopeID: "scope-bare"})
	require.NoError(t, err)
	bare, err := store.GetProjectByID(ctx, bareID)
	require.NoError(t, err)
	require.JSONEq(t, `{}`, bare.ConfigJSON)

	// ── ActiveProjectByID (native-OAuth product→project lookup) ──────
	// An active project resolves to the driver-agnostic service.AdminProject.
	active, err := store.ActiveProjectByID(ctx, projID)
	require.NoError(t, err)
	require.NotNil(t, active)
	require.Equal(t, projID, active.ID)
	require.Equal(t, "scope-a", active.StorageScopeID)
	require.Equal(t, "Acme", active.Name)
	// A miss is (nil, nil), never an error.
	activeMiss, err := store.ActiveProjectByID(ctx, "no-such-project")
	require.NoError(t, err)
	require.Nil(t, activeMiss)
	// A suspended project is treated as a clean miss (not serving).
	suspID, err := store.createProject(ctx, &Project{
		StorageScopeID: "scope-susp-native", Name: "Suspended", Status: "suspended",
	})
	require.NoError(t, err)
	suspMiss, err := store.ActiveProjectByID(ctx, suspID)
	require.NoError(t, err)
	require.Nil(t, suspMiss, "a suspended project must not resolve for native login")
	// Its email branding comes along, so a native sign-in's mail is the project's.
	brandedID, err := store.createProject(ctx, &Project{
		StorageScopeID: "scope-branded-native", Name: "Branded",
		ConfigJSON: `{"branding":{"email_from":"no-reply@acme.test","email_link_base_url":"https://signin.acme.test"}}`,
	})
	require.NoError(t, err)
	branded, err := store.ActiveProjectByID(ctx, brandedID)
	require.NoError(t, err)
	require.NotNil(t, branded)
	require.Equal(t, "no-reply@acme.test", branded.Branding.EmailFrom)
	require.Equal(t, "https://signin.acme.test", branded.Branding.EmailLinkBaseURL)

	// Its auth policy comes along too, on both paths that scope a request, so
	// what a project chose is what its sign-ins read.
	policyID, err := store.createProject(ctx, &Project{
		StorageScopeID: "scope-policy", Name: "Policy",
		ConfigJSON: `{"login":{"source":"host_default","require_verified_email":"off","password_min_length":12,"lockout_seconds":600},` +
			`"sessions":{"access_token_seconds":120},"lifetimes":{"magic_link_seconds":600},"cooldowns":{"email_send_seconds":30}}`,
	})
	require.NoError(t, err)
	policyCred, err := store.createProjectCredential(ctx, &ProjectCredential{ProjectID: policyID, Kind: "publishable", PublicID: "pk_policy"})
	require.NoError(t, err)
	require.NotEmpty(t, policyCred)
	policyActive, err := store.ActiveProjectByID(ctx, policyID)
	require.NoError(t, err)
	require.NotNil(t, policyActive)
	policyResolved, err := store.ResolveByCredential(ctx, "pk_policy")
	require.NoError(t, err)
	require.NotNil(t, policyResolved)
	require.Equal(t, service.IntegrationSourceHostDefault, policyActive.Login.Source)
	require.Equal(t, service.PolicySwitchOff, policyActive.Login.RequireVerifiedEmail)
	require.Equal(t, 12, policyActive.Login.PasswordMinLength)
	require.Equal(t, 600, policyActive.Login.LockoutSeconds)
	require.Equal(t, 120, policyActive.Sessions.AccessTokenSeconds)
	require.Equal(t, 600, policyActive.Lifetimes.MagicLinkSeconds)
	require.Equal(t, 30, policyActive.Cooldowns.EmailSendSeconds)
	require.Equal(t, policyActive.Login, policyResolved.LoginDefaults)
	require.Equal(t, policyActive.Sessions, policyResolved.Sessions)
	require.Equal(t, policyActive.Lifetimes, policyResolved.Lifetimes)
	require.Equal(t, policyActive.Cooldowns, policyResolved.Cooldowns)

	// ── credential round-trip ───────────────────────────────────────
	credID, err := store.createProjectCredential(ctx, &ProjectCredential{
		ProjectID: projID,
		Kind:      "publishable",
		PublicID:  "pk_live_abc",
	})
	require.NoError(t, err)
	require.NotEmpty(t, credID)

	cred, err := store.GetProjectCredentialByPublicID(ctx, "pk_live_abc")
	require.NoError(t, err)
	require.NotNil(t, cred)
	require.Equal(t, credID, cred.ID)
	require.Equal(t, projID, cred.ProjectID)
	require.Equal(t, "publishable", cred.Kind)
	require.Equal(t, "active", cred.Status, "status defaults to active")
	require.Zero(t, cred.RevokedAtMs)

	credMiss, err := store.GetProjectCredentialByPublicID(ctx, "pk_nope")
	require.NoError(t, err)
	require.Nil(t, credMiss)

	// Revoke flips status + stamps revoked_at_ms, and is idempotent.
	require.NoError(t, store.RevokeProjectCredential(ctx, projID, credID, 0))
	cred, err = store.GetProjectCredentialByPublicID(ctx, "pk_live_abc")
	require.NoError(t, err)
	require.Equal(t, "revoked", cred.Status)
	require.NotZero(t, cred.RevokedAtMs)
	firstRevoked := cred.RevokedAtMs
	require.NoError(t, store.RevokeProjectCredential(ctx, projID, credID, 0),
		"re-revoking is a no-op, not an error")
	cred, err = store.GetProjectCredentialByPublicID(ctx, "pk_live_abc")
	require.NoError(t, err)
	require.Equal(t, firstRevoked, cred.RevokedAtMs, "second revoke does not move the timestamp")
	// An unknown credential, or one owned by a different project, is
	// NotFound — a mistyped id must never read as a successful revocation.
	require.ErrorIs(t, store.RevokeProjectCredential(ctx, projID, "no-such-cred", 0), service.ErrNotFound)
	require.ErrorIs(t, store.RevokeProjectCredential(ctx, "other-project", credID, 0), service.ErrNotFound)

	// ── auth-domain round-trip ──────────────────────────────────────
	// Seeded verified (verified_at_ms > 0) so it resolves; the verified
	// filter is exercised separately in runProjectResolverSmoke.
	primaryID, err := store.CreateProjectAuthDomain(ctx, &ProjectAuthDomain{
		ProjectID:    projID,
		Hostname:     "auth.acme.test",
		IsPrimary:    true,
		VerifiedAtMs: 1,
	})
	require.NoError(t, err)
	require.NotEmpty(t, primaryID)

	secondaryID, err := store.CreateProjectAuthDomain(ctx, &ProjectAuthDomain{
		ProjectID:    projID,
		Hostname:     "login.acme.test",
		VerifiedAtMs: 1,
	})
	require.NoError(t, err)
	require.NotEmpty(t, secondaryID)

	// Case-insensitive Host → project resolution (verified domains only).
	resolved, err := store.GetProjectByAuthHostname(ctx, "AUTH.ACME.TEST")
	require.NoError(t, err)
	require.NotNil(t, resolved)
	require.Equal(t, projID, resolved.ID)

	hostMiss, err := store.GetProjectByAuthHostname(ctx, "unknown.test")
	require.NoError(t, err)
	require.Nil(t, hostMiss)

	// Listing is primary-first.
	domains, err := store.ListProjectAuthDomains(ctx, projID)
	require.NoError(t, err)
	require.Len(t, domains, 2)
	require.Equal(t, primaryID, domains[0].ID)
	require.True(t, domains[0].IsPrimary)
	require.Equal(t, secondaryID, domains[1].ID)
	require.False(t, domains[1].IsPrimary)

	// Unknown project lists empty.
	none, err := store.ListProjectAuthDomains(ctx, "no-such-project")
	require.NoError(t, err)
	require.Empty(t, none)

	// ── uniqueness rules (migration 0013) ───────────────────────────

	// Duplicate storage_scope_id → ErrAlreadyExists (projects_storage_scope_uidx).
	_, err = store.createProject(ctx, &Project{StorageScopeID: "scope-a", Name: "Dup"})
	require.ErrorIs(t, err, service.ErrAlreadyExists, "duplicate storage_scope_id must conflict")

	// Duplicate credential public_id → ErrAlreadyExists
	// (project_credentials_public_id_uidx), even across projects.
	_, err = store.createProjectCredential(ctx, &ProjectCredential{
		ProjectID: bareID,
		Kind:      "secret",
		PublicID:  "pk_live_abc",
	})
	require.ErrorIs(t, err, service.ErrAlreadyExists, "duplicate public_id must conflict")

	// Duplicate hostname (case-insensitive) → ErrAlreadyExists
	// (project_auth_domains_hostname_uidx).
	_, err = store.CreateProjectAuthDomain(ctx, &ProjectAuthDomain{
		ProjectID: bareID,
		Hostname:  "AUTH.acme.TEST",
	})
	require.ErrorIs(t, err, service.ErrAlreadyExists, "duplicate hostname must conflict")

	// Second is_primary for the same project → ErrAlreadyExists
	// (project_auth_domains_primary_uidx, partial unique WHERE is_primary).
	_, err = store.CreateProjectAuthDomain(ctx, &ProjectAuthDomain{
		ProjectID: projID,
		Hostname:  "second-primary.acme.test",
		IsPrimary: true,
	})
	require.ErrorIs(t, err, service.ErrAlreadyExists, "a second primary auth-domain must conflict")

	// A primary IS allowed for a DIFFERENT project (the partial unique is
	// per-project, not global).
	_, err = store.CreateProjectAuthDomain(ctx, &ProjectAuthDomain{
		ProjectID: bareID,
		Hostname:  "auth.bare.test",
		IsPrimary: true,
	})
	require.NoError(t, err, "a primary auth-domain is allowed once per project")

	// ── argument validation (no container round-trip needed, but kept
	// here so the store's guards are covered alongside the live path) ──
	_, err = store.createProject(ctx, &Project{})
	require.ErrorIs(t, err, service.ErrInvalidArgument)
	_, err = store.createProjectCredential(ctx, &ProjectCredential{ProjectID: projID, Kind: "secret"})
	require.ErrorIs(t, err, service.ErrInvalidArgument)
	_, err = store.CreateProjectAuthDomain(ctx, &ProjectAuthDomain{ProjectID: projID})
	require.ErrorIs(t, err, service.ErrInvalidArgument)
	require.Error(t, store.RevokeProjectCredential(ctx, projID, "", 0),
		"revoke with a blank credential id is an argument error")
	require.Error(t, store.RevokeProjectCredential(ctx, "", credID, 0),
		"revoke with a blank project id is an argument error")
}
