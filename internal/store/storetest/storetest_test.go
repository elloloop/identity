package storetest_test

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

func scan[T any](ctx context.Context, t *testing.T, db *store.DB, sql string, args ...any) T {
	t.Helper()
	var v T
	require.NoError(t, db.QueryRow(ctx, sql, args...).Scan(&v))
	return v
}

func addGroup(ctx context.Context, db *store.DB, name string) error {
	_, err := db.Exec(ctx, `INSERT INTO groups (id, project_id, name, created_at_ms, updated_at_ms) VALUES ($1 || $2, $1, $2, 1, 1)`,
		identity.ProjectOf(ctx).ID, name)
	return err
}

const (
	countGroups = `SELECT count(*) FROM groups`
	database    = `SELECT current_database()::text`
	version     = `SELECT version FROM schema_migrations`
)

func TestNew(t *testing.T) {
	t.Parallel()
	db, one := storetest.New(t)
	same, two := storetest.New(t)
	own, three := storetest.New(t, func(c *pgxpool.Config) { c.MaxConns = 1 })

	require.NoError(t, addGroup(one, db, "a"))
	assert.Equal(t, 1, scan[int](one, t, db, countGroups))
	assert.Zero(t, scan[int](two, t, same, countGroups), "a test sees nothing of another")
	assert.Zero(t, scan[int](three, t, own, countGroups))
	assert.Equal(t, scan[string](one, t, db, database), scan[string](three, t, own, database), "all share one database")
	newest := storetest.Newest(t)
	assert.Equal(t, newest, scan[uint](one, t, db, version))
}

// aboveProjects are the tables without row security: those whose rows are found before the project of a call is known,
// or that stand above every project.
var aboveProjects = []string{
	"domain_attempts", "domains", "login_policies", "managed_help_notices", "native_product_claims",
	"platform_admin_grants", "project_auth_domains", "project_credentials", "project_members", "project_owner_admissions",
	"projects", "schema_migrations", "tenant_invitations", "tenant_member_removals", "tenant_memberships", "tenants",
	"upgrade_steps",
}

func TestRowsAreHeldToTheirProject(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)

	assert.False(t, scan[bool](ctx, t, db, `SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user`),
		"row security does not bind the role of the tests")
	assert.Equal(t, aboveProjects, scan[[]string](ctx, t, db, `
		SELECT array_agg(c.relname::text ORDER BY c.relname::text) FROM pg_class c
		WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p')
			AND NOT (c.relrowsecurity AND c.relforcerowsecurity AND EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid))`))
	assert.Empty(t, scan[[]string](ctx, t, db, `
		SELECT coalesce(array_agg(p.polrelid::regclass::text), '{}') FROM pg_policy p
		WHERE pg_get_expr(p.polqual, p.polrelid) NOT LIKE '%project_id = current_setting(''app.current_project_id''%'`),
		"a policy that compares something else")
}

func TestAt(t *testing.T) {
	t.Parallel()
	newest := storetest.Newest(t)
	db, migrate := storetest.At(t, newest-1)
	ctx := storetest.Project(t, db)
	require.NoError(t, addGroup(ctx, db, "a"))
	assert.Equal(t, newest-1, scan[uint](ctx, t, db, version))

	require.NoError(t, migrate(newest))
	assert.Equal(t, newest, scan[uint](ctx, t, db, version))
	assert.Equal(t, 1, scan[int](ctx, t, db, countGroups), "what was there is still there")
	require.NoError(t, migrate(newest), "it is there already")
	require.NoError(t, migrate(newest-1))
	assert.Equal(t, newest-1, scan[uint](ctx, t, db, version))
	require.Error(t, migrate(newest+1), "no such version")

	other, _ := storetest.At(t, newest-1)
	assert.NotEqual(t, scan[string](ctx, t, db, database), scan[string](storetest.Project(t, other), t, other, database))
}

func TestAtDropsItsDatabase(t *testing.T) {
	t.Parallel()
	newest := storetest.Newest(t)
	var names []string
	t.Run("a test", func(t *testing.T) {
		at, _ := storetest.At(t, newest)
		conn, err := pgx.Connect(t.Context(), storetest.DSN(t))
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close(context.Background()) })
		var name string
		require.NoError(t, conn.QueryRow(t.Context(), database).Scan(&name))
		names = []string{scan[string](storetest.Project(t, at), t, at, database), name}
	})
	require.Len(t, names, 2)
	assert.NotEqual(t, names[0], names[1])
	db, ctx := storetest.New(t)
	assert.Zero(t, scan[int](ctx, t, db, `SELECT count(*) FROM pg_database WHERE datname = ANY($1)`, names))
}

func TestAccounts(t *testing.T) {
	t.Parallel()
	newest := storetest.Newest(t)
	db, _ := storetest.At(t, min(newest, 99))
	ctx := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 1000)
	assert.Equal(t, 1000, scan[int](ctx, t, db, `SELECT count(*) FROM users`))
	assert.Equal(t, 900, scan[int](ctx, t, db, `SELECT count(*) FROM users WHERE email <> '' AND email_verified`))
	assert.Equal(t, 300, scan[int](ctx, t, db, `SELECT count(*) FROM users WHERE phone_number <> '' AND phone_verified`))
	assert.Equal(t, "user7@example.com", scan[string](ctx, t, db, `SELECT email FROM users WHERE id = $1`, storetest.AccountID(ctx, 7)))
}

func TestAccountsHaveNoIdentifiers(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 20)
	project := identity.ProjectOf(ctx).ID
	assert.Equal(t, 20, scan[int](ctx, t, db, `SELECT count(*) FROM users WHERE project_id = $1 AND email = '' AND phone_number = ''
		AND NOT email_verified AND NOT phone_verified`, project))
	assert.Zero(t, scan[int](ctx, t, db, `SELECT count(*) FROM identifiers WHERE project_id = $1`, project))
	assert.Equal(t, "Person 7", scan[string](ctx, t, db, `SELECT name FROM users WHERE id = $1`, storetest.AccountID(ctx, 7)))
}

func TestAddress(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 1)
	alice := storetest.AccountID(ctx, 1)

	id := storetest.Address(ctx, t, db, alice, "alice@acme.example", 7)
	held, err := store.NewIdentifiers(db).Of(ctx, alice)
	require.NoError(t, err)
	assert.Equal(t, []identity.Identifier{{
		ID: id, ProjectID: identity.ProjectOf(ctx).ID, UserID: alice, Kind: identity.KindEmail, Value: "alice@acme.example",
		Address: "alice@acme.example", Domain: "acme.example", Use: identity.ForSignIn, IsMain: true,
		State: identity.IdentifierActive, AddedAtMs: 7, ProvedAtMs: 7,
	}}, held)
}

func TestAConnectionWaitsForRoom(t *testing.T) {
	t.Parallel()
	ctx, address := t.Context(), storetest.DSN(t)
	first, err := storetest.ConnectTo(ctx, address)
	require.NoError(t, err)
	var name string
	var free bool
	require.NoError(t, first.QueryRow(ctx, `SELECT current_database(), rolsuper FROM pg_roles WHERE rolname = session_user`).Scan(&name, &free))
	if free {
		_ = first.Close(ctx)
		t.Skip("a superuser is let in past every limit")
	}
	_, err = first.Exec(ctx, "ALTER DATABASE "+pgx.Identifier{name}.Sanitize()+" CONNECTION LIMIT 1")
	require.NoError(t, err)

	short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	_, err = storetest.ConnectTo(short, address)
	require.Error(t, err, "the first still has the only one there is")

	left := make(chan error, 1)
	time.AfterFunc(300*time.Millisecond, func() { left <- first.Close(context.WithoutCancel(ctx)) })
	second, err := storetest.ConnectTo(ctx, address)
	require.NoError(t, err)
	require.NoError(t, <-left)
	require.NoError(t, second.Close(ctx))
}

func TestNobodyWaitsForAServerThatHangsUp(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	server, err := new(net.ListenConfig).Listen(ctx, "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.Close() })
	var calls atomic.Int32
	go func() {
		for {
			conn, err := server.Accept()
			if err != nil {
				return
			}
			calls.Add(1)
			_ = conn.Close()
		}
	}()

	began := time.Now()
	_, err = storetest.ConnectTo(ctx, "postgres://somebody@"+server.Addr().String()+"/any?sslmode=disable")
	require.Error(t, err)
	assert.Less(t, time.Since(began), 3*time.Second, "a server that is full is waited for some ten seconds")
	assert.Positive(t, calls.Load())
}

func TestTemplateIsNamedByWhatItHolds(t *testing.T) {
	t.Parallel()
	same, again, older, other, changed := storetest.Digests()
	assert.Equal(t, same, again)
	for _, name := range []string{older, other, changed} {
		assert.NotEqual(t, same, name)
	}
}

func TestMigrationsThatAreStoppedAreAnError(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, storetest.Migrate(ctx, t, 1), context.Canceled)
}

func TestDSNFor(t *testing.T) {
	t.Parallel()
	for _, address := range []string{
		"postgres://alice:p%40ss@db.example.com:5433/first?sslmode=disable&connect_timeout=3",
		"postgresql://alice:p%40ss@db.example.com:5433/?dbname=first&sslmode=disable&connect_timeout=3",
		`host=db.example.com port=5433 user=alice password='p@ss' dbname=first sslmode=disable connect_timeout=3`,
	} {
		for _, role := range []string{"", "owner"} {
			config, err := pgx.ParseConfig(storetest.DSNFor(address, "second", role))
			require.NoError(t, err)
			assert.Equal(t, "db.example.com", config.Host)
			assert.EqualValues(t, 5433, config.Port)
			assert.Equal(t, "alice", config.User)
			assert.Equal(t, "p@ss", config.Password)
			assert.Equal(t, "second", config.Database)
			assert.Equal(t, 3*time.Second, config.ConnectTimeout)
			assert.Equal(t, role, config.RuntimeParams["role"])
		}
	}
}

func TestDSNTakesOnARole(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	role, name := scan[string](ctx, t, db, `SELECT current_user::text`), scan[string](ctx, t, db, database)
	conn, err := pgx.Connect(t.Context(), storetest.DSNFor(storetest.DSN(t), name, role))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	var got string
	require.NoError(t, conn.QueryRow(t.Context(), `SELECT current_setting('role')`).Scan(&got))
	assert.Equal(t, role, got)
}

func TestHiddenTellsNoAddress(t *testing.T) {
	t.Parallel()
	_, err := pgx.ParseConfig("postgres://alice:secret@db.example.com:port/first")
	require.Error(t, err)
	assert.NotContains(t, storetest.Hidden(err).Error(), "example.com")
	assert.EqualError(t, storetest.Hidden(errors.New("alice")), "*errors.errorString")
}

func TestDropAllDropsItsOwnAlone(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	there := func(name string) bool {
		return scan[bool](ctx, t, db, `SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)`, name)
	}
	name, err := storetest.NewDatabase(ctx)
	require.NoError(t, err)
	run, err := storetest.RunPrefix()
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(name, run))
	require.True(t, there(name))
	open, err := pgx.Connect(ctx, storetest.DSNFor(storetest.DSN(t), name, ""))
	require.NoError(t, err)
	require.NoError(t, storetest.DropAll(ctx, name), "somebody is still connected to it")
	require.Error(t, open.Ping(ctx))
	assert.False(t, there(name))
	assert.True(t, there(scan[string](ctx, t, db, database)))
}

// crashSetting makes TestCrash end its process as a mistake in a test does.
const crashSetting = "IDENTITY_STORETEST_CRASH"

func TestCrash(t *testing.T) {
	t.Parallel()
	how := os.Getenv(crashSetting)
	if how == "" {
		t.Skip("run by TestMainDropsTheDatabasesOfACrash")
	}
	db, ctx := storetest.New(t)
	t.Logf("database %s.", scan[string](ctx, t, db, database))
	switch how {
	case "panic":
		panic("a mistake in a test")
	case "exit":
		os.Exit(3)
	case "timeout":
		<-ctx.Done()
	case "fail":
		t.Fail()
	}
}

func TestMainDropsTheDatabasesOfACrash(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	for how, code := range map[string]int{"panic": 2, "exit": 3, "timeout": 2, "fail": 1, "pass": 0} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			self, err := os.Executable()
			require.NoError(t, err)
			run := exec.CommandContext(ctx, self, "-test.run=^TestCrash$", "-test.v", "-test.timeout=20s") //nolint:gosec // G204: this very program.
			run.Env = append(run.Environ(), crashSetting+"="+how)
			out, err := run.CombinedOutput()
			if code == 0 {
				require.NoError(t, err)
			} else {
				var exit *exec.ExitError
				require.ErrorAs(t, err, &exit)
				assert.Equal(t, code, exit.ExitCode())
			}
			if how == "exit" { // Its log went with it.
				return
			}
			_, after, found := strings.Cut(string(out), "database ")
			require.True(t, found, "the test did not get to its database")
			name, _, _ := strings.Cut(after, ".")
			require.True(t, strings.HasPrefix(name, "identity_store_run_"), name)
			assert.False(t, scan[bool](ctx, t, db, `SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)`, name))
		})
	}
}
