package postgres

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// ownedScratchDatabase creates a database owned by a role that is neither a
// superuser nor exempt from row-level security, and returns a DSN that signs
// in as that role. Migrations and statements run through it meet FORCE ROW
// LEVEL SECURITY as a deployment's migrating role does. Where the role of
// adminDSN is such a role itself, the database is that role's own.
func ownedScratchDatabase(ctx context.Context, t *testing.T, adminDSN string) string {
	t.Helper()
	const password = "machine_removal_pw"
	suffix := time.Now().UnixNano()
	role := fmt.Sprintf("machine_removal_role_%d", suffix)
	database := fmt.Sprintf("machine_removal_db_%d", suffix)
	admin, err := pgx.Connect(ctx, adminDSN)
	require.NoError(t, err)
	defer func() { _ = admin.Close(ctx) }()
	create := `CREATE DATABASE ` + database
	bound := boundByRowSecurity(ctx, t, admin)
	if !bound {
		_, err = admin.Exec(ctx, fmt.Sprintf(`CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS`, role, password))
		require.NoError(t, err)
		create += ` OWNER ` + role
	}
	_, err = admin.Exec(ctx, create)
	require.NoError(t, err)
	t.Cleanup(func() {
		dropCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		c, err := pgx.Connect(dropCtx, adminDSN)
		if err != nil {
			t.Logf("drop scratch database %s: %v", database, err)
			return
		}
		defer func() { _ = c.Close(dropCtx) }()
		for _, drop := range []string{`DROP DATABASE IF EXISTS ` + database + ` WITH (FORCE)`, `DROP ROLE IF EXISTS ` + role} {
			if _, err := c.Exec(dropCtx, drop); err != nil {
				t.Logf("%s: %v", drop, err)
			}
		}
	})
	u, err := url.Parse(adminDSN)
	require.NoError(t, err)
	if !bound {
		u.User = url.UserPassword(role, password)
	}
	u.Path = "/" + database
	return u.String()
}

// boundByRowSecurity says whether the role of conn is neither a superuser nor
// exempt from row-level security.
func boundByRowSecurity(ctx context.Context, t *testing.T, conn *pgx.Conn) bool {
	t.Helper()
	var bound bool
	require.NoError(t, conn.QueryRow(ctx, `SELECT NOT rolsuper AND NOT rolbypassrls FROM pg_roles WHERE rolname = current_user`).Scan(&bound))
	return bound
}

// machineRemovalDB is one connection of the owning role, driven in SQL at
// whatever schema version the test has migrated the database to.
type machineRemovalDB struct {
	ctx  context.Context
	t    *testing.T
	conn *pgx.Conn
}

func (d machineRemovalDB) exec(query string, args ...any) {
	d.t.Helper()
	_, err := d.conn.Exec(d.ctx, query, args...)
	require.NoError(d.t, err, query)
}

func (d machineRemovalDB) count(query string, args ...any) int {
	d.t.Helper()
	var n int
	require.NoError(d.t, d.conn.QueryRow(d.ctx, query, args...).Scan(&n), query)
	return n
}

// scope sets the project the connection's data-plane statements see, as the
// driver does for a request.
func (d machineRemovalDB) scope(project string) {
	d.t.Helper()
	d.exec(`SELECT set_config('app.current_project_id', $1, false)`, project)
}

// TestAgentMachineMigrationRoundTrip: 0042, which added agent machines, still
// applies and rolls back.
func TestAgentMachineMigrationRoundTrip(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	scratch := createScratchDatabase(ctx, t, dsn)
	source, err := iofs.New(migrationFS, "migrations")
	require.NoError(t, err)
	defer func() { _ = source.Close() }()
	previous, err := source.Prev(42)
	require.NoError(t, err)
	migrateToVersion(t, scratch, previous)
	raw, err := pgx.Connect(ctx, scratch)
	require.NoError(t, err)
	defer func() { _ = raw.Close(ctx) }()
	for _, version := range []uint{42, previous, 42} {
		migrateToVersion(t, scratch, version)
		for _, table := range []string{"agent_machines", "agent_machine_challenges"} {
			var exists bool
			require.NoError(t, raw.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, table).Scan(&exists))
			require.Equal(t, version == 42, exists)
		}
		var registry bool
		require.NoError(t, raw.QueryRow(ctx, `SELECT to_regclass('oauth_clients') IS NOT NULL`).Scan(&registry))
		require.True(t, registry, "delegation rollback must retain native registrations")
	}
}
