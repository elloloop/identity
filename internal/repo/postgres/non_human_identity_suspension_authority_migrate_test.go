package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// nonHumanIdentitySignInVersion is the migration that creates
// non_human_identity_states, with the authority an identity was suspended
// with (suspended_authority).
const nonHumanIdentitySignInVersion = 79

// TestNonHumanIdentitySuspendedAuthorityMigration: 0079, run by a role under
// forced row-level security, adds suspended_authority to the states table,
// not null and 0 by default, held to the six authorities by a check. The
// column is cleared by the trigger that notes an identity active again (so no
// writer of the status can leave a suspension's authority on an active
// account), and what one project records is not another's. The migration
// rolls back and applies again.
func TestNonHumanIdentitySuspendedAuthorityMigration(t *testing.T) {
	adminDSN := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if adminDSN == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	dsn := ownedScratchDatabase(ctx, t, adminDSN)
	source, err := iofs.New(migrationFS, "migrations")
	require.NoError(t, err)
	defer func() { _ = source.Close() }()
	previous, err := source.Prev(nonHumanIdentitySignInVersion)
	require.NoError(t, err)
	migrateToVersion(t, dsn, previous)
	migrateToVersion(t, dsn, nonHumanIdentitySignInVersion)
	conn, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	d := machineRemovalDB{ctx: ctx, t: t, conn: conn}

	const (
		sweep, operator = 1, 5
		projectAdmin    = 4
	)
	seed := func(project string) {
		t.Helper()
		d.exec(`INSERT INTO projects(id,storage_scope_id,created_at_ms,updated_at_ms) VALUES($1,$1,1,1)`, project)
		d.scope(project)
		d.exec(`INSERT INTO users(id,project_id,email,password_hash,created_at_ms,updated_at_ms) VALUES($2,$1,$3,'hash-1',1,1)`,
			project, project+"-human", project+"-human@example.test")
		d.exec(`INSERT INTO users(id,project_id,email,kind,owner_user_id,created_at_ms,updated_at_ms) VALUES($2,$1,$3,'agent',$4,1,1)`,
			project, project+"-identity", project+"-identity@example.test", project+"-human")
		d.exec(`INSERT INTO non_human_identity_states(project_id,identity_id) VALUES($1,$2)`, project, project+"-identity")
	}
	authority := func(project string) int {
		t.Helper()
		d.scope(project)
		return d.count(`SELECT suspended_authority FROM non_human_identity_states WHERE project_id=$1 AND identity_id=$2`, project, project+"-identity")
	}
	seed("acme")
	seed("other")

	require.Equal(t, 1, d.count(`SELECT count(*) FROM information_schema.columns
		WHERE table_schema=current_schema() AND table_name='non_human_identity_states' AND column_name='suspended_authority'
		  AND data_type='smallint' AND is_nullable='NO' AND column_default='0'`))
	require.Zero(t, authority("acme"), "a row starts with no authority recorded")

	// The check holds the column to the authorities there are.
	d.scope("acme")
	for _, bad := range []int{-1, 6} {
		_, err := d.conn.Exec(ctx, `UPDATE non_human_identity_states SET suspended_authority=$3 WHERE project_id=$1 AND identity_id=$2`, "acme", "acme-identity", bad)
		require.Error(t, err, "an authority of %d", bad)
	}
	for _, good := range []int{sweep, projectAdmin, operator} {
		d.exec(`UPDATE non_human_identity_states SET suspended_authority=$3 WHERE project_id=$1 AND identity_id=$2`, "acme", "acme-identity", good)
		require.Equal(t, good, authority("acme"))
	}

	// Any write that makes the account active again clears it, in the
	// statement that does, and only for that account.
	d.scope("other")
	d.exec(`UPDATE non_human_identity_states SET suspended_authority=$3 WHERE project_id=$1 AND identity_id=$2`, "other", "other-identity", projectAdmin)
	d.scope("acme")
	d.exec(`UPDATE users SET status='deactivated' WHERE project_id=$1 AND id=$2`, "acme", "acme-identity")
	require.Equal(t, operator, authority("acme"), "a suspension does not clear what was recorded with it")
	d.exec(`UPDATE users SET status='active' WHERE project_id=$1 AND id=$2`, "acme", "acme-identity")
	require.Zero(t, authority("acme"), "an active account records no authority")
	require.Equal(t, projectAdmin, authority("other"), "a reactivation in one project cleared another's")

	// A row the trigger creates, for an account that had none, starts at 0.
	d.exec(`DELETE FROM non_human_identity_states WHERE project_id=$1 AND identity_id=$2`, "acme", "acme-identity")
	d.exec(`UPDATE users SET status='deactivated' WHERE project_id=$1 AND id=$2`, "acme", "acme-identity")
	d.exec(`UPDATE users SET status='active' WHERE project_id=$1 AND id=$2`, "acme", "acme-identity")
	require.Zero(t, authority("acme"))

	// Rolled back, the table is gone with it, and it applies again.
	migrateToVersion(t, dsn, previous)
	require.Zero(t, d.count(`SELECT count(*) FROM pg_class WHERE relname='non_human_identity_states'`))
	migrateToVersion(t, dsn, nonHumanIdentitySignInVersion)
	d.scope("acme")
	// 0079 writes a states row for every identity it finds, with no
	// authority recorded.
	require.Equal(t, 1, d.count(`SELECT count(*) FROM non_human_identity_states WHERE project_id='acme' AND identity_id='acme-identity'`))
	require.Zero(t, authority("acme"))
}
