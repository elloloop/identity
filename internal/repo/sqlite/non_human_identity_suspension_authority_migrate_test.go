package sqlite

import (
	"context"
	"testing"

	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/stretchr/testify/require"
)

// nonHumanIdentitySignInVersion creates non_human_identity_states, with the
// authority an identity was suspended with (suspended_authority); the rename
// at nonHumanIdentityRenameVersion re-creates the trigger that clears it.
const nonHumanIdentitySignInVersion = 38

// TestNonHumanIdentitySuspendedAuthorityMigration: 0038 adds
// suspended_authority to the states table, not null and 0 by default, held to
// the six authorities by a check, and the trigger that notes an identity
// active again clears it. The rename, which re-creates that trigger under the
// new kind, and its rollback keep it clearing, and 0038 itself rolls back and
// applies again.
func TestNonHumanIdentitySuspendedAuthorityMigration(t *testing.T) {
	t.Parallel()
	repo := newTestRepo(t, "acme")
	d := machineRemovalDB{t: t, repo: repo}
	source, err := iofs.New(migrationFS, "migrations")
	require.NoError(t, err)
	previous, err := source.Prev(nonHumanIdentitySignInVersion)
	require.NoError(t, err)

	const (
		sweep, projectAdmin, operator = 1, 4, 5
	)
	authority := func(id string) int {
		t.Helper()
		return d.count(`SELECT suspended_authority FROM non_human_identity_states WHERE project_id='acme' AND identity_id=$1`, id)
	}
	// reactivation is the cycle that must clear it, at whichever schema
	// version the database is at: the identity is suspended with an authority,
	// then made active again.
	reactivation := func(id string, by int) {
		t.Helper()
		d.exec(`UPDATE users SET status='deactivated' WHERE id=$1`, id)
		d.exec(`INSERT INTO non_human_identity_states(project_id,identity_id,suspended_authority) VALUES('acme',$1,$2)
			ON CONFLICT (project_id,identity_id) DO UPDATE SET suspended_authority=excluded.suspended_authority`, id, by)
		require.Equal(t, by, authority(id))
		d.exec(`UPDATE users SET status='active' WHERE id=$1`, id)
		require.Zero(t, authority(id), "an active account records no authority")
	}

	migrateTo(t, repo.db.db, previous)
	migrateTo(t, repo.db.db, nonHumanIdentitySignInVersion)
	d.exec(`INSERT INTO users(id,project_id,email,password_hash,created_at_ms,updated_at_ms) VALUES ('human','acme','human@example.test','hash-1',1,1)`)
	d.exec(`INSERT INTO users(id,project_id,email,kind,owner_user_id,created_at_ms,updated_at_ms) VALUES ('first','acme','first@example.test','agent','human',1,1),('second','acme','second@example.test','agent','human',1,1)`)
	d.exec(`INSERT INTO non_human_identity_states(project_id,identity_id) VALUES('acme','first')`)
	require.Zero(t, authority("first"), "a row starts with no authority recorded")

	for _, bad := range []int{-1, 6} {
		_, err := repo.db.Exec(context.Background(), `UPDATE non_human_identity_states SET suspended_authority=$1 WHERE identity_id='first'`, bad)
		require.Error(t, err, "an authority of %d", bad)
	}
	reactivation("first", operator)
	reactivation("first", sweep)
	// A row the trigger creates for an account that had none starts at 0.
	d.exec(`UPDATE users SET status='deactivated' WHERE id='second'`)
	d.exec(`UPDATE users SET status='active' WHERE id='second'`)
	require.Zero(t, authority("second"))

	// The rename re-creates the trigger, and its rollback does again.
	migrateTo(t, repo.db.db, nonHumanIdentityRenameVersion)
	reactivation("first", projectAdmin)
	migrateTo(t, repo.db.db, nonHumanIdentityRenameVersion-1)
	reactivation("first", projectAdmin)
	migrateTo(t, repo.db.db, nonHumanIdentityRenameVersion)

	// 0038 rolled back takes the table with it, and applies again.
	migrateTo(t, repo.db.db, previous)
	require.Zero(t, d.count(`SELECT count(*) FROM sqlite_master WHERE name='non_human_identity_states'`))
	migrateTo(t, repo.db.db, nonHumanIdentitySignInVersion)
	// 0038 writes a states row for every identity it finds, with no
	// authority recorded.
	require.Equal(t, 1, d.count(`SELECT count(*) FROM non_human_identity_states WHERE project_id='acme' AND identity_id='first'`))
	require.Zero(t, authority("first"))
}
