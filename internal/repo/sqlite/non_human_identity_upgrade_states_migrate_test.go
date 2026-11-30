package sqlite

import (
	"context"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"
	"github.com/stretchr/testify/require"
)

// The migrations these tests drive: 0036-0037 are v5's last, 0038 creates what
// is kept beside an identity's account, 0040 relabels the kinds and builds the
// index the sweep reads.
const (
	upgradeV5Schema     = 37
	upgradeStatesSchema = 38
	upgradeRenameSchema = 40
)

type identityState struct{ lastActiveAtMs, unownedSinceMs int64 }

func (d machineRemovalDB) states(project string) map[string]identityState {
	d.t.Helper()
	rows, err := d.repo.db.Query(context.Background(), `SELECT identity_id, last_active_at_ms, unowned_since_ms FROM non_human_identity_states WHERE project_id=$1`, project)
	require.NoError(d.t, err)
	defer rows.Close()
	states := map[string]identityState{}
	for rows.Next() {
		var id string
		var s identityState
		require.NoError(d.t, rows.Scan(&id, &s.lastActiveAtMs, &s.unownedSinceMs))
		states[id] = s
	}
	require.NoError(d.t, rows.Err())
	return states
}

// seedV5Project inserts a project and, in it, a human who owns
// <project>-agent and a second human who owns <project>-orphan and is then
// deleted, as a v5 database leaves an agent whose owner's account was deleted:
// still naming it.
func (d machineRemovalDB) seedV5Project(project string, createdAtMs int64) {
	d.t.Helper()
	d.exec(`INSERT INTO projects(id,storage_scope_id,created_at_ms,updated_at_ms) VALUES($1,$1,1,1)`, project)
	d.exec(`INSERT INTO users(id,project_id,email,created_at_ms,updated_at_ms) VALUES($1||'-owner',$1,$1||'-owner@example.test',$2,$2),($1||'-departed',$1,$1||'-departed@example.test',$2,$2)`, project, createdAtMs)
	d.exec(`INSERT INTO users(id,project_id,email,kind,owner_user_id,created_at_ms,updated_at_ms) VALUES
		($1||'-agent',$1,$1||'-agent@example.test','agent',$1||'-owner',$2,$2),
		($1||'-orphan',$1,$1||'-orphan@example.test','agent',$1||'-departed',$2,$2)`, project, createdAtMs)
	d.exec(`DELETE FROM users WHERE project_id=$1 AND id=$1||'-departed'`, project)
}

// TestNonHumanIdentityStatesBackfillMigration is the SQLite side of the
// postgres test of the same name: 0038 writes a state for every agent the
// database holds, with last_active_at_ms of the migration, so the first sweep
// measures dormancy from it and not from the account's creation, and an
// agent whose owner's account was already deleted also has unowned_since_ms
// of the migration. Rolled back, the states go with their table, and applying
// again writes them again.
func TestNonHumanIdentityStatesBackfillMigration(t *testing.T) {
	t.Parallel()
	repo := newTestRepo(t, "acme")
	d := machineRemovalDB{t: t, repo: repo}
	migrateTo(t, repo.db.db, upgradeV5Schema)
	old := time.Now().Add(-120 * 24 * time.Hour).UnixMilli()
	projects := []string{"other", "third"}
	for _, project := range projects {
		d.seedV5Project(project, old)
	}

	before := time.Now().UnixMilli()
	migrateTo(t, repo.db.db, upgradeStatesSchema)
	after := time.Now().UnixMilli()

	backfilled := func() {
		t.Helper()
		for _, project := range projects {
			states := d.states(project)
			require.Len(t, states, 2, "%s: a state for each agent and for no human", project)
			agent, orphan := project+"-agent", project+"-orphan"
			for _, id := range []string{agent, orphan} {
				require.GreaterOrEqual(t, states[id].lastActiveAtMs, before, id)
				require.LessOrEqual(t, states[id].lastActiveAtMs, after, id)
			}
			require.Zero(t, states[agent].unownedSinceMs, "%s: the agent's owner exists", project)
			require.GreaterOrEqual(t, states[orphan].unownedSinceMs, before, "%s: the owner was deleted before the upgrade", project)
			require.LessOrEqual(t, states[orphan].unownedSinceMs, after, "%s: the owner was deleted before the upgrade", project)
		}
	}
	backfilled()

	// A deletion after the upgrade is stamped by the trigger, as before.
	d.exec(`INSERT INTO users(id,project_id,email,created_at_ms,updated_at_ms) VALUES('later','other','later@example.test',1,1)`)
	d.exec(`INSERT INTO users(id,project_id,email,kind,owner_user_id,created_at_ms,updated_at_ms) VALUES('later-agent','other','later-agent@example.test','agent','later',1,1)`)
	d.exec(`DELETE FROM users WHERE project_id='other' AND id='later'`)
	require.NotZero(t, d.states("other")["later-agent"].unownedSinceMs)
	d.exec(`DELETE FROM users WHERE project_id='other' AND id='later-agent'`)

	// What the rename and the validation that follow do not disturb it.
	migrateTo(t, repo.db.db, upgradeRenameSchema)
	backfilled()
	migrateTo(t, repo.db.db, upgradeV5Schema)
	require.Zero(t, d.count(`SELECT count(*) FROM sqlite_master WHERE name='non_human_identity_states'`), "the states go with their table")
	before = time.Now().UnixMilli()
	migrateTo(t, repo.db.db, upgradeRenameSchema)
	after = time.Now().UnixMilli()
	backfilled()
}

// TestNonHumanIdentityRenameRefusesRowsOutsideTheV5Rules is the SQLite side of
// the postgres test of the same name. v5's CHECKs forbid these rows, so they
// can only have been written with checks off; 0040 stops, changing nothing,
// and its error carries the query that finds them and what to do, instead of
// relabelling an ownerless agent as a human. Repaired, the upgrade applies,
// and rolled back, the kinds are v5's.
func TestNonHumanIdentityRenameRefusesRowsOutsideTheV5Rules(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	repo := newTestRepo(t, "acme")
	d := machineRemovalDB{t: t, repo: repo}
	migrateTo(t, repo.db.db, upgradeRenameSchema-1)
	d.exec(`INSERT INTO users(id,project_id,email,created_at_ms,updated_at_ms) VALUES('owner','acme','owner@example.test',1,1)`)
	d.exec(`INSERT INTO users(id,project_id,email,kind,owner_user_id,created_at_ms,updated_at_ms) VALUES('owned','acme','owned@example.test','agent','owner',1,1)`)

	// The rows v5's checks refuse, written with them off on one connection.
	conn, err := repo.db.db.Conn(ctx)
	require.NoError(t, err)
	_, err = conn.ExecContext(ctx, `PRAGMA ignore_check_constraints=1`)
	require.NoError(t, err)
	_, err = conn.ExecContext(ctx, `INSERT INTO users(id,project_id,email,kind,owner_user_id,pending_owner_user_id,created_at_ms,updated_at_ms) VALUES
		('ownerless','acme','ownerless@example.test','agent','','',1,1),
		('person-with-owner','acme','person-with-owner@example.test','person','owner','',1,1),
		('person-with-pending','acme','person-with-pending@example.test','person','','owner',1,1),
		('robot','acme','robot@example.test','robot','','',1,1)`)
	require.NoError(t, err)
	_, err = conn.ExecContext(ctx, `PRAGMA ignore_check_constraints=0`)
	require.NoError(t, err)
	require.NoError(t, conn.Close())

	err = migrateToErr(t, repo.db.db, upgradeRenameSchema)
	require.Error(t, err, "the upgrade relabelled rows the v5 rules forbid")
	for _, want := range []string{
		"accounts break the rules of the v5 account kinds",
		"SELECT project_id, id, kind, owner_user_id, pending_owner_user_id FROM users WHERE",
		"Give each agent its owner",
		"make it a person",
		"`identity migrate force 39`",
	} {
		require.ErrorContains(t, err, want)
	}
	require.Equal(t, 1, d.count(`SELECT count(*) FROM users WHERE id='ownerless' AND kind='agent'`), "the refusal changed a row")
	require.Equal(t, 0, d.count(`SELECT count(*) FROM sqlite_master WHERE name LIKE 'non_human_identity_upgrade_refus%'`), "the refusal left its temporary table or trigger behind")

	// The repair the error describes, and the upgrade applies.
	require.NoError(t, withMigrator(t, repo.db.db, func(m *migrate.Migrate) error {
		version, dirty, err := m.Version()
		require.NoError(t, err)
		require.EqualValues(t, upgradeRenameSchema, version)
		require.True(t, dirty, "the operator forces the version back before repairing, as the error says")
		return nil
	}))
	require.NoError(t, withMigrator(t, repo.db.db, func(m *migrate.Migrate) error { return m.Force(upgradeRenameSchema - 1) }))
	d.exec(`UPDATE users SET owner_user_id='owner' WHERE id='ownerless'`)
	d.exec(`UPDATE users SET owner_user_id='' WHERE id='person-with-owner'`)
	d.exec(`UPDATE users SET pending_owner_user_id='' WHERE id='person-with-pending'`)
	d.exec(`UPDATE users SET kind='person' WHERE id='robot'`)
	migrateTo(t, repo.db.db, upgradeRenameSchema)
	kinds := d.kinds()
	require.Equal(t, "non_human", kinds["ownerless"], "the agent that was given its owner")
	require.Equal(t, "non_human", kinds["owned"])
	require.Equal(t, "human", kinds["person-with-owner"])
	require.Equal(t, "human", kinds["robot"])

	migrateTo(t, repo.db.db, upgradeRenameSchema-1)
	require.Equal(t, "agent", d.kinds()["ownerless"])
	migrateTo(t, repo.db.db, upgradeRenameSchema)
	require.Equal(t, "non_human", d.kinds()["ownerless"])
}

// TestNonHumanIdentityKindIndexMigration: 0040 builds the partial index the
// sweep reads, over the non-human identities only, and rolling it back drops
// it.
func TestNonHumanIdentityKindIndexMigration(t *testing.T) {
	t.Parallel()
	repo := newTestRepo(t, "acme")
	d := machineRemovalDB{t: t, repo: repo}
	const index = `SELECT count(*) FROM sqlite_master WHERE type='index' AND name='users_project_non_human_idx' AND tbl_name='users'
		AND sql LIKE '%(project_id, id)%' AND sql LIKE '%WHERE identity_kind = ''non_human''%'`
	migrateTo(t, repo.db.db, upgradeRenameSchema-1)
	require.Zero(t, d.count(`SELECT count(*) FROM sqlite_master WHERE name='users_project_non_human_idx'`))
	migrateTo(t, repo.db.db, upgradeRenameSchema)
	require.Equal(t, 1, d.count(index))
	migrateTo(t, repo.db.db, upgradeRenameSchema-1)
	require.Zero(t, d.count(`SELECT count(*) FROM sqlite_master WHERE name='users_project_non_human_idx'`))
	migrateTo(t, repo.db.db, upgradeRenameSchema)
	require.Equal(t, 1, d.count(index))
}
