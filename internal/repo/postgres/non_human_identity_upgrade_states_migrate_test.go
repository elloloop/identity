package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// The migrations these tests drive: 0079 creates what is kept beside an
// identity's account, 0082 relabels the kinds, 0083 validates the result and
// builds the index the sweep reads.
const (
	statesMigrationVersion       = 79
	kindRenameMigrationVersion   = 82
	kindValidateMigrationVersion = 83
)

// upgradeDB opens a scratch database owned by a role under forced row-level
// security, migrated to version, with one connection of that role.
func upgradeDB(t *testing.T, version uint) (string, machineRemovalDB) {
	t.Helper()
	adminDSN := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if adminDSN == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	dsn := ownedScratchDatabase(ctx, t, adminDSN)
	migrateToVersion(t, dsn, version)
	conn, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close(context.WithoutCancel(ctx)) })
	return dsn, machineRemovalDB{ctx: ctx, t: t, conn: conn}
}

// seedV5Project inserts a project and, in it, a human who owns <project>-agent
// and a second human who owns <project>-orphan and is then deleted, as a v5 database leaves
// an agent whose owner's account was deleted: still naming it.
func seedV5Project(d machineRemovalDB, project string, createdAtMs int64) {
	d.t.Helper()
	d.exec(`INSERT INTO projects(id,storage_scope_id,created_at_ms,updated_at_ms) VALUES($1,$1,1,1)`, project)
	d.scope(project)
	d.exec(`INSERT INTO users(id,project_id,email,created_at_ms,updated_at_ms) VALUES($1||'-owner',$1,$1||'-owner@example.test',$2,$2),($1||'-departed',$1,$1||'-departed@example.test',$2,$2)`, project, createdAtMs)
	d.exec(`INSERT INTO users(id,project_id,email,kind,owner_user_id,created_at_ms,updated_at_ms) VALUES
		($1||'-agent',$1,$1||'-agent@example.test','agent',$1||'-owner',$2,$2),
		($1||'-orphan',$1,$1||'-orphan@example.test','agent',$1||'-departed',$2,$2)`, project, createdAtMs)
	d.exec(`DELETE FROM users WHERE project_id=$1 AND id=$1||'-departed'`, project)
}

// clockMs is the database's clock, the one the migration stamps with. The host's
// can differ from it by a millisecond or more when the database runs in a VM,
// which would put a stamp outside a bound read from the host.
func (d machineRemovalDB) clockMs() int64 {
	d.t.Helper()
	var ms int64
	require.NoError(d.t, d.conn.QueryRow(d.ctx, `SELECT (EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT`).Scan(&ms))
	return ms
}

type identityState struct{ lastActiveAtMs, unownedSinceMs int64 }

func (d machineRemovalDB) states(project string) map[string]identityState {
	d.t.Helper()
	d.scope(project)
	rows, err := d.conn.Query(d.ctx, `SELECT identity_id, last_active_at_ms, unowned_since_ms FROM non_human_identity_states WHERE project_id=$1`, project)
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

// TestNonHumanIdentityStatesBackfillMigration: 0079 writes a state for every
// agent the database holds, in every project, and for nothing else. Each has
// last_active_at_ms of the migration, so the first sweep after the upgrade
// measures dormancy from it and not from the account's creation; an agent
// whose owner's account was already deleted also has unowned_since_ms of the
// migration, which the trigger the file creates cannot stamp afterwards.
// Rolled back, the states go with their table, and applying again writes them
// again.
func TestNonHumanIdentityStatesBackfillMigration(t *testing.T) {
	dsn, d := upgradeDB(t, statesMigrationVersion-1)
	old := time.Now().Add(-120 * 24 * time.Hour).UnixMilli()
	projects := []string{"acme", "other"}
	for _, project := range projects {
		seedV5Project(d, project, old)
	}

	before := d.clockMs()
	migrateToVersion(t, dsn, statesMigrationVersion)
	after := d.clockMs()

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
	d.scope("acme")
	d.exec(`INSERT INTO users(id,project_id,email,created_at_ms,updated_at_ms) VALUES('later','acme','later@example.test',1,1)`)
	d.exec(`INSERT INTO users(id,project_id,email,kind,owner_user_id,created_at_ms,updated_at_ms) VALUES('later-agent','acme','later-agent@example.test','agent','later',1,1)`)
	d.exec(`DELETE FROM users WHERE project_id='acme' AND id='later'`)
	require.NotZero(t, d.states("acme")["later-agent"].unownedSinceMs)
	d.exec(`DELETE FROM users WHERE project_id='acme' AND id='later-agent'`)

	// What the rename and the validation that follow do not disturb it.
	migrateToVersion(t, dsn, kindValidateMigrationVersion)
	backfilled()
	migrateToVersion(t, dsn, statesMigrationVersion-1)
	require.Zero(t, d.count(`SELECT count(*) FROM pg_class WHERE relname='non_human_identity_states'`), "the states go with their table")
	before = d.clockMs()
	migrateToVersion(t, dsn, statesMigrationVersion)
	after = d.clockMs()
	backfilled()
}

// TestNonHumanIdentityRenameRefusesRowsOutsideTheV5Rules: v5 added its three
// checks on users.kind NOT VALID and never validated them, so a table edited
// by hand or restored may hold a row they forbid. 0082 stops, changing
// nothing, and its error names each project, how many accounts, the query that
// finds them and what to do, instead of relabelling such a row (an agent with
// no owner would become a human, outside every control of a non-human
// identity) or leaving 0083's validation to fail without naming a row.
// Repaired, the upgrade applies, and rolled back, the kinds are v5's.
func TestNonHumanIdentityRenameRefusesRowsOutsideTheV5Rules(t *testing.T) {
	dsn, d := upgradeDB(t, kindRenameMigrationVersion-1)
	for _, project := range []string{"acme", "other"} {
		d.exec(`INSERT INTO projects(id,storage_scope_id,created_at_ms,updated_at_ms) VALUES($1,$1,1,1)`, project)
		d.scope(project)
		d.exec(`INSERT INTO users(id,project_id,email,created_at_ms,updated_at_ms) VALUES($1||'-owner',$1,$1||'-owner@example.test',1,1)`, project)
		d.exec(`INSERT INTO users(id,project_id,email,kind,owner_user_id,created_at_ms,updated_at_ms) VALUES($1||'-owned',$1,$1||'-owned@example.test','agent',$1||'-owner',1,1)`, project)
	}
	// Rows v5's checks refuse, written while they were off and put back as
	// 0038 leaves them.
	d.exec(`ALTER TABLE users DROP CONSTRAINT users_kind_check, DROP CONSTRAINT users_agent_owner_check, DROP CONSTRAINT users_agent_pending_owner_check`)
	d.scope("acme")
	d.exec(`INSERT INTO users(id,project_id,email,kind,owner_user_id,created_at_ms,updated_at_ms) VALUES
		('ownerless','acme','ownerless@example.test','agent','',1,1),
		('person-with-owner','acme','person-with-owner@example.test','person','acme-owner',1,1)`)
	d.scope("other")
	d.exec(`INSERT INTO users(id,project_id,email,kind,pending_owner_user_id,created_at_ms,updated_at_ms) VALUES
		('person-with-pending','other','person-with-pending@example.test','person','other-owner',1,1),
		('robot','other','robot@example.test','robot','',1,1)`)
	d.exec(`ALTER TABLE users
		ADD CONSTRAINT users_kind_check CHECK (kind IN ('person', 'agent')) NOT VALID,
		ADD CONSTRAINT users_agent_owner_check CHECK ((kind = 'agent') = (owner_user_id <> '')) NOT VALID,
		ADD CONSTRAINT users_agent_pending_owner_check CHECK (pending_owner_user_id = '' OR kind = 'agent') NOT VALID`)

	err := withMigrator(t, dsn, func(m *migrate.Migrate) error { return m.Migrate(kindValidateMigrationVersion) })
	require.Error(t, err, "the upgrade relabelled rows the v5 rules forbid")
	for _, want := range []string{
		"4 account(s) break the rules of the v5 account kinds",
		"project 'acme': 2 account(s)",
		"project 'other': 2 account(s)",
		"SELECT project_id, id, kind, owner_user_id, pending_owner_user_id FROM users WHERE project_id = '<project>'",
		"app.current_project_id",
		"`identity migrate force 81`",
	} {
		require.ErrorContains(t, err, want)
	}
	require.NoError(t, withMigrator(t, dsn, func(m *migrate.Migrate) error {
		version, dirty, err := m.Version()
		require.NoError(t, err)
		require.EqualValues(t, kindRenameMigrationVersion, version)
		require.True(t, dirty, "the operator forces the version back before repairing, as the error says")
		return nil
	}))
	d.scope("acme")
	require.Equal(t, 1, d.count(`SELECT count(*) FROM users WHERE project_id='acme' AND id='ownerless' AND kind='agent'`), "the refusal changed a row")

	// The repair the error describes, and the upgrade applies.
	require.NoError(t, withMigrator(t, dsn, func(m *migrate.Migrate) error { return m.Force(kindRenameMigrationVersion - 1) }))
	d.scope("acme")
	d.exec(`UPDATE users SET owner_user_id='acme-owner' WHERE project_id='acme' AND id='ownerless'`)
	d.exec(`UPDATE users SET owner_user_id='' WHERE project_id='acme' AND id='person-with-owner'`)
	d.scope("other")
	d.exec(`UPDATE users SET pending_owner_user_id='' WHERE project_id='other' AND id='person-with-pending'`)
	d.exec(`UPDATE users SET kind='person' WHERE project_id='other' AND id='robot'`)
	migrateToVersion(t, dsn, kindValidateMigrationVersion)
	require.Empty(t, d.unvalidatedChecks())
	kind := func(project, id string) string {
		t.Helper()
		d.scope(project)
		var kind string
		require.NoError(t, d.conn.QueryRow(d.ctx, `SELECT `+kindColumn(d)+` FROM users WHERE project_id=$1 AND id=$2`, project, id).Scan(&kind))
		return kind
	}
	require.Equal(t, "non_human", kind("acme", "ownerless"), "the agent that was given its owner")
	require.Equal(t, "non_human", kind("acme", "acme-owned"))
	require.Equal(t, "non_human", kind("other", "other-owned"))
	require.Equal(t, "human", kind("acme", "person-with-owner"))
	require.Equal(t, "human", kind("other", "robot"))

	// Rolled back, every non-human identity is an agent again, whatever it
	// holds; applied again.
	migrateToVersion(t, dsn, kindRenameMigrationVersion-1)
	require.Equal(t, "agent", kind("acme", "ownerless"))
	require.Equal(t, "person", kind("acme", "acme-owner"))
	migrateToVersion(t, dsn, kindValidateMigrationVersion)
	require.Equal(t, "non_human", kind("acme", "ownerless"))
}

// TestNonHumanIdentityKindIndexMigration: 0083 builds the partial index the
// sweep reads, over the non-human identities only, and rolling it back drops
// it.
func TestNonHumanIdentityKindIndexMigration(t *testing.T) {
	dsn, d := upgradeDB(t, kindRenameMigrationVersion)
	const index = `SELECT count(*) FROM pg_indexes WHERE tablename='users' AND indexname='users_project_non_human_idx'
		AND indexdef LIKE '%(project_id, id)%' AND indexdef LIKE '%WHERE%kind%non_human%'`
	require.Zero(t, d.count(`SELECT count(*) FROM pg_indexes WHERE indexname='users_project_non_human_idx'`))
	migrateToVersion(t, dsn, kindValidateMigrationVersion)
	require.Equal(t, 1, d.count(index))
	migrateToVersion(t, dsn, kindRenameMigrationVersion)
	require.Zero(t, d.count(`SELECT count(*) FROM pg_indexes WHERE indexname='users_project_non_human_idx'`))
	migrateToVersion(t, dsn, kindValidateMigrationVersion)
	require.Equal(t, 1, d.count(index))
}
