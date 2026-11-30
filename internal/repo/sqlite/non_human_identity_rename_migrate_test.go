package sqlite

import (
	"context"
	"testing"

	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/stretchr/testify/require"
)

// nonHumanIdentityRenameVersion is the migration that renames agents and
// persons to non-human identities and humans.
const nonHumanIdentityRenameVersion = 40

// kindColumn is the name the users column that holds an account's kind has at
// the schema version the database is at, and fails the test when it is not
// exactly one of the two.
func (d machineRemovalDB) kindColumn() string {
	d.t.Helper()
	require.Equal(d.t, 1, d.count(`SELECT count(*) FROM pragma_table_info('users') WHERE name IN ('kind','identity_kind')`), "users holds the kind in one column")
	if d.count(`SELECT count(*) FROM pragma_table_info('users') WHERE name='identity_kind'`) == 1 {
		return "identity_kind"
	}
	return "kind"
}

// kinds returns every user's kind by id.
func (d machineRemovalDB) kinds() map[string]string {
	d.t.Helper()
	rows, err := d.repo.db.Query(context.Background(), `SELECT id, `+d.kindColumn()+` FROM users WHERE project_id='acme'`)
	require.NoError(d.t, err)
	defer rows.Close()
	kinds := map[string]string{}
	for rows.Next() {
		var id, kind string
		require.NoError(d.t, rows.Scan(&id, &kind))
		kinds[id] = kind
	}
	require.NoError(d.t, rows.Err())
	return kinds
}

// retiredSchema counts what the schema still holds under a v5 name: tables,
// indexes and triggers named for agents, and any definition that names the
// table, the column or the JSON key they used.
func (d machineRemovalDB) retiredSchema() int {
	d.t.Helper()
	return d.count(`SELECT count(*) FROM sqlite_master WHERE name LIKE '%agent\_%' ESCAPE '\'
		OR sql LIKE '%agent\_authorizations%' ESCAPE '\' OR sql LIKE '%agent\_creation%' ESCAPE '\'
		OR sql LIKE '%agent\_oauth%' ESCAPE '\' OR sql LIKE '%agent\_id%' ESCAPE '\'
		OR sql LIKE '%AgentID%' OR sql LIKE '%''agent''%' OR sql LIKE '%''person''%'`)
}

// TestNonHumanIdentityRenameMigration: 0040 relabels every account (person
// becomes human, agent becomes non_human), renames what delegated access and
// creation receipts own, and rewrites the stored JSON key of the grants. A
// grant made before it is still live after it, because a relabel is not a
// change of authority, and the triggers that revoke a grant still fire for a
// change of the human's authority. Rolled back, the v5 labels and names are
// back and work, and the migration applies again.
func TestNonHumanIdentityRenameMigration(t *testing.T) {
	t.Parallel()
	repo := newTestRepo(t, "acme")
	d := machineRemovalDB{t: t, repo: repo}
	source, err := iofs.New(migrationFS, "migrations")
	require.NoError(t, err)
	previous, err := source.Prev(nonHumanIdentityRenameVersion)
	require.NoError(t, err)
	require.Zero(t, d.retiredSchema(), "the current schema")

	migrateTo(t, repo.db.db, previous)
	require.NotZero(t, d.retiredSchema(), "the fixture is meant to start from the v5 schema")
	d.exec(`INSERT INTO users(id,project_id,email,password_hash,created_at_ms,updated_at_ms) VALUES ('human','acme','human@example.test','hash-1',1,1),('other','acme','other@example.test','hash-1',1,1)`)
	d.exec(`INSERT INTO users(id,project_id,email,kind,owner_user_id,pending_owner_user_id,created_at_ms,updated_at_ms) VALUES ('identity','acme','identity@example.test','agent','human','other',1,1)`)
	d.exec(`INSERT INTO oauth_clients(project_id,id,kind,registration_json,revision,created_at_ms,updated_at_ms) VALUES('acme','client','native_public','{}',1,1,1)`)
	for _, id := range []string{"grant", "second"} {
		d.exec(`INSERT INTO agent_authorizations(project_id,id,client_id,owner_id,agent_id,human_sid,data_json,revision,expires_at_ms) VALUES('acme',$1,'client','human','identity','sid','{"AgentID":"identity"}',1,60000)`, id)
	}
	d.exec(`INSERT INTO agent_creation_receipts(project_id,caller_id,request_id,fingerprint,agent_id,owner_id) VALUES('acme','human','request','fingerprint','identity','human')`)
	require.Equal(t, map[string]string{"human": "person", "other": "person", "identity": "agent"}, d.kinds())

	require.Equal(t, "kind", d.kindColumn())

	migrateTo(t, repo.db.db, nonHumanIdentityRenameVersion)
	require.Equal(t, "identity_kind", d.kindColumn(), "a v5 process must fail on every read of an account, so the column cannot keep the name v5 reads")
	require.Zero(t, d.retiredSchema(), "a v5 name outlived the rename")
	require.Equal(t, map[string]string{"human": "human", "other": "human", "identity": "non_human"}, d.kinds())
	require.Equal(t, 1, d.count(`SELECT count(*) FROM users WHERE id='identity' AND owner_user_id='human' AND pending_owner_user_id='other'`), "the owner columns follow the relabel")
	require.Equal(t, 2, d.count(`SELECT count(*) FROM non_human_identity_authorizations WHERE revoked_at_ms=0 AND revision=1 AND json_extract(data_json,'$.NonHumanIdentityID')='identity' AND json_type(data_json,'$.AgentID') IS NULL`),
		"a grant made before the relabel is live, with its identity under the new key")
	require.Equal(t, 1, d.count(`SELECT count(*) FROM non_human_identity_creation_receipts WHERE non_human_identity_id='identity' AND NOT invalidated`))
	require.Zero(t, d.count(`SELECT count(*) FROM audit_events`), "the relabel recorded a revocation")

	// The triggers survived under their new names.
	d.exec(`UPDATE users SET password_hash='hash-2' WHERE id='human'`)
	require.True(t, d.revoked("non_human_identity_authorizations", "grant"), "a delegated grant outlived its human's password change")
	require.True(t, d.revoked("non_human_identity_authorizations", "second"))
	require.Equal(t, 1, d.count(`SELECT count(*) FROM non_human_identity_creation_receipts WHERE NOT invalidated`), "a password change invalidated a creation receipt")
	d.exec(`UPDATE users SET status='deactivated' WHERE id='identity'`)
	require.Zero(t, d.count(`SELECT count(*) FROM non_human_identity_creation_receipts WHERE NOT invalidated`), "deactivating the identity left its creation receipt valid")

	// The checks the new columns carry: a human has no owner, and only a
	// non-human identity has one.
	_, err = repo.db.Exec(context.Background(), `INSERT INTO users(id,project_id,email,owner_user_id,created_at_ms,updated_at_ms) VALUES ('ownerless','acme','ownerless@example.test','human',1,1)`)
	require.Error(t, err, "a human with an owner")
	_, err = repo.db.Exec(context.Background(), `INSERT INTO users(id,project_id,email,identity_kind,created_at_ms,updated_at_ms) VALUES ('orphan','acme','orphan@example.test','non_human',1,1)`)
	require.Error(t, err, "a non-human identity with no owner")
	_, err = repo.db.Exec(context.Background(), `INSERT INTO users(id,project_id,email,identity_kind,created_at_ms,updated_at_ms) VALUES ('stale','acme','stale@example.test','agent',1,1)`)
	require.Error(t, err, "a v5 kind")

	// Rolled back, the v5 labels and names return and their triggers work.
	migrateTo(t, repo.db.db, previous)
	require.Equal(t, "kind", d.kindColumn())
	require.Equal(t, map[string]string{"human": "person", "other": "person", "identity": "agent"}, d.kinds())
	require.Equal(t, 1, d.count(`SELECT count(*) FROM agent_authorizations WHERE id='second' AND json_extract(data_json,'$.AgentID')='identity'`))
	d.exec(`INSERT INTO agent_authorizations(project_id,id,client_id,owner_id,agent_id,human_sid,data_json,revision,expires_at_ms) VALUES('acme','third','client','other','identity','sid','{}',1,60000)`)
	d.exec(`UPDATE users SET password_hash='hash-3' WHERE id='other'`)
	require.True(t, d.revoked("agent_authorizations", "third"), "the rolled-back trigger no longer revokes")

	// Applied again.
	migrateTo(t, repo.db.db, nonHumanIdentityRenameVersion)
	require.Zero(t, d.retiredSchema())
	require.Equal(t, map[string]string{"human": "human", "other": "human", "identity": "non_human"}, d.kinds())
}
