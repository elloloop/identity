package postgres

import (
	"testing"

	"github.com/stretchr/testify/require"
)

const retiredKeysTable = "non_human_identity_retired_keys"

// retiredKeyInsert stores one retired key in the project the connection is
// scoped to, as a revocation does.
const retiredKeyInsert = `INSERT INTO non_human_identity_retired_keys(project_id,public_key,retired_at_ms,revocation_reason) VALUES($1,$2,$3,$4)`

// The retired-keys table is what makes a public key unique "for good": it is
// written by a revocation and read by an enrollment, and it must outlive the
// key's own row, which cascades with the identity. These tests run 0079 as a
// role that owns the database and is not a superuser and does not bypass
// row-level security, as a deployment's role does.

// TestRetiredKeysTableIsProjectScopedAndOutlivesTheAccounts: after 0079 the
// table is under forced row-level security, is keyed by project and public
// key, references the project and nothing else, and keeps its rows when the
// identity that held the key is deleted; deleting the project removes them.
func TestRetiredKeysTableIsProjectScopedAndOutlivesTheAccounts(t *testing.T) {
	dsn, d := upgradeDB(t, statesMigrationVersion-1)
	projects := []string{"acme", "other"}
	for _, project := range projects {
		seedV5Project(d, project, 1)
	}
	migrateToVersion(t, dsn, statesMigrationVersion)

	var secured int
	require.NoError(t, d.conn.QueryRow(d.ctx, `SELECT count(*) FROM pg_class WHERE relnamespace='public'::regnamespace AND relname=$1 AND relrowsecurity AND relforcerowsecurity`, retiredKeysTable).Scan(&secured))
	require.Equal(t, 1, secured, "row security is enabled and forced")
	var policy string
	require.NoError(t, d.conn.QueryRow(d.ctx, `SELECT policyname::text FROM pg_policies WHERE schemaname='public' AND tablename=$1 AND qual LIKE '%app.current_project_id%'`, retiredKeysTable).Scan(&policy))
	require.Equal(t, retiredKeysTable+"_project_isolation", policy)
	var references []string
	rows, err := d.conn.Query(d.ctx, `SELECT confrelid::regclass::text||':'||confdeltype::text FROM pg_constraint WHERE conrelid=$1::regclass AND contype='f'`, retiredKeysTable)
	require.NoError(t, err)
	for rows.Next() {
		var ref string
		require.NoError(t, rows.Scan(&ref))
		references = append(references, ref)
	}
	require.NoError(t, rows.Err())
	require.Equal(t, []string{"projects:c"}, references, "the table references its project, which deletes its rows, and no account")

	public := []byte("public-key")
	d.scope("acme")
	d.exec(retiredKeyInsert, "acme", public, 5, "compromised")
	_, err = d.conn.Exec(d.ctx, retiredKeyInsert, "acme", public, 6, "revoked")
	require.Error(t, err, "a public key is retired once in its project")
	_, err = d.conn.Exec(d.ctx, retiredKeyInsert, "other", []byte("elsewhere"), 5, "revoked")
	require.Error(t, err, "row security refuses a row of another project")
	_, err = d.conn.Exec(d.ctx, retiredKeyInsert, "acme", []byte("no-time"), 0, "revoked")
	require.Error(t, err, "a retirement has a time")
	_, err = d.conn.Exec(d.ctx, retiredKeyInsert, "acme", []byte("no-reason"), 5, "")
	require.Error(t, err, "a retirement has a reason")
	require.Equal(t, 1, d.count(`SELECT count(*) FROM `+retiredKeysTable))

	d.scope("other")
	require.Zero(t, d.count(`SELECT count(*) FROM `+retiredKeysTable), "a project does not see another's retired keys")
	d.exec(retiredKeyInsert, "other", public, 5, "revoked")

	d.scope("acme")
	d.exec(`DELETE FROM users WHERE project_id='acme' AND id='acme-agent'`)
	require.Equal(t, 1, d.count(`SELECT count(*) FROM `+retiredKeysTable), "deleting an identity keeps the keys it retired")

	d.exec(`DELETE FROM projects WHERE id='acme'`)
	d.scope("acme")
	require.Zero(t, d.count(`SELECT count(*) FROM `+retiredKeysTable), "deleting the project deletes its retired keys")
	d.scope("other")
	require.Equal(t, 1, d.count(`SELECT count(*) FROM `+retiredKeysTable))
}

// TestRetiredKeysTableComesAndGoesWith0079: the down migration drops the
// table, and migrating up again leaves it empty and in place.
func TestRetiredKeysTableComesAndGoesWith0079(t *testing.T) {
	dsn, d := upgradeDB(t, statesMigrationVersion)
	exists := func() bool {
		t.Helper()
		var found bool
		require.NoError(t, d.conn.QueryRow(d.ctx, `SELECT to_regclass($1) IS NOT NULL`, retiredKeysTable).Scan(&found))
		return found
	}
	require.True(t, exists(), "0079 creates the table")
	d.exec(`INSERT INTO projects(id,storage_scope_id,created_at_ms,updated_at_ms) VALUES('acme','acme',1,1)`)
	d.scope("acme")
	d.exec(retiredKeyInsert, "acme", []byte("public-key"), 5, "compromised")

	migrateToVersion(t, dsn, statesMigrationVersion-1)
	require.False(t, exists(), "rolling 0079 back drops the table")

	migrateToVersion(t, dsn, statesMigrationVersion)
	require.True(t, exists())
	d.scope("acme")
	require.Zero(t, d.count(`SELECT count(*) FROM `+retiredKeysTable), "the table comes back empty")
}
