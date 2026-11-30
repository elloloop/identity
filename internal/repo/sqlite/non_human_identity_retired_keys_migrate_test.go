package sqlite

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

const retiredKeysTable = "non_human_identity_retired_keys"

// retiredKeyInsert stores one retired key, as a revocation does.
const retiredKeyInsert = `INSERT INTO non_human_identity_retired_keys(project_id,public_key,retired_at_ms,revocation_reason) VALUES($1,$2,$3,$4)`

// TestRetiredKeysTableIsKeyedByProjectAndOutlivesTheAccounts is the SQLite
// side of the postgres test of the same name: after 0038 the table is keyed by
// project and public key, references the project and nothing else, and keeps
// its rows when the identity that held the key is deleted; deleting the
// project removes them.
func TestRetiredKeysTableIsKeyedByProjectAndOutlivesTheAccounts(t *testing.T) {
	t.Parallel()
	repo := newTestRepo(t, "acme")
	d := machineRemovalDB{t: t, repo: repo}
	migrateTo(t, repo.db.db, upgradeV5Schema)
	projects := []string{"third", "other"}
	for _, project := range projects {
		d.seedV5Project(project, 1)
	}
	migrateTo(t, repo.db.db, upgradeStatesSchema)
	ctx := context.Background()

	rows, err := repo.db.Query(ctx, `SELECT "table"||':'||on_delete FROM pragma_foreign_key_list($1)`, retiredKeysTable)
	require.NoError(t, err)
	var references []string
	for rows.Next() {
		var ref string
		require.NoError(t, rows.Scan(&ref))
		references = append(references, ref)
	}
	require.NoError(t, rows.Err())
	rows.Close()
	require.Equal(t, []string{"projects:CASCADE"}, references, "the table references its project, which deletes its rows, and no account")

	public := []byte("public-key")
	d.exec(retiredKeyInsert, "third", public, 5, "compromised")
	_, err = repo.db.Exec(ctx, retiredKeyInsert, "third", public, 6, "revoked")
	require.Error(t, err, "a public key is retired once in its project")
	_, err = repo.db.Exec(ctx, retiredKeyInsert, "third", []byte("no-time"), 0, "revoked")
	require.Error(t, err, "a retirement has a time")
	_, err = repo.db.Exec(ctx, retiredKeyInsert, "third", []byte("no-reason"), 5, "")
	require.Error(t, err, "a retirement has a reason")
	d.exec(retiredKeyInsert, "other", public, 5, "revoked")
	require.Equal(t, 1, d.count(`SELECT count(*) FROM `+retiredKeysTable+` WHERE project_id='third'`))

	d.exec(`DELETE FROM users WHERE project_id='third' AND id='third-agent'`)
	require.Equal(t, 1, d.count(`SELECT count(*) FROM `+retiredKeysTable+` WHERE project_id='third'`), "deleting an identity keeps the keys it retired")

	d.exec(`DELETE FROM projects WHERE id='third'`)
	require.Zero(t, d.count(`SELECT count(*) FROM `+retiredKeysTable+` WHERE project_id='third'`), "deleting the project deletes its retired keys")
	require.Equal(t, 1, d.count(`SELECT count(*) FROM `+retiredKeysTable+` WHERE project_id='other'`))
}

// TestRetiredKeysTableComesAndGoesWith0038: the down migration drops the
// table, and migrating up again leaves it empty and in place.
func TestRetiredKeysTableComesAndGoesWith0038(t *testing.T) {
	t.Parallel()
	repo := newTestRepo(t, "acme")
	d := machineRemovalDB{t: t, repo: repo}
	migrateTo(t, repo.db.db, upgradeStatesSchema)
	exists := func() bool {
		t.Helper()
		return d.count(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name=$1`, retiredKeysTable) == 1
	}
	require.True(t, exists(), "0038 creates the table")
	d.exec(retiredKeyInsert, "acme", []byte("public-key"), 5, "compromised")

	migrateTo(t, repo.db.db, upgradeV5Schema)
	require.False(t, exists(), "rolling 0038 back drops the table")

	migrateTo(t, repo.db.db, upgradeStatesSchema)
	require.True(t, exists())
	require.Zero(t, d.count(`SELECT count(*) FROM `+retiredKeysTable), "the table comes back empty")
}
