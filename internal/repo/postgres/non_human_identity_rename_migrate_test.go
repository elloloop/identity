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

// The migrations that rename agents and persons to non-human identities and
// humans: the first replaces users.kind and renames what delegated access
// and creation receipts own, the second validates the re-created checks.
const (
	nonHumanIdentityRenameVersion   = 82
	nonHumanIdentityValidateVersion = 83
)

// renameFixture is what each project of the test holds before the rename:
// a human, the non-human identity they own (kind 'agent'), a live delegated
// grant the human approved for it, and a creation receipt of that identity.
type renameFixture struct{ project, human, identity string }

func newRenameFixture(project string) renameFixture {
	return renameFixture{project: project, human: project + "-human", identity: project + "-identity"}
}

func (f renameFixture) seed(d machineRemovalDB) {
	d.t.Helper()
	d.exec(`INSERT INTO projects(id,storage_scope_id,created_at_ms,updated_at_ms) VALUES($1,$1,1,1)`, f.project)
	d.scope(f.project)
	d.exec(`INSERT INTO users(id,project_id,email,password_hash,created_at_ms,updated_at_ms) VALUES($2,$1,$3,'hash-1',1,1)`,
		f.project, f.human, f.human+"@example.test")
	d.exec(`INSERT INTO users(id,project_id,email,kind,owner_user_id,created_at_ms,updated_at_ms) VALUES($2,$1,$3,'agent',$4,1,1)`,
		f.project, f.identity, f.identity+"@example.test", f.human)
	d.exec(`INSERT INTO oauth_clients(project_id,id,kind,registration_json,revision,created_at_ms,updated_at_ms)
		VALUES($1,'client','native_public','{}'::jsonb,1,1,1)`, f.project)
	d.exec(`INSERT INTO agent_authorizations(project_id,id,client_id,owner_id,agent_id,human_sid,data_json,revision,expires_at_ms)
		VALUES($1,'grant','client',$2,$3,$4,jsonb_build_object('AgentID',$3::text),1,60000)`, f.project, f.human, f.identity, f.project+"-sid")
	d.exec(`INSERT INTO agent_creation_receipts(project_id,caller_id,request_id,fingerprint,agent_id,owner_id)
		VALUES($1,$2,'request','fingerprint',$3,$2)`, f.project, f.human, f.identity)
}

// kindColumn is the name the users column that holds an account's kind has at
// the schema version the database is at, and fails the test when it is not
// exactly one of the two.
func kindColumn(d machineRemovalDB) string {
	d.t.Helper()
	rows, err := d.conn.Query(d.ctx, `SELECT column_name FROM information_schema.columns
		WHERE table_schema=current_schema() AND table_name='users' AND column_name IN ('kind','identity_kind')`)
	require.NoError(d.t, err)
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		require.NoError(d.t, rows.Scan(&name))
		names = append(names, name)
	}
	require.NoError(d.t, rows.Err())
	require.Len(d.t, names, 1, "users holds the kind in one column")
	return names[0]
}

// kinds returns the project's users' kinds by id.
func (f renameFixture) kinds(d machineRemovalDB) map[string]string {
	d.t.Helper()
	d.scope(f.project)
	rows, err := d.conn.Query(d.ctx, `SELECT id, `+kindColumn(d)+` FROM users WHERE project_id=$1`, f.project)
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

// storedIdentity returns the identity the project's grant names in its
// stored JSON under key, or "" when the key is absent.
func (f renameFixture) storedIdentity(d machineRemovalDB, key string) string {
	d.t.Helper()
	d.scope(f.project)
	var identity string
	require.NoError(d.t, d.conn.QueryRow(d.ctx,
		`SELECT COALESCE(data_json->>$2,'') FROM `+f.grantTable(d)+` WHERE project_id=$1 AND id='grant'`, f.project, key).Scan(&identity))
	return identity
}

// grantTable is the table the grants are in at the schema version the
// database is at.
func (f renameFixture) grantTable(d machineRemovalDB) string {
	d.t.Helper()
	if d.count(`SELECT count(*) FROM pg_class WHERE relname='non_human_identity_authorizations' AND relkind='r'`) == 1 {
		return "non_human_identity_authorizations"
	}
	return "agent_authorizations"
}

// retiredSchema lists the tables, columns and functions left that carry a
// v5 name, so that a name the migration forgot is found without a statement
// having to fire it.
func (d machineRemovalDB) retiredSchema() []string {
	d.t.Helper()
	rows, err := d.conn.Query(d.ctx, `
		SELECT 'table ' || c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
		 WHERE n.nspname=current_schema() AND c.relkind IN ('r','i') AND c.relname LIKE 'agent\_%'
		UNION ALL
		SELECT 'column ' || table_name || '.' || column_name FROM information_schema.columns
		 WHERE table_schema=current_schema() AND column_name LIKE 'agent\_%'
		UNION ALL
		SELECT 'trigger ' || t.tgname FROM pg_trigger t WHERE NOT t.tgisinternal AND (t.tgname LIKE '%agent\_%')
		UNION ALL
		SELECT 'function ' || p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
		 WHERE n.nspname=current_schema() AND (p.proname LIKE '%agent\_%' OR p.prosrc ~ 'agent_(authorizations|creation|oauth|id|machine)' OR p.prosrc LIKE '%AgentID%' OR p.prosrc LIKE '%''agent''%')
		ORDER BY 1`)
	require.NoError(d.t, err)
	defer rows.Close()
	found := []string{}
	for rows.Next() {
		var name string
		require.NoError(d.t, rows.Scan(&name))
		found = append(found, name)
	}
	require.NoError(d.t, rows.Err())
	return found
}

// unvalidatedChecks lists the kind checks of users that are NOT VALID.
func (d machineRemovalDB) unvalidatedChecks() []string {
	d.t.Helper()
	rows, err := d.conn.Query(d.ctx, `SELECT conname FROM pg_constraint WHERE conrelid='users'::regclass AND contype='c' AND NOT convalidated AND (conname='users_kind_check' OR conname LIKE 'users\_non\_human\_identity%') ORDER BY 1`)
	require.NoError(d.t, err)
	defer rows.Close()
	found := []string{}
	for rows.Next() {
		var name string
		require.NoError(d.t, rows.Scan(&name))
		found = append(found, name)
	}
	require.NoError(d.t, rows.Err())
	return found
}

// TestNonHumanIdentityRenameMigration: 0082 and 0083, run by a role under
// forced row-level security, relabel every project's accounts (person
// becomes human, agent becomes non_human), rewrite the stored JSON key of
// the grants and leave every grant live: a relabel is not a change of
// authority, so none of the triggers that revoke a grant fires for it. The
// triggers still exist afterwards, under their new names, and still revoke
// when the human's authority changes. No v5 name is left in the schema, the
// re-created checks are validated, and the migration rolls back and applies
// again.
func TestNonHumanIdentityRenameMigration(t *testing.T) {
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
	previous, err := source.Prev(nonHumanIdentityRenameVersion)
	require.NoError(t, err)
	migrateToVersion(t, dsn, previous)
	conn, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	d := machineRemovalDB{ctx: ctx, t: t, conn: conn}

	fixtures := []renameFixture{newRenameFixture("acme"), newRenameFixture("other")}
	for _, f := range fixtures {
		f.seed(d)
	}
	require.NotEmpty(t, d.retiredSchema(), "the fixture is meant to start from the v5 schema")

	live := func(f renameFixture) bool {
		d.scope(f.project)
		return d.count(`SELECT count(*) FROM `+f.grantTable(d)+` WHERE project_id=$1 AND id='grant' AND revoked_at_ms=0 AND revision=1`, f.project) == 1
	}
	relabelled := func(f renameFixture) {
		t.Helper()
		require.Equal(t, map[string]string{f.human: "human", f.identity: "non_human"}, f.kinds(d), f.project)
		require.Equal(t, f.identity, f.storedIdentity(d, "NonHumanIdentityID"), f.project)
		require.Empty(t, f.storedIdentity(d, "AgentID"), f.project)
		require.True(t, live(f), "the relabel revoked %s's grant", f.project)
		d.scope(f.project)
		require.Equal(t, 1, d.count(`SELECT count(*) FROM non_human_identity_creation_receipts WHERE project_id=$1 AND non_human_identity_id=$2 AND NOT invalidated`, f.project, f.identity), f.project)
	}

	require.Equal(t, "kind", kindColumn(d))
	migrateToVersion(t, dsn, nonHumanIdentityRenameVersion)
	require.Equal(t, "identity_kind", kindColumn(d), "a v5 replica must fail on every read of an account, so the column cannot keep the name v5 reads")
	for _, f := range fixtures {
		relabelled(f)
	}
	require.Equal(t, []string{
		"users_kind_check", "users_non_human_identity_owner_check", "users_non_human_identity_pending_owner_check",
	}, d.unvalidatedChecks(), "the re-created checks wait for 0083")

	migrateToVersion(t, dsn, nonHumanIdentityValidateVersion)
	require.Empty(t, d.unvalidatedChecks())
	require.Empty(t, d.retiredSchema(), "a v5 name outlived the rename")
	require.Equal(t, 1, d.count(`SELECT count(*) FROM pg_indexes WHERE tablename='users' AND indexname='users_project_created_id_human_idx'`))
	for _, f := range fixtures {
		relabelled(f)
	}

	// The triggers fire on a human's change of authority, in one project and
	// not the other, and the receipt trigger invalidates the identity's.
	acme, other := fixtures[0], fixtures[1]
	d.scope(acme.project)
	d.exec(`UPDATE users SET password_hash='hash-2' WHERE project_id=$1 AND id=$2`, acme.project, acme.human)
	require.False(t, live(acme), "a delegated grant outlived its human's password change")
	require.True(t, live(other), "a change in one project revoked a grant of another")
	d.scope(acme.project)
	require.Equal(t, 1, d.count(`SELECT count(*) FROM non_human_identity_creation_receipts WHERE project_id=$1 AND NOT invalidated`, acme.project),
		"a password change invalidated a creation receipt")
	d.exec(`UPDATE users SET status='deactivated' WHERE project_id=$1 AND id=$2`, acme.project, acme.identity)
	require.Equal(t, 0, d.count(`SELECT count(*) FROM non_human_identity_creation_receipts WHERE project_id=$1 AND NOT invalidated`, acme.project),
		"deactivating the identity left its creation receipt valid")

	// Rolled back, the v5 schema and its labels are back and its triggers work.
	migrateToVersion(t, dsn, previous)
	require.Equal(t, "kind", kindColumn(d))
	for _, f := range fixtures {
		require.Equal(t, map[string]string{f.human: "person", f.identity: "agent"}, f.kinds(d), f.project)
		require.Equal(t, f.identity, f.storedIdentity(d, "AgentID"), f.project)
	}
	require.True(t, live(other))
	d.scope(other.project)
	d.exec(`UPDATE users SET password_hash='hash-3' WHERE project_id=$1 AND id=$2`, other.project, other.human)
	require.False(t, live(other), "the rolled-back trigger no longer revokes")

	// And applied again.
	migrateToVersion(t, dsn, nonHumanIdentityValidateVersion)
	require.Equal(t, "identity_kind", kindColumn(d))
	for _, f := range fixtures {
		require.Equal(t, map[string]string{f.human: "human", f.identity: "non_human"}, f.kinds(d), f.project)
		require.Equal(t, f.identity, f.storedIdentity(d, "NonHumanIdentityID"), f.project)
	}
	require.Empty(t, d.retiredSchema())
	require.Empty(t, d.unvalidatedChecks())
}
