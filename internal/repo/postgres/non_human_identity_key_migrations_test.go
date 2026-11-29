package postgres

import (
	"context"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// The tests in this file run the migrations that built the non-human
// identity key tables. Migrations 0050, 0055 and 0077 created them under the
// names 0078 replaces, so their tests, and the rows the test of 0078 starts
// from, are written in the SQL of those schema versions.

// storedReasonRemoved is the revocation reason 0055 and 0077 give the keys
// they revoke, as those migrations write it.
const storedReasonRemoved = "removed"

// Migration 0050 adds the two key tables and the provisioning credential's
// kind, under the names they had until 0078.
func TestNonHumanIdentityKeyMigration0050RoundTrip(t *testing.T) {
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
	previous, err := source.Prev(50)
	require.NoError(t, err)
	migrateToVersion(t, scratch, previous)
	raw, err := pgx.Connect(ctx, scratch)
	require.NoError(t, err)
	defer func() { _ = raw.Close(ctx) }()
	for _, version := range []uint{50, previous, 50} {
		migrateToVersion(t, scratch, version)
		for _, table := range []string{"teammate_keys", "teammate_key_challenges"} {
			var exists bool
			require.NoError(t, raw.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, table).Scan(&exists))
			require.Equal(t, version == 50, exists)
		}
		var kinds string
		require.NoError(t, raw.QueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname='project_credentials_kind_check'`).Scan(&kinds))
		require.Equal(t, version == 50, strings.Contains(kinds, "teammate_key_manager"))
		require.True(t, strings.Contains(kinds, "directory_reader"))
	}
}

// Migration 0055 adds approvals, and revokes the keys registered without one.
func TestNonHumanIdentityKeyMigration0055RoundTrip(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	scratch := createScratchDatabase(ctx, t, dsn)
	migrateToVersion(t, scratch, 54)
	raw, err := pgx.Connect(ctx, scratch)
	require.NoError(t, err)
	defer func() { _ = raw.Close(ctx) }()
	_, err = raw.Exec(ctx, `INSERT INTO projects (id, storage_scope_id, created_at_ms, updated_at_ms) VALUES ('p', 'scope-p', 0, 0)`)
	require.NoError(t, err)
	_, err = raw.Exec(ctx, `SELECT set_config('app.current_project_id','p',false)`)
	require.NoError(t, err)
	_, err = raw.Exec(ctx, `INSERT INTO teammate_keys(project_id,id,claim_id,teammate_id,company_id,workstation_id,public_key,algorithm,created_at_ms) VALUES('p','k','c','a','co','w','\x3001','ecdsa_p256',1000)`)
	require.NoError(t, err)

	for _, version := range []uint{55, 54, 55} {
		migrateToVersion(t, scratch, version)
		var exists bool
		require.NoError(t, raw.QueryRow(ctx, `SELECT to_regclass('hire_grants') IS NOT NULL`).Scan(&exists))
		require.Equal(t, version == 55, exists)
		var columns int
		require.NoError(t, raw.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns WHERE table_name='teammate_keys' AND column_name IN ('grant_id','owner_user_id')`).Scan(&columns))
		require.Equal(t, map[bool]int{true: 2, false: 0}[version == 55], columns)
	}
	var revokedAt int64
	var reason string
	require.NoError(t, raw.QueryRow(ctx, `SELECT revoked_at_ms,revocation_reason FROM teammate_keys WHERE id='k'`).Scan(&revokedAt, &reason))
	require.Positive(t, revokedAt)
	require.Equal(t, storedReasonRemoved, reason)
	_, err = raw.Exec(ctx, `INSERT INTO teammate_keys(project_id,id,claim_id,teammate_id,company_id,workstation_id,public_key,algorithm,created_at_ms) VALUES('p','k2','c2','a','co','w','\x3002','ecdsa_p256',1000)`)
	require.ErrorContains(t, err, "teammate_keys_granted")
}

// Migration 0077 binds each working key to the non-human identity's owner and
// to the credential that registered it where the data says who they were,
// revokes the key where it does not, and leaves a key already revoked as it
// was.
func TestNonHumanIdentityKeyMigration0077Binds(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	scratch := createScratchDatabase(ctx, t, dsn)
	migrateToVersion(t, scratch, 76)
	raw, err := pgx.Connect(ctx, scratch)
	require.NoError(t, err)
	defer func() { _ = raw.Close(ctx) }()
	exec := func(sql string, args ...any) {
		t.Helper()
		_, err := raw.Exec(ctx, sql, args...)
		require.NoError(t, err, sql)
	}
	inProject := func(project string) {
		t.Helper()
		exec(`SELECT set_config('app.current_project_id',$1,false)`, project)
	}
	farAhead := time.Now().Add(24 * time.Hour).UnixMilli()

	exec(`INSERT INTO projects (id, storage_scope_id, created_at_ms, updated_at_ms) VALUES ('one','scope-one',0,0),('two','scope-two',0,0)`)
	exec(`INSERT INTO project_credentials (id, project_id, kind, public_id, created_at_ms) VALUES
		('cred-one','one','teammate_key_manager','tk_one',0),
		('cred-one-directory','one','directory_reader','dk_one',0),
		('cred-two-old','two','teammate_key_manager','tk_two_old',0),
		('cred-two-new','two','teammate_key_manager','tk_two_new',0)`)
	exec(`UPDATE project_credentials SET status='revoked', revoked_at_ms=1 WHERE id='cred-two-old'`)

	inProject("one")
	exec(`INSERT INTO users (id, project_id, email, created_at_ms, updated_at_ms) VALUES ('lead','one','lead@example.com',1,1),('admin','one','admin@example.com',1,1)`)
	exec(`INSERT INTO users (id, project_id, email, kind, owner_user_id, created_at_ms, updated_at_ms) VALUES ('mine','one','','agent','lead',1,1)`)
	const insertKey = `INSERT INTO teammate_keys(project_id,id,claim_id,teammate_id,company_id,workstation_id,public_key,algorithm,grant_id,owner_user_id,created_at_ms,revoked_at_ms,revocation_reason) VALUES($1,$2,$2,$3,'co','w',$4,'ecdsa_p256',$5,$6,1000,$7,$8)`
	exec(insertKey, "one", "k-owner", "mine", []byte{0x30, 1}, "g-owner", "lead", 0, "")
	exec(insertKey, "one", "k-admin", "mine", []byte{0x30, 2}, "g-admin", "admin", 0, "")
	exec(insertKey, "one", "k-gone", "deleted-agent", []byte{0x30, 3}, "g-gone", "lead", 0, "")
	exec(insertKey, "one", "k-old", "mine", []byte{0x30, 4}, "g-old", "lead", 5, "released")
	exec(insertKey, "one", "k-drain", "mine", []byte{0x30, 5}, "g-drain", "admin", farAhead, "released")
	exec(insertKey, "one", "k-ungranted", "mine", []byte{0x30, 6}, "", "", 7, "removed")
	exec(`INSERT INTO hire_grants(project_id,id,owner_user_id,teammate_id,placement_id,company_id,created_at_ms,expires_at_ms) VALUES('one','g-pending','lead','mine','pl','co',1000,$1)`, farAhead)
	inProject("two")
	exec(`INSERT INTO users (id, project_id, email, created_at_ms, updated_at_ms) VALUES ('boss','two','boss@example.com',1,1)`)
	exec(`INSERT INTO users (id, project_id, email, kind, owner_user_id, created_at_ms, updated_at_ms) VALUES ('theirs','two','','agent','boss',1,1)`)
	exec(insertKey, "two", "k-two", "theirs", []byte{0x30, 1}, "g-two", "boss", 0, "")

	for _, version := range []uint{77, 76, 77} {
		migrateToVersion(t, scratch, version)
		var columns int
		require.NoError(t, raw.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns WHERE (table_name='teammate_keys' AND column_name IN ('teammate_owner_id','registrar_credential_id')) OR (table_name='hire_grants' AND column_name='teammate_owner_id')`).Scan(&columns))
		require.Equal(t, map[bool]int{true: 3, false: 0}[version == 77], columns)
		var claims, index bool
		require.NoError(t, raw.QueryRow(ctx, `SELECT to_regclass('revoked_teammate_claims') IS NOT NULL, to_regclass('teammate_keys_teammate_idx') IS NOT NULL`).Scan(&claims, &index))
		require.Equal(t, version == 77, claims)
		require.Equal(t, version == 77, index)
	}

	type binding struct {
		owner, credential, reason string
		working                   bool
	}
	read := func(project, id string) (binding, int64) {
		t.Helper()
		inProject(project)
		var b binding
		var revokedAt int64
		require.NoError(t, raw.QueryRow(ctx, `SELECT teammate_owner_id,registrar_credential_id,revocation_reason,revoked_at_ms FROM teammate_keys WHERE id=$1`, id).Scan(&b.owner, &b.credential, &b.reason, &revokedAt))
		b.working = revokedAt == 0
		return b, revokedAt
	}
	for id, want := range map[string]binding{
		"k-owner":     {owner: "lead", credential: "cred-one", working: true},
		"k-admin":     {credential: "cred-one", reason: storedReasonRemoved},
		"k-gone":      {credential: "cred-one", reason: storedReasonRemoved},
		"k-old":       {owner: "lead", credential: "cred-one", reason: "released"},
		"k-drain":     {credential: "cred-one", reason: storedReasonRemoved},
		"k-ungranted": {owner: "", credential: "", reason: storedReasonRemoved},
	} {
		got, _ := read("one", id)
		require.Equal(t, want, got, id)
	}
	two, _ := read("two", "k-two")
	require.Equal(t, binding{owner: "boss", reason: storedReasonRemoved}, two, "a project with two credentials of the kind cannot say which registered the key")
	_, oldAt := read("one", "k-old")
	require.Equal(t, int64(5), oldAt, "a key already revoked keeps its time")
	_, drainAt := read("one", "k-drain")
	require.LessOrEqual(t, drainAt, time.Now().UnixMilli(), "a key that was draining stops now")
	var grantOwner string
	require.NoError(t, raw.QueryRow(ctx, `SELECT teammate_owner_id FROM hire_grants WHERE id='g-pending'`).Scan(&grantOwner))
	require.Empty(t, grantOwner, "a grant made before owners were recorded names none")

	_, err = raw.Exec(ctx, insertKey, "one", "k-unbound", "mine", []byte{0x30, 9}, "g-unbound", "lead", 0, "")
	require.ErrorContains(t, err, "teammate_keys_bound", "no working key without its owner and its registering credential")
}

// namesBefore0078 matches the names migration 0078 replaces, as a table,
// column, constraint, index or policy carries them.
var namesBefore0078 = regexp.MustCompile(`teammate|hire_grant|workstation|placement|company|registrar|(^|[.])(used_)?claim_id$`)

// schemaNames lists every table, index, column, constraint and policy of the
// public schema, each as "kind:name" (a column as "column:table.name").
func schemaNames(ctx context.Context, t *testing.T, conn *pgx.Conn) []string {
	t.Helper()
	rows, err := conn.Query(ctx, `
		SELECT 'relation:' || c.relname FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace
		UNION ALL SELECT 'column:' || table_name || '.' || column_name FROM information_schema.columns WHERE table_schema = 'public'
		UNION ALL SELECT 'constraint:' || conname FROM pg_constraint WHERE connamespace = 'public'::regnamespace
		UNION ALL SELECT 'policy:' || policyname FROM pg_policies WHERE schemaname = 'public'`)
	require.NoError(t, err)
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	return names
}

// Migration 0078 renames the non-human identity key tables, their columns,
// constraints, indexes and policies, the provisioning credential's kind and
// three revocation reasons, in place: every row is kept under its new names,
// row security stays on, and the store reads what it finds. The values the
// old columns named become labels under those names, so an approval made
// before the migration still registers a key that carries them. The down
// migration puts the old names and columns back.
func TestNonHumanIdentityKeyMigration0078Renames(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	scratch := createScratchDatabase(ctx, t, dsn)
	migrateToVersion(t, scratch, 77)
	raw, err := pgx.Connect(ctx, scratch)
	require.NoError(t, err)
	defer func() { _ = raw.Close(ctx) }()
	exec := func(sql string, args ...any) {
		t.Helper()
		_, err := raw.Exec(ctx, sql, args...)
		require.NoError(t, err, sql)
	}
	inProject := func(project string) {
		t.Helper()
		exec(`SELECT set_config('app.current_project_id',$1,false)`, project)
	}
	pairs := func(sql string, args ...any) [][2]string {
		t.Helper()
		rows, err := raw.Query(ctx, sql, args...)
		require.NoError(t, err, sql)
		out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) ([2]string, error) {
			var pair [2]string
			return pair, row.Scan(&pair[0], &pair[1])
		})
		require.NoError(t, err, sql)
		return out
	}
	farAhead := time.Now().Add(24 * time.Hour).UnixMilli()

	exec(`INSERT INTO projects (id, storage_scope_id, created_at_ms, updated_at_ms) VALUES ('one','scope-one',0,0),('two','scope-two',0,0)`)
	exec(`INSERT INTO project_credentials (id, project_id, kind, public_id, created_at_ms) VALUES
		('cred-one','one','teammate_key_manager','tk_one',0),
		('cred-one-directory','one','directory_reader','dk_one',0),
		('cred-two','two','teammate_key_manager','tk_two',0)`)
	exec(`UPDATE project_credentials SET status='revoked', revoked_at_ms=1 WHERE id='cred-two'`)

	const insertKey = `INSERT INTO teammate_keys(project_id,id,claim_id,teammate_id,company_id,workstation_id,public_key,algorithm,grant_id,owner_user_id,teammate_owner_id,registrar_credential_id,created_at_ms,revoked_at_ms,revocation_reason)
		VALUES($1,$2,'claim-'||$2,'agent','co-'||$2,'w-'||$2,$3,'ecdsa_p256','grant-'||$2,'approver','owner',$4,1000,$5,$6)`
	inProject("one")
	for i, key := range []struct {
		id, reason string
		revokedAt  int64
	}{{"working", "", 0}, {"was-released", "released", 5}, {"was-reclaimed", "reclaimed", 6}, {"was-drifted", "drifted", 7}, {"was-removed", "removed", 8}, {"was-stopped", "stopped", 9}} {
		exec(insertKey, "one", key.id, []byte{0x30, byte(i)}, "cred-one", key.revokedAt, key.reason)
	}
	exec(`INSERT INTO teammate_key_challenges(project_id,id,key_id,message,created_at_ms,expires_at_ms) VALUES('one','challenge','working','m',1000,61000)`)
	exec(`INSERT INTO hire_grants(project_id,id,owner_user_id,teammate_owner_id,teammate_id,placement_id,company_id,created_at_ms,expires_at_ms,used_at_ms,used_claim_id) VALUES
		('one','grant-working','approver','owner','agent','pl-working','co-working',900,$1,1000,'claim-working'),
		('one','grant-pending','approver','owner','agent','pl-pending','co-pending',900,$1,0,'')`, farAhead)
	exec(`INSERT INTO revoked_teammate_claims(project_id,claim_id,revoked_at_ms,revocation_reason) VALUES('one','claim-early',3000,'reclaimed')`)
	inProject("two")
	exec(insertKey, "two", "elsewhere", []byte{0x30, 1}, "cred-two", int64(4), "drifted")
	exec(`INSERT INTO revoked_teammate_claims(project_id,claim_id,revoked_at_ms,revocation_reason) VALUES('two','claim-early',3000,'released')`)

	keysOfOne := [][2]string{{"was-drifted", "key_compromised"}, {"was-reclaimed", "retired"}, {"was-released", "unenrolled"}, {"was-removed", "removed"}, {"was-stopped", "stopped"}, {"working", ""}}
	keysOfOneBefore := [][2]string{{"was-drifted", "drifted"}, {"was-reclaimed", "reclaimed"}, {"was-released", "released"}, {"was-removed", "removed"}, {"was-stopped", "stopped"}, {"working", ""}}
	for _, version := range []uint{78, 77, 78} {
		migrateToVersion(t, scratch, version)
		var old []string
		for _, name := range schemaNames(ctx, t, raw) {
			if namesBefore0078.MatchString(name) {
				old = append(old, name)
			}
		}
		kinds := pairs(`SELECT id, kind FROM project_credentials ORDER BY id`)
		var kindCheck string
		require.NoError(t, raw.QueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname='project_credentials_kind_check'`).Scan(&kindCheck))
		if version == 77 {
			require.NotEmpty(t, old, "the down migration puts the old names back")
			require.Equal(t, [][2]string{{"cred-one", "teammate_key_manager"}, {"cred-one-directory", "directory_reader"}, {"cred-two", "teammate_key_manager"}}, kinds)
			require.Contains(t, kindCheck, "teammate_key_manager")
			require.NotContains(t, kindCheck, service.CredentialKindNonHumanIdentityKeyProvisioner)
			inProject("one")
			require.Equal(t, keysOfOneBefore, pairs(`SELECT id, revocation_reason FROM teammate_keys WHERE project_id='one' ORDER BY id`))
			require.Equal(t, [][2]string{{"co-working", "w-working"}}, pairs(`SELECT company_id, workstation_id FROM teammate_keys WHERE project_id='one' AND id='working'`), "a key gets its two columns back from its labels")
			require.Equal(t, [][2]string{{"pl-pending", "co-pending"}, {"pl-working", "co-working"}}, pairs(`SELECT placement_id, company_id FROM hire_grants WHERE project_id='one' ORDER BY id`), "and an approval its two")
			require.Equal(t, [][2]string{{"claim-early", "reclaimed"}}, pairs(`SELECT claim_id, revocation_reason FROM revoked_teammate_claims WHERE project_id='one'`))
			continue
		}
		require.Empty(t, old, "no table, column, constraint, index or policy keeps a name 0078 replaces")
		require.Equal(t, [][2]string{{"cred-one", service.CredentialKindNonHumanIdentityKeyProvisioner}, {"cred-one-directory", service.CredentialKindDirectoryReader}, {"cred-two", service.CredentialKindNonHumanIdentityKeyProvisioner}}, kinds, "a revoked credential's kind is renamed too")
		require.Contains(t, kindCheck, service.CredentialKindNonHumanIdentityKeyProvisioner)
		require.NotContains(t, kindCheck, "teammate_key_manager")
	}

	tables := []string{"non_human_identity_keys", "non_human_identity_key_challenges", "non_human_identity_key_approvals", "non_human_identity_key_revoked_external_ids"}
	var secured int
	require.NoError(t, raw.QueryRow(ctx, `SELECT count(*) FROM pg_class WHERE relnamespace='public'::regnamespace AND relname = ANY($1) AND relrowsecurity AND relforcerowsecurity`, tables).Scan(&secured))
	require.Equal(t, len(tables), secured, "row security stays enabled and forced on every table")
	policies := pairs(`SELECT tablename::text, policyname::text FROM pg_policies WHERE schemaname='public' AND tablename = ANY($1) AND qual LIKE '%app.current_project_id%' ORDER BY 1`, tables)
	require.Equal(t, [][2]string{
		{"non_human_identity_key_approvals", "non_human_identity_key_approvals_project_isolation"},
		{"non_human_identity_key_challenges", "non_human_identity_key_challenges_project_isolation"},
		{"non_human_identity_key_revoked_external_ids", "non_human_identity_key_revoked_external_ids_project_isolation"},
		{"non_human_identity_keys", "non_human_identity_keys_project_isolation"},
	}, policies, "each table keeps its project isolation policy, under its new name")

	inProject("one")
	require.Equal(t, keysOfOne, pairs(`SELECT id, revocation_reason FROM non_human_identity_keys WHERE project_id='one' ORDER BY id`))
	require.Equal(t, [][2]string{{"challenge", "working"}}, pairs(`SELECT id, key_id FROM non_human_identity_key_challenges WHERE project_id='one'`), "a pending challenge stays with its key")
	require.Equal(t, [][2]string{
		{"grant-pending", `{"company_id": "co-pending", "placement_id": "pl-pending"}`},
		{"grant-working", `{"company_id": "co-working", "placement_id": "pl-working"}`},
	}, pairs(`SELECT id, labels::text FROM non_human_identity_key_approvals WHERE project_id='one' ORDER BY id`), "an approval's two values become its labels")
	require.Equal(t, [][2]string{{"grant-pending", ""}, {"grant-working", "claim-working"}}, pairs(`SELECT id, used_external_id FROM non_human_identity_key_approvals WHERE project_id='one' ORDER BY id`))
	require.Equal(t, [][2]string{{"claim-early", "retired"}}, pairs(`SELECT external_id, revocation_reason FROM non_human_identity_key_revoked_external_ids WHERE project_id='one'`))
	inProject("two")
	require.Equal(t, [][2]string{{"elsewhere", "key_compromised"}}, pairs(`SELECT id, revocation_reason FROM non_human_identity_keys WHERE project_id='two'`))
	require.Equal(t, [][2]string{{"claim-early", "unenrolled"}}, pairs(`SELECT external_id, revocation_reason FROM non_human_identity_key_revoked_external_ids WHERE project_id='two'`))

	inProject("one")
	const insertRenamed = `INSERT INTO non_human_identity_keys(project_id,id,external_id,agent_user_id,labels,public_key,algorithm,approval_id,approved_by_user_id,agent_owner_user_id,provisioner_credential_id,created_at_ms) VALUES('one',$1,$1,'agent',$2::jsonb,$3,'ecdsa_p256',$4,$5,$6,$7,1000)`
	_, err = raw.Exec(ctx, insertRenamed, "unbound", "{}", []byte{0x30, 20}, "approval", "approver", "", "")
	require.ErrorContains(t, err, "non_human_identity_keys_bound", "no working key without its agent's owner and registering credential")
	_, err = raw.Exec(ctx, insertRenamed, "unapproved", "{}", []byte{0x30, 21}, "", "", "owner", "cred-one")
	require.ErrorContains(t, err, "non_human_identity_keys_approved", "no working key without its approval")
	_, err = raw.Exec(ctx, insertRenamed, "mislabelled", `["not", "an", "object"]`, []byte{0x30, 22}, "approval", "approver", "owner", "cred-one")
	require.ErrorContains(t, err, "non_human_identity_keys_labels_check", "labels are an object")
	_, err = raw.Exec(ctx, `INSERT INTO project_credentials (id, project_id, kind, public_id, created_at_ms) VALUES ('cred-old','one','teammate_key_manager','tk_old',0)`)
	require.ErrorContains(t, err, "project_credentials_kind_check", "the old kind is no longer a kind")

	repo, err := New(ctx, Config{DSN: scratch, ProjectID: "one"})
	require.NoError(t, err)
	defer repo.Close()
	working, err := repo.GetNonHumanIdentityKey(ctx, "working")
	require.NoError(t, err)
	want := &service.NonHumanIdentityKey{ID: "working", ExternalID: "claim-working", NonHumanIdentityID: "agent", Labels: map[string]string{"company_id": "co-working", "workstation_id": "w-working"}, PublicKey: []byte{0x30, 0}, Algorithm: service.NonHumanIdentityKeyECDSAP256, ApprovalID: "grant-working", ApprovedByUserID: "approver", NonHumanIdentityOwnerUserID: "owner", ProvisionerCredentialID: "cred-one", CreatedAtMs: 1000}
	require.Equal(t, want, working, "the store reads a key registered before the rename, its two values as labels")
	again, err := repo.RegisterNonHumanIdentityKey(ctx, want)
	require.NoError(t, err)
	require.Equal(t, want, again, "its external id still has it")
	require.NoError(t, repo.CreateNonHumanIdentityKeyChallenge(ctx, &service.NonHumanIdentityKeyChallenge{ID: "after", KeyID: "working", Message: "m", CreatedAtMs: 2000, ExpiresAtMs: 62000}), "the renamed credential still stands behind its key")

	late := &service.NonHumanIdentityKey{ID: "late", ExternalID: "claim-late", NonHumanIdentityID: "agent", Labels: map[string]string{"company_id": "co-pending", "workstation_id": "w-late"}, PublicKey: []byte{0x30, 30}, Algorithm: service.NonHumanIdentityKeyECDSAP256, ApprovalID: "grant-pending", NonHumanIdentityOwnerUserID: "owner", ProvisionerCredentialID: "cred-one", CreatedAtMs: 2000}
	_, err = repo.RegisterNonHumanIdentityKey(ctx, late)
	require.ErrorIs(t, err, service.ErrNonHumanIdentityKeyApprovalRefused, "an approval made before the rename still asks for the placement it named")
	late.Labels["placement_id"] = "pl-pending"
	registered, err := repo.RegisterNonHumanIdentityKey(ctx, late)
	require.NoError(t, err, "and registers the key that carries what it was made for")
	require.Equal(t, "approver", registered.ApprovedByUserID)
}
