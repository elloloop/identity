package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// agentMachineRemovalVersion is the migration that removes agent machines.
const agentMachineRemovalVersion = 80

// ownedScratchDatabase creates a database owned by a role that is neither a
// superuser nor exempt from row-level security, and returns a DSN that signs
// in as that role. Migrations and statements run through it meet FORCE ROW
// LEVEL SECURITY as a deployment's migrating role does.
func ownedScratchDatabase(ctx context.Context, t *testing.T, adminDSN string) string {
	t.Helper()
	const password = "machine_removal_pw"
	suffix := time.Now().UnixNano()
	role := fmt.Sprintf("machine_removal_role_%d", suffix)
	database := fmt.Sprintf("machine_removal_db_%d", suffix)
	admin, err := pgx.Connect(ctx, adminDSN)
	require.NoError(t, err)
	defer func() { _ = admin.Close(ctx) }()
	_, err = admin.Exec(ctx, fmt.Sprintf(`CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS`, role, password))
	require.NoError(t, err)
	_, err = admin.Exec(ctx, fmt.Sprintf(`CREATE DATABASE %s OWNER %s`, database, role))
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
	u.User = url.UserPassword(role, password)
	u.Path = "/" + database
	return u.String()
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

// grant inserts a live delegated grant the project's owner approved from
// their session.
func (d machineRemovalDB) grant(project, id string) {
	d.t.Helper()
	d.exec(`INSERT INTO agent_authorizations(project_id,id,client_id,owner_id,agent_id,human_sid,data_json,revision,expires_at_ms)
		VALUES($1,$2,'client',$3,'agent',$4,'{}',1,60000)`, project, id, project+"-owner", project+"-sid")
}

func (d machineRemovalDB) revoked(table, project, id string) bool {
	d.t.Helper()
	return d.count(`SELECT count(*) FROM `+table+` WHERE project_id=$1 AND id=$2 AND revoked_at_ms<>0`, project, id) == 1
}

// machine registers a machine of the project's owner, with a pending
// challenge and the delegation it holds for an agent.
func (d machineRemovalDB) machine(project string) {
	d.t.Helper()
	d.exec(`INSERT INTO agent_machines(project_id,id,owner_id,client_id,data_json,registration_json,revision)
		VALUES($1,'machine',$2,'client','{}','{}',1)`, project, project+"-owner")
	d.exec(`INSERT INTO agent_machine_challenges(project_id,id,machine_id,data_json,created_at_ms,expires_at_ms)
		VALUES($1,'challenge','machine','{}',1,2)`, project)
	d.exec(`INSERT INTO agent_authorizations(project_id,id,client_id,owner_id,agent_id,machine_id,data_json,revision,expires_at_ms)
		VALUES($1,'delegation','client',$2,'agent','machine','{"MachinePublicKey":"key"}',1,0)`, project, project+"-owner")
}

// seed gives the project an owner with a guardian, a session and its refresh
// token, a tenant the owner belongs to, an OAuth client registered for
// machines, a machine and a grant the owner approved.
func (d machineRemovalDB) seed(project string, registration []byte) {
	d.t.Helper()
	owner, guardian, tenant := project+"-owner", project+"-guardian", project+"-tenant"
	d.exec(`INSERT INTO projects(id,storage_scope_id,created_at_ms,updated_at_ms) VALUES($1,$1,1,1)`, project)
	d.scope(project)
	d.exec(`INSERT INTO users(id,project_id,email,created_at_ms,updated_at_ms) VALUES($2,$1,$3,1,1),($4,$1,$5,1,1)`,
		project, owner, owner+"@example.test", guardian, guardian+"@example.test")
	d.exec(`INSERT INTO guardian_edges(project_id,guardian_user_id,child_user_id,created_at_ms) VALUES($1,$2,$3,1)`, project, guardian, owner)
	d.exec(`INSERT INTO sessions(id,project_id,sid,user_id,created_at_ms) VALUES($2,$1,$3,$4,1)`, project, project+"-session", project+"-sid", owner)
	d.exec(`INSERT INTO refresh_tokens(id,project_id,token_hash,user_id,expires_at_ms,created_at_ms,sid) VALUES($2,$1,$3,$4,60000,1,$5)`,
		project, project+"-refresh", project+"-hash", owner, project+"-sid")
	d.exec(`INSERT INTO tenants(id,project_id,status,created_at_ms,updated_at_ms) VALUES($2,$1,'claimed',1,1)`, project, tenant)
	d.exec(`INSERT INTO tenant_memberships(id,project_id,tenant_id,user_id,source,role,status,created_at_ms,updated_at_ms)
		VALUES($2,$1,$3,$4,'added','member','active',1,1)`, project, project+"-membership", tenant, owner)
	d.exec(`INSERT INTO oauth_clients(project_id,id,kind,registration_json,revision,created_at_ms,updated_at_ms)
		VALUES($1,'client','native_public',$2::jsonb,3,1,1)`, project, string(registration))
	d.machine(project)
	d.grant(project, "kept")
}

// machineSchema lists what the schema still holds of agent machines: their
// tables, the column that tied a delegation to one, and every function whose
// body names either. A function left naming a dropped table is found only
// when a statement fires it, so the bodies are read.
func (d machineRemovalDB) machineSchema() []string {
	d.t.Helper()
	rows, err := d.conn.Query(d.ctx, `
		SELECT 'table ' || c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
		 WHERE n.nspname=current_schema() AND c.relkind='r' AND c.relname LIKE 'agent\_machine%'
		UNION ALL
		SELECT 'column ' || table_name || '.' || column_name FROM information_schema.columns
		 WHERE table_schema=current_schema() AND column_name='machine_id'
		UNION ALL
		SELECT 'function ' || p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
		 WHERE n.nspname=current_schema() AND (p.proname LIKE '%agent\_machine%' OR p.prosrc LIKE '%agent\_machine%' OR p.prosrc LIKE '%machine\_id%')`)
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

// TestAgentMachineRemovalMigration: 0080, run by a role under forced
// row-level security, drops the machine tables, every project's machine
// delegations and the agent_machine grant type, and keeps the grants owners
// approved. No function is left naming what it dropped, so every row change
// that revokes agent authority still succeeds and still revokes: a user's
// password, email, status or deletion, a guardian edge's deletion, an OAuth
// client's revision, the end of a session, a project setting, a login policy
// and a tenant's status. Rolled back, the machine schema and its functions
// work again, and the migration applies a second time.
func TestAgentMachineRemovalMigration(t *testing.T) {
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
	previous, err := source.Prev(agentMachineRemovalVersion)
	require.NoError(t, err)
	migrateToVersion(t, dsn, previous)
	conn, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	d := machineRemovalDB{ctx: ctx, t: t, conn: conn}

	registration, err := json.Marshal(service.OAuthClientRegistration{
		Name: "Acme desktop", RedirectURIs: []string{"http://127.0.0.1/callback"},
		Resources:  []service.OAuthResourceBounds{{Resource: "urn:example:records", Product: "records", Scopes: []string{"read"}}},
		GrantTypes: []string{service.OAuthGrantAuthorizationCode, "agent_machine", service.OAuthGrantRefreshToken},
	})
	require.NoError(t, err)
	const acme, other = "acme", "other"
	for _, project := range []string{acme, other} {
		d.seed(project, registration)
	}

	migrateToVersion(t, dsn, agentMachineRemovalVersion)
	require.Empty(t, d.machineSchema())
	for _, project := range []string{acme, other} {
		d.scope(project)
		require.Zero(t, d.count(`SELECT count(*) FROM agent_authorizations WHERE id='delegation'`), "%s: the delegation its machine held", project)
		require.Equal(t, 1, d.count(`SELECT count(*) FROM agent_authorizations WHERE id='kept' AND revoked_at_ms=0`), "%s: the grant its owner approved", project)
		var stored []byte
		var revision int64
		require.NoError(t, conn.QueryRow(ctx, `SELECT registration_json, revision FROM oauth_clients WHERE id='client'`).Scan(&stored, &revision))
		var kept service.OAuthClientRegistration
		require.NoError(t, json.Unmarshal(stored, &kept))
		require.Equal(t, []string{service.OAuthGrantAuthorizationCode, service.OAuthGrantRefreshToken}, kept.GrantTypes, project)
		require.NoError(t, kept.Validate(), project)
		require.EqualValues(t, 3, revision, "%s: the client's revision, and so the grants approved under it", project)
	}

	d.scope(acme)
	owner := acme + "-owner"
	changes := []struct {
		name, query string
		args        []any
	}{
		{"a user's password", `UPDATE users SET password_hash='changed' WHERE id=$1`, []any{owner}},
		{"a user's email", `UPDATE users SET email='changed@example.test' WHERE id=$1`, []any{owner}},
		{"a user's status", `UPDATE users SET status='deactivated' WHERE id=$1`, []any{owner}},
		{"a guardian edge's deletion", `DELETE FROM guardian_edges WHERE child_user_id=$1`, []any{owner}},
		{"an OAuth client's revision", `UPDATE oauth_clients SET revision=revision+1 WHERE id='client'`, nil},
		{"a session's revocation", `UPDATE sessions SET revoked_at_ms=5 WHERE sid=$1`, []any{acme + "-sid"}},
		{"a refresh token's deletion", `DELETE FROM refresh_tokens WHERE id=$1`, []any{acme + "-refresh"}},
		{"a session's deletion", `DELETE FROM sessions WHERE sid=$1`, []any{acme + "-sid"}},
		{"a tenant's status", `UPDATE tenants SET status='suspended' WHERE id=$1`, []any{acme + "-tenant"}},
		{"a login policy", `INSERT INTO login_policies(id,project_id,tenant_id,created_at_ms,updated_at_ms) VALUES('acme-policy',$1,$2,1,1)`, []any{acme, acme + "-tenant"}},
		{"a project setting", `UPDATE projects SET config_json='{"access":{"mode":"open"}}'::jsonb WHERE id=$1`, []any{acme}},
		{"a user's deletion", `DELETE FROM users WHERE id=$1`, []any{owner}},
	}
	for i, change := range changes {
		id := fmt.Sprintf("grant-%d", i)
		d.grant(acme, id)
		d.exec(change.query, change.args...)
		require.True(t, d.revoked("agent_authorizations", acme, id), change.name)
	}
	for _, recorded := range []struct{ grant, cause string }{{"grant-9", "login_policy"}, {"grant-10", "project_settings"}} {
		require.Equal(t, 1, d.count(`SELECT count(*) FROM audit_events WHERE event_type='agent_oauth_revoked' AND actor='system:agent_authority' AND target=$1 AND details->>'cause'=$2`,
			recorded.grant, recorded.cause), recorded.cause)
	}
	require.Zero(t, d.count(`SELECT count(*) FROM audit_events WHERE event_type='agent_machine_revoked'`))
	d.scope(other)
	require.False(t, d.revoked("agent_authorizations", other, "kept"), "another project's grant")

	migrateToVersion(t, dsn, previous)
	require.ElementsMatch(t, []string{
		"table agent_machines", "table agent_machine_challenges",
		"column agent_authorizations.machine_id", "column agent_machine_challenges.machine_id",
		"function revoke_agent_machine_children",
		"function revoke_agent_oauth_user_authority", "function revoke_agent_oauth_session_authority",
		"function revoke_agent_oauth_client_authority", "function revoke_agent_oauth_guardian_authority",
		"function invalidate_agent_oauth_project", "function invalidate_agent_oauth_governed",
	}, d.machineSchema(), "the schema of the version before")
	d.machine(other)
	d.exec(`UPDATE users SET password_hash='changed' WHERE id=$1`, other+"-owner")
	require.True(t, d.revoked("agent_machines", other, "machine"), "a password change revokes the owner's machine again")
	require.True(t, d.revoked("agent_authorizations", other, "delegation"), "and the machine its delegation")

	migrateToVersion(t, dsn, agentMachineRemovalVersion)
	require.Empty(t, d.machineSchema())
	require.Zero(t, d.count(`SELECT count(*) FROM agent_authorizations WHERE id='delegation'`))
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
