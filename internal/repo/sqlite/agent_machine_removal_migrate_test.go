package sqlite

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// agentMachineRemovalVersion is the migration that removes agent machines.
const agentMachineRemovalVersion = 39

// machineRemovalDB is a store's database driven in SQL, at whatever schema
// version the test has migrated it to.
type machineRemovalDB struct {
	t    *testing.T
	repo *sqliteRepository
}

func (d machineRemovalDB) exec(query string, args ...any) {
	d.t.Helper()
	_, err := d.repo.db.Exec(context.Background(), query, args...)
	require.NoError(d.t, err, query)
}

func (d machineRemovalDB) count(query string, args ...any) int {
	d.t.Helper()
	var n int
	require.NoError(d.t, d.repo.db.QueryRow(context.Background(), query, args...).Scan(&n), query)
	return n
}

// grant inserts a live delegated grant owner approved from the session sid.
func (d machineRemovalDB) grant(id, owner, sid string) {
	d.t.Helper()
	d.exec(`INSERT INTO agent_authorizations(project_id,id,client_id,owner_id,agent_id,human_sid,data_json,revision,expires_at_ms) VALUES('acme',$1,'client',$2,'agent',$3,'{}',1,60000)`, id, owner, sid)
}

func (d machineRemovalDB) revoked(table, id string) bool {
	d.t.Helper()
	return d.count(`SELECT count(*) FROM `+table+` WHERE project_id='acme' AND id=$1 AND revoked_at_ms<>0`, id) == 1
}

// machineSchema counts what the schema still holds of agent machines: their
// tables, and every table, index and trigger whose definition names them or
// the column that tied a delegation to one.
func (d machineRemovalDB) machineSchema() int {
	d.t.Helper()
	return d.count(`SELECT count(*) FROM sqlite_master WHERE name LIKE 'agent_machine%' OR sql LIKE '%agent_machine%' OR sql LIKE '%machine_id%'`)
}

// TestAgentMachineRemovalMigration: 0039 drops the machine tables, the
// delegations machines held and the agent_machine grant type, keeps the
// grants owners approved, and leaves no trigger naming what it dropped, so
// every row change that revokes agent authority still succeeds and still
// revokes. Rolled back, the machine schema and its triggers work again.
func TestAgentMachineRemovalMigration(t *testing.T) {
	t.Parallel()
	repo := newTestRepo(t, "acme")
	d := machineRemovalDB{t: t, repo: repo}
	source, err := iofs.New(migrationFS, "migrations")
	require.NoError(t, err)
	previous, err := source.Prev(agentMachineRemovalVersion)
	require.NoError(t, err)
	require.Zero(t, d.machineSchema(), "the current schema")

	migrateTo(t, repo.db.db, previous)
	registration, err := json.Marshal(service.OAuthClientRegistration{
		Name: "Acme desktop", RedirectURIs: []string{"http://127.0.0.1/callback"},
		Resources:  []service.OAuthResourceBounds{{Resource: "urn:example:records", Product: "records", Scopes: []string{"read"}}},
		GrantTypes: []string{service.OAuthGrantAuthorizationCode, "agent_machine", service.OAuthGrantRefreshToken},
	})
	require.NoError(t, err)
	d.exec(`INSERT INTO users(id,project_id,email,created_at_ms,updated_at_ms) VALUES ('owner','acme','owner@example.test',1,1),('guardian','acme','guardian@example.test',1,1),('renter','acme','renter@example.test',1,1)`)
	d.exec(`INSERT INTO guardian_edges(project_id,guardian_user_id,child_user_id,created_at_ms) VALUES ('acme','guardian','owner',1)`)
	d.exec(`INSERT INTO sessions(id,project_id,sid,user_id,created_at_ms) VALUES ('session','acme','owner-sid','owner',1)`)
	d.exec(`INSERT INTO refresh_tokens(id,project_id,token_hash,user_id,expires_at_ms,created_at_ms,sid) VALUES ('refresh','acme','hash','owner',60000,1,'owner-sid')`)
	d.exec(`INSERT INTO oauth_clients(project_id,id,kind,registration_json,revision,created_at_ms,updated_at_ms) VALUES('acme','client','native_public',$1,3,1,1)`, string(registration))
	for _, owner := range []string{"owner", "renter"} {
		d.exec(`INSERT INTO agent_machines(project_id,id,owner_id,client_id,data_json,registration_json,revision) VALUES('acme',$1,$2,'client','{}','{}',1)`, owner+"-machine", owner)
		d.exec(`INSERT INTO agent_machine_challenges(project_id,id,machine_id,data_json,created_at_ms,expires_at_ms) VALUES('acme',$1,$2,'{}',1,2)`, owner+"-challenge", owner+"-machine")
		d.exec(`INSERT INTO agent_authorizations(project_id,id,client_id,owner_id,agent_id,machine_id,data_json,revision,expires_at_ms) VALUES('acme',$1,'client',$2,'agent',$3,$4,1,0)`,
			owner+"-delegation", owner, owner+"-machine", `{"MachinePublicKey":"`+owner+`-key"}`)
	}
	d.grant("kept", "owner", "owner-sid")

	// The schema the rollback restored works: a password change still revokes
	// the owner's machine, and the machine its delegation.
	d.exec(`UPDATE users SET password_hash='changed' WHERE id='renter'`)
	require.True(t, d.revoked("agent_machines", "renter-machine"))
	require.True(t, d.revoked("agent_authorizations", "renter-delegation"))
	require.False(t, d.revoked("agent_machines", "owner-machine"))

	migrateTo(t, repo.db.db, agentMachineRemovalVersion)
	require.Zero(t, d.machineSchema())
	require.Zero(t, d.count(`SELECT count(*) FROM pragma_table_info('agent_authorizations') WHERE name='machine_id'`))
	require.Zero(t, d.count(`SELECT count(*) FROM agent_authorizations WHERE id LIKE '%-delegation'`), "the delegations machines held")
	require.Equal(t, 1, d.count(`SELECT count(*) FROM agent_authorizations WHERE id='kept' AND revoked_at_ms=0`), "the grant an owner approved")
	// Read in SQL: the store's own reads follow the latest schema, not 0039's.
	var storedRegistration []byte
	var revision int64
	require.NoError(t, repo.db.QueryRow(context.Background(), `SELECT registration_json, revision FROM oauth_clients WHERE project_id='acme' AND id='client'`).Scan(&storedRegistration, &revision))
	var stored service.OAuthClientRegistration
	require.NoError(t, json.Unmarshal(storedRegistration, &stored))
	require.Equal(t, []string{service.OAuthGrantAuthorizationCode, service.OAuthGrantRefreshToken}, stored.GrantTypes)
	require.NoError(t, stored.Validate())
	require.EqualValues(t, 3, revision, "the client's revision, and so the grants approved under it")

	for i, change := range []struct{ name, query string }{
		{"a user's password", `UPDATE users SET password_hash='changed' WHERE id='owner'`},
		{"a user's email", `UPDATE users SET email='changed@example.test' WHERE id='owner'`},
		{"a user's status", `UPDATE users SET status='deactivated' WHERE id='owner'`},
		{"a guardian edge's deletion", `DELETE FROM guardian_edges WHERE child_user_id='owner'`},
		{"an OAuth client's revision", `UPDATE oauth_clients SET revision=revision+1 WHERE id='client'`},
		{"a session's revocation", `UPDATE sessions SET revoked_at_ms=5 WHERE sid='owner-sid'`},
		{"a refresh token's deletion", `DELETE FROM refresh_tokens WHERE id='refresh'`},
		{"a session's deletion", `DELETE FROM sessions WHERE sid='owner-sid'`},
		{"a project setting", `UPDATE projects SET config_json='{"access":{"mode":"open"}}' WHERE id='acme'`},
		{"a user's deletion", `DELETE FROM users WHERE id='owner'`},
	} {
		id := fmt.Sprintf("grant-%d", i)
		d.grant(id, "owner", "owner-sid")
		d.exec(change.query)
		require.True(t, d.revoked("agent_authorizations", id), change.name)
	}
	require.Equal(t, 1, d.count(`SELECT count(*) FROM audit_events WHERE project_id='acme' AND event_type='agent_oauth_revoked' AND target='grant-8' AND actor='system:agent_authority'`),
		"the project setting records the grant it revoked")
	require.Zero(t, d.count(`SELECT count(*) FROM audit_events WHERE event_type='agent_machine_revoked'`))
}

// TestAgentMachineMigrationRoundTrip: 0025, which added agent machines, still
// applies and rolls back from the schema that no longer has them.
func TestAgentMachineMigrationRoundTrip(t *testing.T) {
	repo := newTestRepo(t, "machine-migration")
	for _, version := range []uint{24, 25, 24, 25} {
		migrateTo(t, repo.db.db, version)
		var count int
		require.NoError(t, repo.db.QueryRow(context.Background(), "SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('agent_machines','agent_machine_challenges')").Scan(&count))
		if version == 25 {
			require.Equal(t, 2, count)
		} else {
			require.Zero(t, count)
		}
	}
}
