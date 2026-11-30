package postgres

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// Each test here asserts the behaviour the upgrade should have, so it fails
// while the defect it describes is present.

// The schema a v5 database is at, and the one v6.0.0 migrates it to.
const (
	redTeamV5Schema = 78
	redTeamV6Schema = 83
)

// The sweep policy a project gets when it sets nothing: 90 days of dormancy
// and 7 days of orphan grace (defaultNonHumanIdentityDormantSuspendDays and
// defaultNonHumanIdentityOrphanGraceDays in
// internal/service/non_human_identities_config.go).
var redTeamDefaultSweepPolicy = service.NonHumanIdentitySweepPolicy{
	Dormant:     90 * 24 * time.Hour,
	OrphanGrace: 7 * 24 * time.Hour,
}

// redTeamV5Grant is a delegated grant as v5 stored it: the JSON of its
// AgentAuthorization, approved, not a machine's.
const redTeamV5Grant = `{"ID":"%[1]s","MachineID":"","MachinePublicKey":"","ClientID":"client","ClientRevision":1,
 "RedirectURI":"http://127.0.0.1/callback","State":"state","Resource":"urn:example:records","Product":"records",
 "Scopes":["read"],"Challenge":"challenge","CreatedAtMs":1,"ExpiresAtMs":%[4]d,"Revision":1,"Decision":"approved",
 "OwnerID":"%[2]s","AgentID":"%[3]s","HumanSID":"sid","ConsentAtMs":1,"GrantExpiresAtMs":%[4]d,"CodeHash":"",
 "CodeExpiresAtMs":0,"CodeUsedAtMs":1,"SessionID":"delegated-sid","RevokedAtMs":0,"RetiredMachinePublicKeys":null}`

// redTeamV5 opens a database at the v5 schema, owned by a role under forced
// row-level security, with one project.
func redTeamV5(t *testing.T) (context.Context, string, machineRemovalDB) {
	t.Helper()
	adminDSN := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if adminDSN == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	dsn := ownedScratchDatabase(ctx, t, adminDSN)
	migrateToVersion(t, dsn, redTeamV5Schema)
	conn, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close(context.WithoutCancel(ctx)) })
	d := machineRemovalDB{ctx: ctx, t: t, conn: conn}
	d.exec(`INSERT INTO projects(id,storage_scope_id,created_at_ms,updated_at_ms) VALUES('acme','acme',1,1)`)
	d.scope("acme")
	return ctx, dsn, d
}

// redTeamV5Human inserts a v5 person.
func redTeamV5Human(d machineRemovalDB, id string, createdAtMs int64) {
	d.t.Helper()
	d.exec(`INSERT INTO users(id,project_id,email,password_hash,email_verified,created_at_ms,updated_at_ms)
		VALUES($1,'acme',$2,'hash',TRUE,$3,$3)`, id, id+"@example.test", createdAtMs)
}

// redTeamV5Agent inserts a v5 agent that owner owns.
func redTeamV5Agent(d machineRemovalDB, id, owner string, createdAtMs int64) {
	d.t.Helper()
	d.exec(`INSERT INTO users(id,project_id,email,kind,owner_user_id,created_at_ms,updated_at_ms)
		VALUES($1,'acme',$2,'agent',$3,$4,$4)`, id, id+"@example.test", owner, createdAtMs)
}

func redTeamStatus(d machineRemovalDB, id string) string {
	d.t.Helper()
	var status string
	require.NoError(d.t, d.conn.QueryRow(d.ctx, `SELECT status FROM users WHERE project_id='acme' AND id=$1`, id).Scan(&status))
	return status
}

// redTeamV6Repo opens the v6 store over dsn as an operator starts it: the
// schema migrated to the latest first, as `identity migrate` does, because New
// refuses to serve from an older one when auto-migrate is off.
func redTeamV6Repo(ctx context.Context, t *testing.T, dsn string) *pgRepository {
	t.Helper()
	migrateToVersion(t, dsn, uint(latestEmbeddedVersion(t)))
	repo, err := New(ctx, Config{DSN: dsn, MaxConns: 2, ProjectID: "acme"})
	require.NoError(t, err)
	t.Cleanup(repo.Close)
	return repo
}

// TestRedTeamUpgradeKeepsAnOlderIdentityAndItsGrants: a v5 database holds an
// agent created 120 days ago that its owner uses through a delegated grant.
// 0079-0083 keep the account and the grant, as their headers and
// docs/UPGRADE.md say, and the first sweep after the upgrade must leave both
// as they are: nothing about the identity changed.
//
// It fails today. No migration gives an existing identity a
// non_human_identity_states row, the sweep measures dormancy from
// users.created_at_ms when last_active_at_ms is absent, and delegated use
// never writes last_active_at_ms, so the first sweep at the default policy
// deactivates every identity older than 90 days; the status change fires
// non_human_identity_delegation_user_update, which revokes its grants for
// good.
func TestRedTeamUpgradeKeepsAnOlderIdentityAndItsGrants(t *testing.T) {
	ctx, dsn, d := redTeamV5(t)
	now := time.Now()
	old := now.Add(-120 * 24 * time.Hour).UnixMilli()
	grantExpiry := now.Add(30 * 24 * time.Hour).UnixMilli()

	redTeamV5Human(d, "owner", old)
	d.exec(`INSERT INTO sessions(id,project_id,sid,user_id,created_at_ms) VALUES('session','acme','sid','owner',$1)`, now.UnixMilli())
	d.exec(`INSERT INTO oauth_clients(project_id,id,kind,registration_json,revision,created_at_ms,updated_at_ms)
		VALUES('acme','client','native_public','{}'::jsonb,1,1,1)`)
	redTeamV5Agent(d, "old-agent", "owner", old)
	d.exec(`INSERT INTO agent_authorizations(project_id,id,client_id,owner_id,agent_id,human_sid,data_json,revision,expires_at_ms)
		VALUES('acme','grant','client','owner','old-agent','sid',$1::jsonb,1,$2)`,
		fmt.Sprintf(redTeamV5Grant, "grant", "owner", "old-agent", grantExpiry), grantExpiry)
	d.exec(`INSERT INTO agent_oauth_refresh_tokens(project_id,token_hash,authorization_id,expires_at_ms) VALUES('acme','refresh','grant',$1)`, grantExpiry)

	migrateToVersion(t, dsn, redTeamV6Schema)
	repo := redTeamV6Repo(ctx, t, dsn)

	// What the migrations leave, read through the v6 store.
	identity, err := repo.GetUser(ctx, "old-agent")
	require.NoError(t, err)
	require.Equal(t, service.UserKindNonHuman, identity.Kind)
	require.Equal(t, service.StatusActive, identity.Status)
	grant, err := repo.GetNonHumanIdentityAuthorization(ctx, "grant")
	require.NoError(t, err)
	require.Equal(t, "old-agent", grant.NonHumanIdentityID)
	require.Zero(t, grant.RevokedAtMs)

	// The sweeper's first tick (GATEWAY_SWEEPER_INTERVAL_SECONDS, default 300).
	swept, err := repo.SweepNonHumanIdentities(ctx, redTeamDefaultSweepPolicy, 1000)
	require.NoError(t, err)

	require.Empty(t, swept.Dormant, "the first sweep after the upgrade suspended an identity the upgrade was to keep")
	require.Equal(t, service.StatusActive, redTeamStatus(d, "old-agent"))
	grant, err = repo.GetNonHumanIdentityAuthorization(ctx, "grant")
	require.NoError(t, err)
	require.Zero(t, grant.RevokedAtMs, "the delegated grant its owner approved under v5 was revoked")
	byRefresh, err := repo.FindNonHumanIdentityAuthorizationByRefresh(ctx, "refresh")
	require.NoError(t, err)
	require.Zero(t, byRefresh.RevokedAtMs, "the grant's refresh token names a revoked grant")
}

// TestRedTeamIdentityOrphanedBeforeUpgradeMeetsTheOrphanRule: v6 suspends an
// identity whose owner's account was deleted once orphan_grace_days pass,
// and an agent whose owner was deleted under v5 is such an identity.
//
// It fails today. The stamp that starts that clock
// (non_human_identity_states.unowned_since_ms) is written only by the
// trigger 0079 creates, so an identity orphaned before the upgrade has none
// and no migration backfills it: the orphan rule never applies to it, while
// an identity orphaned a moment after the upgrade is suspended by the same
// sweep.
func TestRedTeamIdentityOrphanedBeforeUpgradeMeetsTheOrphanRule(t *testing.T) {
	ctx, dsn, d := redTeamV5(t)
	created := time.Now().Add(-24 * time.Hour).UnixMilli()
	for _, owner := range []string{"gone-under-v5", "gone-under-v6"} {
		redTeamV5Human(d, owner, created)
		redTeamV5Agent(d, "agent-of-"+owner, owner, created)
	}
	// v5 leaves an agent naming its deleted owner (0038: neither owner column
	// carries a foreign key).
	d.exec(`DELETE FROM users WHERE project_id='acme' AND id='gone-under-v5'`)

	migrateToVersion(t, dsn, redTeamV6Schema)
	d.exec(`DELETE FROM users WHERE project_id='acme' AND id='gone-under-v6'`)

	repo := redTeamV6Repo(ctx, t, dsn)
	states, err := repo.GetNonHumanIdentityStates(ctx, []string{"agent-of-gone-under-v5", "agent-of-gone-under-v6"})
	require.NoError(t, err)
	require.NotZero(t, states["agent-of-gone-under-v6"].UnownedSinceMs, "the trigger stamps an identity orphaned after the upgrade")
	require.NotZero(t, states["agent-of-gone-under-v5"].UnownedSinceMs, "an identity orphaned before the upgrade has no stamp")

	// No grace at all, and dormancy off, so only the orphan rule decides.
	swept, err := repo.SweepNonHumanIdentities(ctx, service.NonHumanIdentitySweepPolicy{Dormant: 0, OrphanGrace: 0}, 1000)
	require.NoError(t, err)
	require.Equal(t, []string{"agent-of-gone-under-v5", "agent-of-gone-under-v6"}, swept.Orphaned)
	require.Equal(t, service.StatusDeactivated, redTeamStatus(d, "agent-of-gone-under-v5"),
		"the identity whose owner was deleted under v5 outlives the orphan grace")
}

// TestRedTeamRenameRefusesAnOwnerlessAgent: the rename must never turn a v5
// agent into a human. A row v5's checks do not hold for is to stop the
// upgrade, as 0083's header says a hand-edited table does.
//
// It fails today. 0082 marks a row non-human only where
// owner_user_id <> ” AND kind = 'agent', and every other row takes the new
// column's default, 'human'. It trusts users_agent_owner_check for that, a
// check 0038 added NOT VALID and no migration ever validated, so the
// database never proved it of the rows it holds. An agent with no owner
// (written here while the check was off, as a repair by hand or a restore
// would) is relabelled a human, and 0083 validates the result without
// complaint. The account is then outside every non-human identity control
// and is a human's to every human path.
func TestRedTeamRenameRefusesAnOwnerlessAgent(t *testing.T) {
	ctx, dsn, d := redTeamV5(t)
	redTeamV5Human(d, "owner", 1)
	redTeamV5Agent(d, "owned-agent", "owner", 1)
	d.exec(`ALTER TABLE users DROP CONSTRAINT users_agent_owner_check`)
	d.exec(`INSERT INTO users(id,project_id,email,kind,owner_user_id,created_at_ms,updated_at_ms)
		VALUES('ownerless-agent','acme','ownerless-agent@example.test','agent','',1,1)`)
	// Exactly as 0038 leaves it, so the schema is v5's again.
	d.exec(`ALTER TABLE users ADD CONSTRAINT users_agent_owner_check CHECK ((kind = 'agent') = (owner_user_id <> '')) NOT VALID`)

	err := withMigrator(t, dsn, func(m *migrate.Migrate) error { return m.Migrate(redTeamV6Schema) })
	if err != nil {
		return // refused: the operator repairs the row before upgrading
	}
	ownerless, err := redTeamV6Repo(ctx, t, dsn).GetUser(ctx, "ownerless-agent")
	require.NoError(t, err)
	require.NotEqual(t, service.UserKindHuman, ownerless.Kind, "the upgrade applied and a v5 agent is a human after it")
}

// TestRedTeamRevokedKeyIsNotEnrolledAgainAfterItsIdentityIsDeleted: ADR-0025
// has a public key unique in its project "whether it still works or not, so
// a key that was revoked cannot be enrolled again", and 0079's header says
// "for good".
//
// It fails today. The only memory of a revoked key is its
// non_human_identity_keys row, which references its identity ON DELETE
// CASCADE (and which the sweep deletes a year after it stopped). Deleting
// the identity therefore forgets that the key was revoked as compromised,
// and the same public key enrolls on another identity of the project.
func TestRedTeamRevokedKeyIsNotEnrolledAgainAfterItsIdentityIsDeleted(t *testing.T) {
	ctx, dsn, d := redTeamV5(t)
	redTeamV5Human(d, "owner", 1)
	redTeamV5Agent(d, "first", "owner", 1)
	redTeamV5Agent(d, "second", "owner", 1)
	migrateToVersion(t, dsn, redTeamV6Schema)
	repo := redTeamV6Repo(ctx, t, dsn)

	public, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(public)
	require.NoError(t, err)
	enroll := func(keyID, identity string) error {
		_, err := repo.AddNonHumanIdentityKey(ctx, &service.NonHumanIdentityKey{
			ID: keyID, IdentityID: identity, Name: "k", Algorithm: service.NonHumanIdentityKeyEdDSA, PublicKey: der, CreatedBy: service.OperatorActorID,
		}, "owner", time.Hour)
		return err
	}
	require.NoError(t, enroll("key-1", "first"))
	revoked, err := repo.RevokeNonHumanIdentityKey(ctx, "first", "key-1", service.NonHumanIdentityKeyCompromised)
	require.NoError(t, err)
	require.True(t, revoked.Changed)
	require.Error(t, enroll("key-2", "second"), "the rule holds while the revoked key's identity exists")

	require.NoError(t, repo.DeleteUser(ctx, "first"))
	require.Error(t, enroll("key-3", "second"), "a key revoked as compromised enrolled again once its identity was deleted")
}
