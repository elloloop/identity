package sqlite

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// The SQLite schema of v5, and the one v6.0.0 migrates it to.
const (
	redTeamV5Schema = 37
	redTeamV6Schema = 40
)

// TestRedTeamUpgradeKeepsAnOlderIdentityAndItsGrants is the SQLite side of
// the postgres test of the same name, and asserts what the upgrade should
// do: 0038-0040 keep a v5 agent and its delegated grant, and the first sweep
// afterwards leaves both as they are.
//
// It fails today. The migrations write nothing beside the account, the sweep
// measures dormancy from users.created_at_ms when last_active_at_ms is
// absent, and the first sweep at the default policy (90 days of dormancy, 7
// of orphan grace) deactivates every identity created more than 90 days ago,
// which revokes its grants through non_human_identity_delegation_user_update.
func TestRedTeamUpgradeKeepsAnOlderIdentityAndItsGrants(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	repo := newTestRepo(t, "acme")
	d := machineRemovalDB{t: t, repo: repo}
	migrateTo(t, repo.db.db, redTeamV5Schema)

	now := time.Now()
	old := now.Add(-120 * 24 * time.Hour).UnixMilli()
	d.exec(`INSERT INTO users(id,project_id,email,password_hash,created_at_ms,updated_at_ms) VALUES ('owner','acme','owner@example.test','hash',$1,$1)`, old)
	d.exec(`INSERT INTO oauth_clients(project_id,id,kind,registration_json,revision,created_at_ms,updated_at_ms) VALUES('acme','client','native_public','{}',1,1,1)`)
	d.exec(`INSERT INTO users(id,project_id,email,kind,owner_user_id,created_at_ms,updated_at_ms) VALUES ('old-agent','acme','old-agent@example.test','agent','owner',$1,$1)`, old)
	d.exec(`INSERT INTO agent_authorizations(project_id,id,client_id,owner_id,agent_id,human_sid,data_json,revision,expires_at_ms)
		VALUES('acme','grant','client','owner','old-agent','sid',json_object('AgentID','old-agent','OwnerID','owner','Decision','approved'),1,$1)`,
		now.Add(30*24*time.Hour).UnixMilli())

	migrateTo(t, repo.db.db, redTeamV6Schema)
	require.Equal(t, 1, d.count(`SELECT count(*) FROM users WHERE id='old-agent' AND identity_kind='non_human' AND status='active'`))
	require.False(t, d.revoked("non_human_identity_authorizations", "grant"), "the migrations keep the grant")

	swept, err := repo.SweepNonHumanIdentities(ctx, service.NonHumanIdentitySweepPolicy{Dormant: 90 * 24 * time.Hour, OrphanGrace: 7 * 24 * time.Hour}, 1000)
	require.NoError(t, err)

	require.Empty(t, swept.Dormant, "the first sweep after the upgrade suspended an identity the upgrade was to keep")
	require.Equal(t, 1, d.count(`SELECT count(*) FROM users WHERE id='old-agent' AND status='active'`))
	require.False(t, d.revoked("non_human_identity_authorizations", "grant"), "the delegated grant its owner approved under v5 was revoked")
}
