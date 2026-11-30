package sqlite

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// TestRedTeamKillSwitchHoldsAnIdentityDeactivatedUnderV5 is the SQLite side of
// the postgres test of the same name: an operator's kill switch must hold an
// agent that was already deactivated under v5, as it holds every other
// identity of the project.
//
// It fails today. 0038 seeds a v5 agent's state with suspended_authority 0
// whatever its status, the kill switch raises only an identity whose
// authority is above 0, and the owner then lifts the operator's suspension.
func TestRedTeamKillSwitchHoldsAnIdentityDeactivatedUnderV5(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	repo := newTestRepo(t, "acme")
	d := machineRemovalDB{t: t, repo: repo}
	migrateTo(t, repo.db.db, redTeamV5Schema)

	now := time.Now().UnixMilli()
	d.exec(`INSERT INTO users(id,project_id,email,password_hash,created_at_ms,updated_at_ms) VALUES ('owner','acme','owner@example.test','hash',$1,$1)`, now)
	d.exec(`INSERT INTO users(id,project_id,email,kind,owner_user_id,created_at_ms,updated_at_ms) VALUES
		('active-agent','acme','active-agent@example.test','agent','owner',$1,$1),
		('paused-agent','acme','paused-agent@example.test','agent','owner',$1,$1)`, now)
	d.exec(`UPDATE users SET status='deactivated', deactivated_at_ms=$1 WHERE id='paused-agent'`, now)

	migrateTo(t, repo.db.db, redTeamV6Schema)

	_, err := repo.SuspendNonHumanIdentities(ctx, "", service.NonHumanIdentityAuthorityOperator)
	require.NoError(t, err)
	for _, id := range []string{"active-agent", "paused-agent"} {
		lifted, err := repo.ReactivateNonHumanIdentity(ctx, id, service.NonHumanIdentityAuthorityOwner)
		require.NoError(t, err)
		require.False(t, lifted, "%s: the owner lifted the operator's kill switch", id)
		require.Equal(t, 1, d.count(`SELECT count(*) FROM users WHERE id=$1 AND status='deactivated'`, id))
	}
}
