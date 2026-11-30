package sqlite

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestNonHumanIdentitySignInDownRevokesItsSessions is the SQLite side of the
// postgres test of the same name: rolling 0038 back drops
// non_human_identity_sessions, the only record that a session belongs to an
// identity, so the sessions rows an access token is checked against are
// revoked first. A human's session, and one already revoked, are left as they
// were.
func TestNonHumanIdentitySignInDownRevokesItsSessions(t *testing.T) {
	t.Parallel()
	repo := newTestRepo(t, "acme")
	d := machineRemovalDB{t: t, repo: repo}
	migrateTo(t, repo.db.db, upgradeStatesSchema)
	const alreadyRevokedAtMs = 7
	projects := []string{"other", "third"}
	for _, project := range projects {
		d.seedV5Project(project, 1)
		for _, sid := range []string{"live", "ended"} {
			revoked := 0
			if sid == "ended" {
				revoked = alreadyRevokedAtMs
			}
			d.exec(`INSERT INTO sessions(id,project_id,sid,user_id,created_at_ms,revoked_at_ms) VALUES($1||'-'||$2,$1,$1||'-'||$2,$1||'-agent',1,$3)`, project, sid, revoked)
			d.exec(`INSERT INTO non_human_identity_sessions(project_id,sid,identity_id,key_id,created_at_ms,renewed_at_ms) VALUES($1,$1||'-'||$2,$1||'-agent','key',1,1)`, project, sid)
		}
		d.exec(`INSERT INTO sessions(id,project_id,sid,user_id,created_at_ms) VALUES($1||'-human',$1,$1||'-human',$1||'-owner',1)`, project)
	}

	before := time.Now().UnixMilli()
	migrateTo(t, repo.db.db, upgradeV5Schema)
	after := time.Now().UnixMilli()

	for _, project := range projects {
		revokedAt := func(sid string) int64 {
			t.Helper()
			var at int64
			require.NoError(t, repo.db.QueryRow(context.Background(), `SELECT revoked_at_ms FROM sessions WHERE project_id=$1 AND sid=$2`, project, project+"-"+sid).Scan(&at))
			return at
		}
		require.GreaterOrEqual(t, revokedAt("live"), before, "%s: the identity's session outlived the schema that recorded it", project)
		require.LessOrEqual(t, revokedAt("live"), after, project)
		require.EqualValues(t, alreadyRevokedAtMs, revokedAt("ended"), "%s: a revoked session was revoked again", project)
		require.Zero(t, revokedAt("human"), "%s: a human's session was revoked", project)
	}
}
