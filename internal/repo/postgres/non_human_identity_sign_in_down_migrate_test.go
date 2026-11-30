package postgres

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestNonHumanIdentitySignInDownRevokesItsSessions: rolling 0079 back drops
// non_human_identity_sessions, and with it the only record that a session
// belongs to an identity. The sessions rows, which an access token is checked
// against, are revoked first, in every project, so a token an identity was
// issued stops authenticating; a human's session, and one already revoked,
// are left as they were.
func TestNonHumanIdentitySignInDownRevokesItsSessions(t *testing.T) {
	dsn, d := upgradeDB(t, statesMigrationVersion)
	const alreadyRevokedAtMs = 7
	projects := []string{"acme", "other"}
	for _, project := range projects {
		seedV5Project(d, project, 1)
		d.scope(project)
		for _, sid := range []string{"live", "ended"} {
			d.exec(`INSERT INTO sessions(id,project_id,sid,user_id,created_at_ms,revoked_at_ms) VALUES($1||'-'||$2,$1,$1||'-'||$2,$1||'-agent',1,CASE WHEN $2='ended' THEN $3::bigint ELSE 0 END)`, project, sid, alreadyRevokedAtMs)
			d.exec(`INSERT INTO non_human_identity_sessions(project_id,sid,identity_id,key_id,created_at_ms,renewed_at_ms) VALUES($1,$1||'-'||$2,$1||'-agent','key',1,1)`, project, sid)
		}
		d.exec(`INSERT INTO sessions(id,project_id,sid,user_id,created_at_ms) VALUES($1||'-human',$1,$1||'-human',$1||'-owner',1)`, project)
	}

	before := time.Now().UnixMilli()
	migrateToVersion(t, dsn, statesMigrationVersion-1)
	after := time.Now().UnixMilli()

	for _, project := range projects {
		d.scope(project)
		revokedAt := func(sid string) int64 {
			t.Helper()
			var at int64
			require.NoError(t, d.conn.QueryRow(d.ctx, `SELECT revoked_at_ms FROM sessions WHERE project_id=$1 AND sid=$2`, project, project+"-"+sid).Scan(&at))
			return at
		}
		require.GreaterOrEqual(t, revokedAt("live"), before, "%s: the identity's session outlived the schema that recorded it", project)
		require.LessOrEqual(t, revokedAt("live"), after, project)
		require.EqualValues(t, alreadyRevokedAtMs, revokedAt("ended"), "%s: a revoked session was revoked again", project)
		require.Zero(t, revokedAt("human"), "%s: a human's session was revoked", project)
	}
}
