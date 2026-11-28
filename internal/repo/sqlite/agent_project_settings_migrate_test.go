package sqlite

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestProjectAgentRevocationMigrationRoundTrip: under 0035 a branding write
// leaves the project's agent grants and an access write revokes them, and
// after 0035 is rolled back any config_json write revokes them again.
func TestProjectAgentRevocationMigrationRoundTrip(t *testing.T) {
	repo := newTestRepo(t, "round-trip")
	ctx := context.Background()
	raw := repo.db
	_, err := raw.Exec(ctx, `INSERT INTO oauth_clients(project_id,id,kind,registration_json,revision,created_at_ms,updated_at_ms) VALUES('round-trip','client','native_public','{}',1,1,1)`)
	require.NoError(t, err)
	grant := 0
	revokes := func(config string) bool {
		t.Helper()
		grant++
		id := fmt.Sprintf("grant-%d", grant)
		_, err := raw.Exec(ctx, `INSERT INTO agent_authorizations(project_id,id,client_id,data_json,revision,expires_at_ms) VALUES('round-trip',$1,'client','{}',1,60000)`, id)
		require.NoError(t, err)
		_, err = raw.Exec(ctx, `UPDATE projects SET config_json=$1 WHERE id='round-trip'`, config)
		require.NoError(t, err)
		var revokedAt int64
		require.NoError(t, raw.QueryRow(ctx, `SELECT revoked_at_ms FROM agent_authorizations WHERE project_id='round-trip' AND id=$1`, id).Scan(&revokedAt))
		return revokedAt != 0
	}
	require.False(t, revokes(`{"branding":{"product_name":"Acme"}}`))
	require.True(t, revokes(`{"branding":{"product_name":"Acme"},"access":{"mode":"open"}}`))
	migrateTo(t, repo.db.db, 34)
	require.True(t, revokes(`{"branding":{"product_name":"Acme Two"},"access":{"mode":"open"}}`))
	migrateTo(t, repo.db.db, 35)
	require.False(t, revokes(`{"branding":{"product_name":"Acme Three"},"access":{"mode":"open"}}`))
}
