package sqlite

import (
	"context"
	"fmt"
	"testing"

	"github.com/golang-migrate/migrate/v4"
	"github.com/stretchr/testify/require"
)

// The migration that exempts return_urls from delegation revocation.
const returnURLsExemptMigrationVersion = 45

// TestReturnURLsDelegationExemptionMigrationRoundTrip: under 0045 a write to
// return_urls, the adoption of the host's list included, leaves the
// project's non-human identity grants, while one to access still revokes
// them; with 0045 rolled back, return_urls revokes like any setting the
// trigger does not name, and idv stays exempt as the trigger before it made
// it.
func TestReturnURLsDelegationExemptionMigrationRoundTrip(t *testing.T) {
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
		_, err := raw.Exec(ctx, `INSERT INTO `+latestTable+`(project_id,id,client_id,data_json,revision,expires_at_ms) VALUES('round-trip',$1,'client','{}',1,60000)`, id)
		require.NoError(t, err)
		_, err = raw.Exec(ctx, `UPDATE projects SET config_json=$1 WHERE id='round-trip'`, config)
		require.NoError(t, err)
		var revokedAt int64
		require.NoError(t, raw.QueryRow(ctx, `SELECT revoked_at_ms FROM `+latestTable+` WHERE project_id='round-trip' AND id=$1`, id).Scan(&revokedAt))
		return revokedAt != 0
	}
	require.False(t, revokes(`{"return_urls":{"source":"host_default"}}`), "adopting the host's list revokes nothing")
	require.False(t, revokes(`{"return_urls":{"source":"project","allowed":["https://app.example.test"]}}`))
	require.True(t, revokes(`{"return_urls":{"source":"project","allowed":["https://app.example.test"]},"access":{"mode":"open"}}`), "an authority section still revokes")
	require.False(t, revokes(`{"return_urls":{"source":"none"},"access":{"mode":"open"},"idv":{"required":true}}`), "idv stays exempt beside return_urls")
	// One step down, to the migration before this one, whatever its number.
	migrateTo(t, repo.db.db, returnURLsExemptMigrationVersion)
	require.NoError(t, withMigrator(t, repo.db.db, func(m *migrate.Migrate) error { return m.Steps(-1) }))
	require.True(t, revokes(`{"return_urls":{"source":"host_default"},"access":{"mode":"open"},"idv":{"required":true}}`), "the trigger before 0045 does not exempt return_urls")
	require.False(t, revokes(`{"return_urls":{"source":"host_default"},"access":{"mode":"open"}}`), "the trigger before 0045 still exempts idv")
	migrateTo(t, repo.db.db, returnURLsExemptMigrationVersion)
	require.False(t, revokes(`{"return_urls":{"source":"none"},"access":{"mode":"open"}}`))
}
