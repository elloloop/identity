package sqlite

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

// The table of delegated grants is named differently before and after
// migration 0040, and these tests walk across it.
const (
	latestTable = "non_human_identity_authorizations"
	legacyTable = "agent_authorizations"
)

// TestProjectNonHumanIdentityRevocationMigrationRoundTrip: under 0035 a
// branding write leaves the project's non-human identity grants and an access
// write revokes them, and after 0035 is rolled back any config_json write
// revokes them again.
func TestProjectNonHumanIdentityRevocationMigrationRoundTrip(t *testing.T) {
	repo := newTestRepo(t, "round-trip")
	ctx := context.Background()
	raw := repo.db
	_, err := raw.Exec(ctx, `INSERT INTO oauth_clients(project_id,id,kind,registration_json,revision,created_at_ms,updated_at_ms) VALUES('round-trip','client','native_public','{}',1,1,1)`)
	require.NoError(t, err)
	grant := 0
	revokes := func(table, config string) bool {
		t.Helper()
		grant++
		id := fmt.Sprintf("grant-%d", grant)
		_, err := raw.Exec(ctx, `INSERT INTO `+table+`(project_id,id,client_id,data_json,revision,expires_at_ms) VALUES('round-trip',$1,'client','{}',1,60000)`, id)
		require.NoError(t, err)
		_, err = raw.Exec(ctx, `UPDATE projects SET config_json=$1 WHERE id='round-trip'`, config)
		require.NoError(t, err)
		var revokedAt int64
		require.NoError(t, raw.QueryRow(ctx, `SELECT revoked_at_ms FROM `+table+` WHERE project_id='round-trip' AND id=$1`, id).Scan(&revokedAt))
		return revokedAt != 0
	}
	require.False(t, revokes(latestTable, `{"branding":{"product_name":"Acme"}}`))
	require.True(t, revokes(latestTable, `{"branding":{"product_name":"Acme"},"access":{"mode":"open"}}`))
	migrateTo(t, repo.db.db, 34)
	require.True(t, revokes(legacyTable, `{"branding":{"product_name":"Acme Two"},"access":{"mode":"open"}}`))
	migrateTo(t, repo.db.db, 35)
	require.False(t, revokes(legacyTable, `{"branding":{"product_name":"Acme Three"},"access":{"mode":"open"}}`))
}

// TestConsoleSettingsNonHumanIdentityRevocationMigrationRoundTrip: under 0037
// a write to the console section leaves the project's non-human identity
// grants, while one to access still revokes them; with 0037 rolled back,
// console revokes like any setting 0035 does not name.
func TestConsoleSettingsNonHumanIdentityRevocationMigrationRoundTrip(t *testing.T) {
	repo := newTestRepo(t, "round-trip")
	ctx := context.Background()
	raw := repo.db
	_, err := raw.Exec(ctx, `INSERT INTO oauth_clients(project_id,id,kind,registration_json,revision,created_at_ms,updated_at_ms) VALUES('round-trip','client','native_public','{}',1,1,1)`)
	require.NoError(t, err)
	grant := 0
	revokes := func(table, config string) bool {
		t.Helper()
		grant++
		id := fmt.Sprintf("grant-%d", grant)
		_, err := raw.Exec(ctx, `INSERT INTO `+table+`(project_id,id,client_id,data_json,revision,expires_at_ms) VALUES('round-trip',$1,'client','{}',1,60000)`, id)
		require.NoError(t, err)
		_, err = raw.Exec(ctx, `UPDATE projects SET config_json=$1 WHERE id='round-trip'`, config)
		require.NoError(t, err)
		var revokedAt int64
		require.NoError(t, raw.QueryRow(ctx, `SELECT revoked_at_ms FROM `+table+` WHERE project_id='round-trip' AND id=$1`, id).Scan(&revokedAt))
		return revokedAt != 0
	}
	require.False(t, revokes(latestTable, `{"console":{"self_service_projects":true}}`))
	require.False(t, revokes(latestTable, `{"console":{"owner_admission":["verified_email"]},"branding":{"product_name":"Acme"}}`))
	require.True(t, revokes(latestTable, `{"console":{"owner_admission":["verified_email"]},"access":{"mode":"open"}}`))
	migrateTo(t, repo.db.db, 35)
	require.True(t, revokes(legacyTable, `{"console":{"self_service_projects":true},"access":{"mode":"open"}}`))
	require.False(t, revokes(legacyTable, `{"console":{"self_service_projects":true},"access":{"mode":"open"},"branding":{"product_name":"Acme"}}`), "0035 still ignores branding")
	migrateTo(t, repo.db.db, 37)
	require.False(t, revokes(legacyTable, `{"console":{"max_projects_per_account":3},"access":{"mode":"open"},"branding":{"product_name":"Acme"}}`))
}

// TestIDVSettingsNonHumanIdentityRevocationMigrationRoundTrip: under 0043 a
// write to the idv section leaves the project's non-human identity grants,
// since each use of a grant checks the owner against the requirement, while
// one to access still revokes them; with 0043 rolled back, idv revokes again.
func TestIDVSettingsNonHumanIdentityRevocationMigrationRoundTrip(t *testing.T) {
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
	require.False(t, revokes(`{"idv":{"required":true}}`))
	require.False(t, revokes(`{"idv":{"required_source":"host_default"}}`))
	require.True(t, revokes(`{"idv":{"required_source":"host_default"},"access":{"mode":"open"}}`))
	migrateTo(t, repo.db.db, 42)
	require.True(t, revokes(`{"idv":{"required_source":"none"},"access":{"mode":"open"}}`))
	migrateTo(t, repo.db.db, 43)
	require.False(t, revokes(`{"idv":{"required":true},"access":{"mode":"open"}}`))
}
