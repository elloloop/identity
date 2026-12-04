package postgres

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// The migration that exempts return_urls from delegation revocation.
const returnURLsExemptMigrationVersion = 91

// From 0091 a change to a project's return_urls, the boot-time adoption of
// the host's list included, revokes no delegated grant, while a change to an
// authority section still does; down restores the revocation and keeps
// the exemption of idv before it.
func TestReturnURLsDelegationExemptionMigrationRoundTrip(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	scratch := createScratchDatabase(ctx, t, dsn)
	migrateToVersion(t, scratch, returnURLsExemptMigrationVersion)
	conn, err := pgx.Connect(ctx, scratch)
	require.NoError(t, err)
	defer func() { _ = conn.Close(ctx) }()
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := conn.Exec(ctx, query, args...)
		require.NoError(t, err, query)
	}
	exec(`INSERT INTO projects(id,storage_scope_id,created_at_ms,updated_at_ms) VALUES('round-trip','round-trip',1,1)`)
	exec(`SELECT set_config('app.current_project_id', 'round-trip', false)`)
	exec(`INSERT INTO oauth_clients(project_id,id,kind,registration_json,revision,created_at_ms,updated_at_ms) VALUES('round-trip','client','native_public','{}',1,1,1)`)

	grant := 0
	revokes := func(config string) bool {
		t.Helper()
		grant++
		id := fmt.Sprintf("grant-%d", grant)
		exec(`INSERT INTO non_human_identity_authorizations(project_id,id,client_id,data_json,revision,expires_at_ms) VALUES('round-trip',$1,'client','{}',1,60000)`, id)
		exec(`UPDATE projects SET config_json=$1::jsonb, config_version=config_version+1 WHERE id='round-trip'`, config)
		var revokedAt int64
		require.NoError(t, conn.QueryRow(ctx, `SELECT revoked_at_ms FROM non_human_identity_authorizations WHERE project_id='round-trip' AND id=$1`, id).Scan(&revokedAt))
		return revokedAt != 0
	}

	require.False(t, revokes(`{"return_urls":{"source":"host_default"}}`), "adopting the host's list revokes nothing")
	require.False(t, revokes(`{"return_urls":{"source":"project","allowed":["https://app.example.test"]}}`))
	require.True(t, revokes(`{"return_urls":{"source":"project","allowed":["https://app.example.test"]},"access":{"mode":"open"}}`), "an authority section still revokes")
	require.False(t, revokes(`{"return_urls":{"source":"none"},"access":{"mode":"open"},"idv":{"required":true}}`), "idv stays exempt beside return_urls")

	// One step down, to the migration before this one, whatever its number.
	require.NoError(t, withMigrator(t, scratch, func(m *migrate.Migrate) error { return m.Steps(-1) }))
	require.True(t, revokes(`{"return_urls":{"source":"host_default"},"access":{"mode":"open"},"idv":{"required":true}}`), "the list before 0091 does not exempt return_urls")
	require.False(t, revokes(`{"return_urls":{"source":"host_default"},"access":{"mode":"open"}}`), "the list before 0091 still exempts idv")
}
