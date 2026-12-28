package postgres

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

func TestNonHumanIdentityDelegationMigrationRoundTrip(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	scratch := createScratchDatabase(ctx, t, dsn)
	source, err := iofs.New(migrationFS, "migrations")
	require.NoError(t, err)
	defer func() { _ = source.Close() }()
	previous, err := source.Prev(41)
	require.NoError(t, err)
	migrateToVersion(t, scratch, previous)
	raw, err := pgx.Connect(ctx, scratch)
	require.NoError(t, err)
	defer func() { _ = raw.Close(ctx) }()
	for _, version := range []uint{41, previous, 41} {
		migrateToVersion(t, scratch, version)
		// The tables as 0041 named them; 0082 renames them.
		for _, table := range []string{"agent_authorizations", "agent_oauth_refresh_tokens"} {
			var exists bool
			require.NoError(t, raw.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, table).Scan(&exists))
			require.Equal(t, version == 41, exists)
		}
		var registry bool
		require.NoError(t, raw.QueryRow(ctx, `SELECT to_regclass('oauth_clients') IS NOT NULL`).Scan(&registry))
		require.True(t, registry, "delegation rollback must retain native registrations")
	}
}

// TestProjectNonHumanIdentityRevocationMigrationRoundTrip: under 0071 a
// branding write leaves the project's non-human identity grants and an access
// write revokes them, and after 0071 is rolled back any config_json write
// revokes them again.
func TestProjectNonHumanIdentityRevocationMigrationRoundTrip(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	scratch := createScratchDatabase(ctx, t, dsn)
	migrateToVersion(t, scratch, 71)
	raw, err := pgx.Connect(ctx, scratch)
	require.NoError(t, err)
	defer func() { _ = raw.Close(ctx) }()
	holdToProject(ctx, t, raw, "round-trip")
	_, err = raw.Exec(ctx, `INSERT INTO projects(id,storage_scope_id,created_at_ms,updated_at_ms) VALUES('round-trip','round-trip',1,1)`)
	require.NoError(t, err)
	_, err = raw.Exec(ctx, `INSERT INTO oauth_clients(project_id,id,kind,registration_json,revision,created_at_ms,updated_at_ms) VALUES('round-trip','client','native_public','{}',1,1,1)`)
	require.NoError(t, err)
	grant := 0
	revokes := func(config string) bool {
		t.Helper()
		grant++
		id := fmt.Sprintf("grant-%d", grant)
		_, err := raw.Exec(ctx, `INSERT INTO agent_authorizations(project_id,id,client_id,data_json,revision,expires_at_ms) VALUES('round-trip',$1,'client','{}',1,60000)`, id)
		require.NoError(t, err)
		_, err = raw.Exec(ctx, `UPDATE projects SET config_json=$1::jsonb WHERE id='round-trip'`, config)
		require.NoError(t, err)
		var revokedAt int64
		require.NoError(t, raw.QueryRow(ctx, `SELECT revoked_at_ms FROM agent_authorizations WHERE project_id='round-trip' AND id=$1`, id).Scan(&revokedAt))
		return revokedAt != 0
	}
	require.False(t, revokes(`{"branding":{"product_name":"Acme"}}`))
	require.True(t, revokes(`{"branding":{"product_name":"Acme"},"access":{"mode":"open"}}`))
	migrateToVersion(t, scratch, 70)
	require.True(t, revokes(`{"branding":{"product_name":"Acme Two"},"access":{"mode":"open"}}`))
	for _, function := range []string{"agent_authority_settings", "agent_authority_changes"} {
		var exists bool
		require.NoError(t, raw.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_proc WHERE proname=$1)`, function).Scan(&exists))
		require.False(t, exists, function)
	}
	migrateToVersion(t, scratch, 71)
	require.False(t, revokes(`{"branding":{"product_name":"Acme Three"},"access":{"mode":"open"}}`))
}

// TestConsoleSettingsNonHumanIdentityRevocationMigrationRoundTrip: under 0076
// a write to the console section leaves the project's non-human identity
// grants, while one to access still revokes them; with 0076 rolled back,
// console revokes like any setting 0071 does not name.
func TestConsoleSettingsNonHumanIdentityRevocationMigrationRoundTrip(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	scratch := createScratchDatabase(ctx, t, dsn)
	migrateToVersion(t, scratch, 76)
	raw, err := pgx.Connect(ctx, scratch)
	require.NoError(t, err)
	defer func() { _ = raw.Close(ctx) }()
	holdToProject(ctx, t, raw, "round-trip")
	_, err = raw.Exec(ctx, `INSERT INTO projects(id,storage_scope_id,created_at_ms,updated_at_ms) VALUES('round-trip','round-trip',1,1)`)
	require.NoError(t, err)
	_, err = raw.Exec(ctx, `INSERT INTO oauth_clients(project_id,id,kind,registration_json,revision,created_at_ms,updated_at_ms) VALUES('round-trip','client','native_public','{}',1,1,1)`)
	require.NoError(t, err)
	grant := 0
	revokes := func(config string) bool {
		t.Helper()
		grant++
		id := fmt.Sprintf("grant-%d", grant)
		_, err := raw.Exec(ctx, `INSERT INTO agent_authorizations(project_id,id,client_id,data_json,revision,expires_at_ms) VALUES('round-trip',$1,'client','{}',1,60000)`, id)
		require.NoError(t, err)
		_, err = raw.Exec(ctx, `UPDATE projects SET config_json=$1::jsonb WHERE id='round-trip'`, config)
		require.NoError(t, err)
		var revokedAt int64
		require.NoError(t, raw.QueryRow(ctx, `SELECT revoked_at_ms FROM agent_authorizations WHERE project_id='round-trip' AND id=$1`, id).Scan(&revokedAt))
		return revokedAt != 0
	}
	require.False(t, revokes(`{"console":{"self_service_projects":true}}`))
	require.False(t, revokes(`{"console":{"owner_admission":["verified_email"]},"branding":{"product_name":"Acme"}}`))
	require.True(t, revokes(`{"console":{"owner_admission":["verified_email"]},"access":{"mode":"open"}}`))
	migrateToVersion(t, scratch, 75)
	require.True(t, revokes(`{"console":{"self_service_projects":true},"access":{"mode":"open"}}`))
	require.False(t, revokes(`{"console":{"self_service_projects":true},"access":{"mode":"open"},"branding":{"product_name":"Acme"}}`), "0071 still ignores branding")
	migrateToVersion(t, scratch, 76)
	require.False(t, revokes(`{"console":{"max_projects_per_account":3},"access":{"mode":"open"},"branding":{"product_name":"Acme"}}`))
}
