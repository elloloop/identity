package postgres

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// TestDomainJoinMigrationRoundTrip asserts 0051 adds domains.allow_join,
// false on every existing row, and its down drops it.
func TestDomainJoinMigrationRoundTrip(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	scratch := createScratchDatabase(ctx, t, dsn)
	raw, err := pgx.Connect(ctx, scratch)
	require.NoError(t, err)
	defer func() { _ = raw.Close(ctx) }()

	column := func() (string, bool) {
		t.Helper()
		var def string
		var nullable string
		err := raw.QueryRow(ctx, `
			SELECT coalesce(column_default, ''), is_nullable FROM information_schema.columns
			WHERE table_name = 'domains' AND column_name = 'allow_join'`).Scan(&def, &nullable)
		if errors.Is(err, pgx.ErrNoRows) {
			return "", false
		}
		require.NoError(t, err)
		require.Equal(t, "NO", nullable)
		return def, true
	}

	migrateToVersion(t, scratch, 50)
	_, exists := column()
	require.False(t, exists)
	for _, q := range []string{
		`INSERT INTO projects (id, storage_scope_id, created_at_ms, updated_at_ms) VALUES ('proj-before', 'scope-before', 1, 1)`,
		`INSERT INTO tenants (id, project_id, status, created_at_ms, updated_at_ms) VALUES ('tenant-before', 'proj-before', 'claimed', 1, 1)`,
		`INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, status, created_at_ms, updated_at_ms)
			VALUES ('dom-before', 'proj-before', 'tenant-before', 'before.example', 'dns_txt', 'verified', 1, 1)`,
	} {
		_, err = raw.Exec(ctx, q)
		require.NoError(t, err)
	}

	for _, version := range []uint{51, 50, 51} {
		migrateToVersion(t, scratch, version)
		def, exists := column()
		require.Equal(t, version == 51, exists, "version %d", version)
		if exists {
			require.Equal(t, "false", def)
			var allowJoin bool
			require.NoError(t, raw.QueryRow(ctx, `SELECT allow_join FROM domains WHERE id = 'dom-before'`).Scan(&allowJoin))
			require.False(t, allowJoin, "a domain from before the migration does not let anyone join")
		}
	}
}
