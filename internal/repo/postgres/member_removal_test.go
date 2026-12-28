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

// TestTenantMemberRemovalsMigrationRoundTrip: 0052 adds the removal table
// and its user index, and its down migration drops them; 51 → 52 → 51 → 52.
func TestTenantMemberRemovalsMigrationRoundTrip(t *testing.T) {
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

	exists := func(relation string) bool {
		t.Helper()
		var name string
		err := raw.QueryRow(ctx, `SELECT coalesce(to_regclass($1)::text, '')`, relation).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return false
		}
		require.NoError(t, err)
		return name != ""
	}

	for _, version := range []uint{51, 52, 51, 52} {
		migrateToVersion(t, scratch, version)
		require.Equal(t, version == 52, exists("tenant_member_removals"), "version %d", version)
		require.Equal(t, version == 52, exists("tenant_member_removals_user_idx"), "version %d", version)
	}
}
