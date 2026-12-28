package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// TestTenantCreatorOperatorKindMigrationRoundTrip: 0057 adds the column
// and its CHECK, and its down migration drops them.
func TestTenantCreatorOperatorKindMigrationRoundTrip(t *testing.T) {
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

	hasColumn := func() bool {
		t.Helper()
		var n int
		require.NoError(t, raw.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns
			WHERE table_name = 'tenants' AND column_name = 'creator_operator_kind'`).Scan(&n))
		return n == 1
	}
	for _, version := range []uint{56, 57, 56, 57} {
		migrateToVersion(t, scratch, version)
		require.Equal(t, version == 57, hasColumn(), "version %d", version)
	}
}
