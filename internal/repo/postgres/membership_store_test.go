package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// TestPendingEmailIndexMigrationRoundTrip: 0058 adds the index the open
// invitation lookup reads, the planner uses it for that lookup, and the down
// migration drops it.
func TestPendingEmailIndexMigrationRoundTrip(t *testing.T) {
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

	hasIndex := func() bool {
		t.Helper()
		var n int
		require.NoError(t, raw.QueryRow(ctx, `SELECT count(*) FROM pg_indexes
			WHERE tablename = 'tenant_invitations' AND indexname = 'tenant_invitations_pending_email_idx'`).Scan(&n))
		return n == 1
	}
	for _, version := range []uint{57, 58, 57, 58} {
		migrateToVersion(t, scratch, version)
		require.Equal(t, version == 58, hasIndex(), "version %d", version)
	}

	tx, err := raw.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, `SET LOCAL enable_seqscan = off`)
	require.NoError(t, err)
	var plan string
	require.NoError(t, tx.QueryRow(ctx, `EXPLAIN (FORMAT TEXT) SELECT id FROM tenant_invitations
		WHERE project_id = 'p' AND lower(email COLLATE "C") = 'a@example.com' AND status = 'pending'`).Scan(&plan))
	require.Contains(t, plan, "tenant_invitations_pending_email_idx")
}
