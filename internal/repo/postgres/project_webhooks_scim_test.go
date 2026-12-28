package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	registrationsImportStepWebhooks = "webhook_subscriptions_from_environment"
	registrationsImportStepSCIM     = "scim_token_from_environment"
)

// Rolled back, migration 0093 takes the records of the imports with the
// tables, so upgrading again imports the environment afresh.
func TestMigration0093_DownClearsTheImportRecords(t *testing.T) {
	adminDSN := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if adminDSN == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	const version, previous = 93, 92
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	dsn := ownedScratchDatabase(ctx, t, adminDSN)
	migrateToVersion(t, dsn, version)
	conn, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	_, err = conn.Exec(ctx, `INSERT INTO upgrade_steps (name, done_at_ms) VALUES ($1, 1), ($2, 1), ('host_default_sources', 1)`,
		registrationsImportStepWebhooks, registrationsImportStepSCIM)
	require.NoError(t, err)

	migrateToVersion(t, dsn, previous)
	var steps []string
	rows, err := conn.Query(ctx, `SELECT name FROM upgrade_steps ORDER BY name`)
	require.NoError(t, err)
	for rows.Next() {
		var name string
		require.NoError(t, rows.Scan(&name))
		steps = append(steps, name)
	}
	require.NoError(t, rows.Err())
	assert.Equal(t, []string{"host_default_sources"}, steps, "only the imports' records go")
	migrateToVersion(t, dsn, version)
}
