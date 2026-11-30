package postgres

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// TestCheckSchemaVersion: only a clean schema at the latest embedded version
// passes; every refusal names the database's version and this binary's, and
// what to do.
func TestCheckSchemaVersion(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		state MigrationState
		want  []string
	}{
		"equal":      {state: MigrationState{Version: 84}},
		"older":      {state: MigrationState{Version: 83}, want: []string{"version 83", "older", "84", "identity migrate", "GATEWAY_POSTGRES_AUTO_MIGRATE"}},
		"none yet":   {state: MigrationState{}, want: []string{"version 0", "older", "identity migrate"}},
		"newer":      {state: MigrationState{Version: 85}, want: []string{"version 85", "newer", "(84)"}},
		"dirty":      {state: MigrationState{Version: 84, Dirty: true}, want: []string{"version 84", "dirty", "up to 84", "identity migrate force"}},
		"dirty past": {state: MigrationState{Version: 99, Dirty: true}, want: []string{"version 99", "dirty", "up to 84"}},
	} {
		t.Run(name, func(t *testing.T) {
			err := checkSchemaVersion(tc.state, 84)
			if tc.want == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrSchemaVersion)
			for _, fragment := range tc.want {
				require.ErrorContains(t, err, fragment)
			}
		})
	}
}

// TestNewChecksTheSchemaVersionWithoutAutoMigrate: with auto-migrate off, New
// opens a database at the latest migration and refuses one that is older,
// newer, dirty or never migrated, as a role that owns no more than its own
// database. Migrating first, as `identity migrate` does, is what lets the
// older one open; with auto-migrate on, New migrates it itself.
func TestNewChecksTheSchemaVersionWithoutAutoMigrate(t *testing.T) {
	adminDSN := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if adminDSN == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	latest := uint(latestEmbeddedVersion(t))
	dsn := ownedScratchDatabase(ctx, t, adminDSN)
	open := func(autoMigrate bool) error {
		repo, err := New(ctx, Config{DSN: dsn, MaxConns: 2, ProjectID: "acme", AutoMigrate: autoMigrate})
		if err == nil {
			repo.Close()
		}
		return err
	}
	conn, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	record := func(version uint, dirty bool) {
		t.Helper()
		_, err := conn.Exec(ctx, fmt.Sprintf("UPDATE schema_migrations SET version=%d, dirty=%t", version, dirty))
		require.NoError(t, err)
	}

	require.ErrorIs(t, open(false), ErrSchemaVersion, "a database never migrated")

	migrateToVersion(t, dsn, latest-1)
	err = open(false)
	require.ErrorIs(t, err, ErrSchemaVersion, "an older schema")
	require.ErrorContains(t, err, fmt.Sprintf("version %d", latest-1))
	require.ErrorContains(t, err, strconv.FormatUint(uint64(latest), 10))

	migrateToVersion(t, dsn, latest)
	require.NoError(t, open(false), "the latest schema")

	record(latest+1, false)
	err = open(false)
	require.ErrorIs(t, err, ErrSchemaVersion, "a newer schema")
	require.ErrorContains(t, err, fmt.Sprintf("version %d", latest+1))

	record(latest, true)
	require.ErrorIs(t, open(false), ErrSchemaVersion, "a dirty schema")
	record(latest, false)
	require.NoError(t, open(false))

	migrateToVersion(t, dsn, latest-1)
	require.NoError(t, open(true), "auto-migrate brings an older schema up to date")
	require.NoError(t, open(false))
}
