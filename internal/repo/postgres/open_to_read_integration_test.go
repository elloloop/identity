package postgres

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/store"
)

// TestOpenToRead opens databases at versions that New refuses, and writes to none of them.
func TestOpenToRead(t *testing.T) {
	admin := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if admin == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx := store.ConnFor(t.Context(), "")
	dsn := createScratchDatabase(ctx, t, admin)
	migrateToVersion(t, dsn, 98)

	asked := false
	pool, state, err := OpenToRead(t.Context(), dsn, func(cfg *pgxpool.Config) {
		cfg.AfterConnect = func(context.Context, *pgx.Conn) error {
			asked = true
			return nil
		}
	})
	require.NoError(t, err)
	defer pool.Close()
	assert.Equal(t, MigrationState{Version: 98}, state)
	assert.True(t, asked, "what the host does with a new connection is done too")
	_, err = pool.Exec(ctx, `CREATE TABLE left_behind (id text)`)
	require.True(t, hasPgCode(err, "25006"), "the database refuses the write itself: %v", err)

	// Whatever goes wrong with a new connection, nothing is given back.
	broken := errors.New("the host's own setting failed")
	pool, _, err = OpenToRead(t.Context(), dsn, func(cfg *pgxpool.Config) {
		cfg.AfterConnect = func(context.Context, *pgx.Conn) error { return broken }
	})
	require.ErrorIs(t, err, broken)
	assert.Nil(t, pool)

	conn, err := pgx.Connect(t.Context(), dsn)
	require.NoError(t, err)
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	_, err = conn.Exec(t.Context(), `UPDATE schema_migrations SET version = 9999`)
	require.NoError(t, err)
	pool, _, err = OpenToRead(t.Context(), dsn, nil)
	require.ErrorIs(t, err, ErrSchemaVersion, "a newer release made these tables")
	assert.Nil(t, pool)
	_, err = conn.Exec(t.Context(), `DROP TABLE schema_migrations`)
	require.NoError(t, err)
	pool, state, err = OpenToRead(t.Context(), dsn, nil)
	require.NoError(t, err)
	defer pool.Close()
	assert.Equal(t, MigrationState{}, state, "no migration was ever recorded")

	for _, none := range []string{"", " ", "postgres://%zz"} {
		_, _, err = OpenToRead(t.Context(), none, nil)
		require.Error(t, err, "%q", none)
	}
}
