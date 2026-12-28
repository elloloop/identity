package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/elloloop/identity/internal/store"
)

// Migrate applies all pending schema migrations to the Postgres database
// at dsn, then returns. It is idempotent — a fully-migrated database is a
// no-op — and safe to run concurrently with other instances: the
// underlying runner holds a Postgres advisory lock for the duration, so
// exactly one caller applies the migrations and the rest wait, then
// no-op. It is the entry point behind the `identity migrate` deploy step
// (the explicit alternative to GATEWAY_POSTGRES_AUTO_MIGRATE).
func Migrate(dsn string) error {
	if strings.TrimSpace(dsn) == "" {
		return errors.New("postgres: Migrate: empty DSN")
	}
	return runMigrations(dsn)
}

// ForceMigrationVersion records version as the database's schema migration
// version and clears the dirty flag a failed migration leaves, without running
// any migration. It is the entry point behind `identity migrate force
// <version>`: after a failed migration, every later Migrate refuses to run
// until an operator has confirmed which version the schema is really at.
// version must be one of the embedded migrations. Unless override is set it
// refuses (ErrForceRefused) a database that is not dirty or that a newer
// release migrated. It returns the state it replaced, so the operator's record
// shows what was overwritten.
func ForceMigrationVersion(dsn string, version int, override bool) (MigrationState, error) {
	if strings.TrimSpace(dsn) == "" {
		return MigrationState{}, errors.New("postgres: ForceMigrationVersion: empty DSN")
	}
	return forceMigrationVersion(dsn, version, override)
}

// OpenToRead opens the database at dsn as it is, whatever its schema version,
// and returns that version with it. The database itself refuses every write
// that comes over these connections. A version a newer release made is refused
// (ErrSchemaVersion), as this binary does not know its tables. The caller
// closes the pool.
//
// change, when not nil, alters the settings of the pool before it is opened.
func OpenToRead(ctx context.Context, dsn string, change func(*pgxpool.Config)) (*pgxpool.Pool, MigrationState, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, MigrationState{}, errors.New("postgres: OpenToRead: empty DSN")
	}
	latest, err := latestVersion()
	if err != nil {
		return nil, MigrationState{}, err
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, MigrationState{}, fmt.Errorf("postgres: parse DSN: %w", err)
	}
	cfg.PrepareConn = prepareConnForRLS
	if change != nil {
		change(cfg)
	}
	// A statement and not a parameter of the start of the connection, which a pooler in front may refuse.
	connected := cfg.AfterConnect
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		if connected != nil {
			if err := connected(ctx, conn); err != nil {
				return err
			}
		}
		_, err := conn.Exec(ctx, "SET default_transaction_read_only = on")
		return err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, MigrationState{}, fmt.Errorf("postgres: open pool: %w", err)
	}
	state, err := readMigrationState(store.ConnFor(ctx, ""), pool)
	if err == nil && state.Version > latest {
		err = checkSchemaVersion(state, latest)
	}
	if err != nil {
		pool.Close()
		return nil, MigrationState{}, err
	}
	return pool, state, nil
}
