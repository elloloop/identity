package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ErrSchemaVersion is returned by New, with auto-migrate off, when the
// database's schema is not the one this binary was built for: older, newer
// or dirty. Serving from such a schema is unsafe in both directions: an older
// one lacks what the binary reads and writes, and a newer one may have
// renamed or reinterpreted what it reads.
var ErrSchemaVersion = errors.New("postgres: the database schema does not match this binary")

// pgErrCodeUndefinedTable is the SQLSTATE of a read of a table that does not
// exist.
const pgErrCodeUndefinedTable = "42P01"

// schemaVersionQuery reads golang-migrate's one-row version table, which
// the runner creates in the connection's default schema.
const schemaVersionQuery = `SELECT version, dirty FROM schema_migrations LIMIT 1`

// checkSchemaVersion reports whether a database at state is clean and at
// latest, the newest migration this binary embeds. The error names both
// versions and what to do about it.
func checkSchemaVersion(state MigrationState, latest int) error {
	switch {
	case state.Dirty:
		return fmt.Errorf("%w: schema version %d is marked dirty, which a migration that failed part-way leaves, and this binary embeds migrations up to %d; "+
			"run `identity migrate` to see the failure and record the version it names with `identity migrate force <version>`",
			ErrSchemaVersion, state.Version, latest)
	case state.Version > latest:
		return fmt.Errorf("%w: schema version %d is newer than the latest this binary embeds (%d), so a newer identity release migrated it; "+
			"run that release, or restore a database migrated no further than %d",
			ErrSchemaVersion, state.Version, latest, latest)
	case state.Version < latest:
		return fmt.Errorf("%w: schema version %d is older than the %d this binary needs; "+
			"run `identity migrate` before starting it, or start it with GATEWAY_POSTGRES_AUTO_MIGRATE=true",
			ErrSchemaVersion, state.Version, latest)
	}
	return nil
}

// verifySchemaVersion reads the database's migration state through pool and
// checks it against the migrations this binary embeds. It is what New runs
// when it does not migrate itself: unlike the migration runner it takes no
// lock and creates nothing, so it works for a role that cannot change the
// schema.
func verifySchemaVersion(ctx context.Context, pool *tracedPool) error {
	latest, err := latestVersion()
	if err != nil {
		return err
	}
	state, err := readMigrationState(ctx, pool)
	if err != nil {
		return err
	}
	return checkSchemaVersion(state, latest)
}

// latestVersion is the newest migration this binary embeds.
func latestVersion() (int, error) {
	src, err := iofs.New(migrationFS, migrationsDir)
	if err != nil {
		return 0, fmt.Errorf("postgres: open migrations source: %w", err)
	}
	defer func() { _ = src.Close() }()
	versions, err := embeddedVersions(src)
	if err != nil {
		return 0, err
	}
	return int(versions[len(versions)-1]), nil
}

// readMigrationState reads what the database says of its own schema. It takes
// no lock and creates nothing.
func readMigrationState(ctx context.Context, pool rowReader) (MigrationState, error) {
	var state MigrationState
	var version int64
	switch err := pool.QueryRow(ctx, schemaVersionQuery).Scan(&version, &state.Dirty); {
	case err == nil:
		state.Version = int(version)
	case errors.Is(err, pgx.ErrNoRows), hasPgCode(err, pgErrCodeUndefinedTable):
		// No migration was ever recorded: version 0, older than any build.
	default:
		return MigrationState{}, fmt.Errorf("postgres: read schema version: %w", err)
	}
	return state, nil
}

// rowReader reads one row.
type rowReader interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func hasPgCode(err error, code string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == code
}
