package sqlite

import (
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"

	"github.com/golang-migrate/migrate/v4"
	sqlitemigrate "github.com/golang-migrate/migrate/v4/database/sqlite"
	"github.com/golang-migrate/migrate/v4/source"
	"github.com/golang-migrate/migrate/v4/source/iofs"
)

// ErrSchemaVersion is returned by New when the database's schema is newer
// than this binary's, or dirty. SQLite has no auto-migrate switch: New always
// brings an older schema up to date, so only the two states it cannot
// migrate from are refused.
var ErrSchemaVersion = errors.New("sqlite: the database schema does not match this binary")

//go:embed migrations/*.sql
var migrationFS embed.FS

// runMigrations applies pending schema migrations to the open SQLite pool.
// It drives golang-migrate against the existing *sql.DB (via WithInstance)
// rather than a DSN so it works identically for on-disk and in-memory
// databases — the latter would otherwise open a second, independent
// connection and migrate the wrong (empty) database.
//
// Idempotent: applying to a fully-migrated database is a no-op
// (migrate.ErrNoChange is swallowed). A schema newer than the migrations this
// binary embeds, or marked dirty by a migration that failed, is refused
// before anything runs (ErrSchemaVersion).
func runMigrations(pool *sql.DB) error {
	src, err := iofs.New(migrationFS, "migrations")
	if err != nil {
		return fmt.Errorf("sqlite: open migrations source: %w", err)
	}
	// NoTxWrap disables golang-migrate's per-migration transaction wrapper.
	// SQLite schema changes that touch a CHECK constraint (e.g. widening the
	// users.status set) require the table-rebuild recipe, which in turn needs
	// `PRAGMA foreign_keys=OFF` so DROP TABLE does not cascade-delete child
	// rows. That pragma is a no-op inside a transaction, so migrate must NOT
	// wrap the migration in one; each migration that needs atomicity carries
	// its own explicit BEGIN/COMMIT instead (see 0009).
	driver, err := sqlitemigrate.WithInstance(pool, &sqlitemigrate.Config{NoTxWrap: true})
	if err != nil {
		return fmt.Errorf("sqlite: init migrate driver: %w", err)
	}
	m, err := migrate.NewWithInstance("iofs", src, "sqlite", driver)
	if err != nil {
		return fmt.Errorf("sqlite: init migrate: %w", err)
	}
	// Do NOT call m.Close(): it would close the shared *sql.DB pool out from
	// under the repository. The source instance has no OS resources to release
	// beyond the embedded FS.
	if err := verifySchemaVersion(m, src); err != nil {
		return err
	}
	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return fmt.Errorf("sqlite: migrate up: %w", err)
	}
	return nil
}

// checkSchemaVersion refuses a database at version that is dirty or newer than
// latest, the newest migration this binary embeds. The error names both
// versions and what to do about it.
func checkSchemaVersion(version, latest uint, dirty bool) error {
	switch {
	case dirty:
		return fmt.Errorf("%w: schema version %d is marked dirty, which a migration that failed part-way leaves, and this binary embeds migrations up to %d; "+
			"restore the database file from before that migration, or repair it and record the version it is at",
			ErrSchemaVersion, version, latest)
	case version > latest:
		return fmt.Errorf("%w: schema version %d is newer than the latest this binary embeds (%d), so a newer identity release migrated it; "+
			"run that release, or restore a database file migrated no further than %d",
			ErrSchemaVersion, version, latest, latest)
	}
	return nil
}

// verifySchemaVersion reads the database's recorded version through m and
// checks it against the migrations src embeds.
func verifySchemaVersion(m *migrate.Migrate, src source.Driver) error {
	latest, err := latestVersion(src)
	if err != nil {
		return err
	}
	version, dirty, err := m.Version()
	if err != nil && !errors.Is(err, migrate.ErrNilVersion) {
		return fmt.Errorf("sqlite: read schema version: %w", err)
	}
	return checkSchemaVersion(version, latest, dirty)
}

// latestVersion is the newest migration src embeds.
func latestVersion(src source.Driver) (uint, error) {
	v, err := src.First()
	if err != nil {
		return 0, fmt.Errorf("sqlite: list migrations: %w", err)
	}
	for {
		next, err := src.Next(v)
		if errors.Is(err, fs.ErrNotExist) {
			return v, nil
		}
		if err != nil {
			return 0, fmt.Errorf("sqlite: list migrations: %w", err)
		}
		v = next
	}
}
