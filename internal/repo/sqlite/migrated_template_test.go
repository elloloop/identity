package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
)

// migratedTemplate is an empty database with every migration applied, built
// once per test binary. Each test copies it rather than migrating a fresh
// database itself: a migration's cost is paid once in a deployment, but the
// suites open a database for nearly every case, and applying all of them
// each time grew with every release. The copy is the template's exact schema
// and migration version, so open() finds nothing to do.
var migratedTemplate struct {
	once sync.Once
	pool *sql.DB
	err  error
}

// templatePool returns the migrated template's connection.
func templatePool(t *testing.T) *sql.DB {
	t.Helper()
	migratedTemplate.once.Do(func() {
		repo, err := open(context.Background(), memoryDSNForName(fmt.Sprintf("sqlite-migrated-template-%d", os.Getpid())), true, 1, "template")
		if err != nil {
			migratedTemplate.err = err
			return
		}
		// Held for the life of the test binary: an in-memory database lives
		// only while a connection to it is open.
		migratedTemplate.pool = repo.db.db
	})
	if migratedTemplate.err != nil {
		t.Fatalf("migrate the template database: %v", migratedTemplate.err)
	}
	return migratedTemplate.pool
}

// copyMigrated writes the migrated template into target, a database file
// path or an in-memory database's URI, which must be empty.
func copyMigrated(t *testing.T, target string) {
	t.Helper()
	if _, err := templatePool(t).ExecContext(context.Background(), "VACUUM INTO '"+strings.ReplaceAll(target, "'", "''")+"'"); err != nil {
		t.Fatalf("copy the migrated template into %s: %v", target, err)
	}
}

// openMigratedMemory opens an in-memory database named name as a copy of the
// migrated template.
func openMigratedMemory(t *testing.T, name, projectID string) *sqliteRepository {
	t.Helper()
	// Hold the named database open while the copy is written into it and the
	// repository connects to it: it would otherwise vanish in between.
	hold, err := sql.Open("sqlite", memoryDSNForName(name))
	if err != nil {
		t.Fatalf("open in-memory sqlite: %v", err)
	}
	defer func() { _ = hold.Close() }()
	if err := hold.PingContext(context.Background()); err != nil {
		t.Fatalf("open in-memory sqlite: %v", err)
	}
	copyMigrated(t, "file:"+url.PathEscape(name)+"?mode=memory&cache=shared")
	repo, err := open(context.Background(), memoryDSNForName(name), true, 1, projectID)
	if err != nil {
		t.Fatalf("open in-memory sqlite: %v", err)
	}
	return repo
}
