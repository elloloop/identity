//go:build integration && sqlite

package integration

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/repo"
)

// sqliteIntegrationProjectID is the default project the SQLite-backed
// integration server binds to. SQLite data-plane rows carry this project id
// (the mandatory `WHERE project_id = $1` boundary) and the FK to projects(id)
// is satisfied by the seed the driver performs at Build time. A test may
// override cfg.DefaultProjectID via WithConfig; repo.Build then seeds and binds
// that project instead (see StartServer), so its FK-scoped rows stay valid.
const sqliteIntegrationProjectID = "sqlite-integration"

// StartServer boots the full identity app on the pure-Go SQLite driver (an
// in-process :memory: database — no Docker, no external service), so the same
// integration suite that runs on memory/postgres/entdb also runs on SQLite.
// Selected with `-tags 'integration sqlite'`.
func StartServer(t *testing.T, opts ...HarnessOption) *Harness {
	t.Helper()

	cfg := newTestConfig()
	cfg.RepoDriver = string(repo.DriverSQLite)
	cfg.DefaultProjectID = sqliteIntegrationProjectID
	hOpts := applyHarnessOptions(cfg, opts)

	built, err := repo.Build(context.Background(), repo.Config{
		Driver: repo.DriverSQLite,
		// Bind and seed the project the server actually operates under. This is
		// sqliteIntegrationProjectID by default, but a test may have overridden
		// cfg.DefaultProjectID via WithConfig above; seeding that exact id keeps
		// the projects(id) FK on data-plane rows satisfied (mirrors the postgres
		// harness, which likewise seeds cfg.DefaultProjectID).
		ProjectID: cfg.DefaultProjectID,
		// A fresh on-disk database file per server keeps each test fully
		// isolated (a bare ":memory:" shared-cache DB would be process-global
		// and leak state across tests). The driver migrates and seeds the
		// default project on Build; t.TempDir is cleaned up automatically.
		SQLitePath: copyMigratedSQLite(t),
	}, zap.NewNop())
	if err != nil {
		t.Fatalf("build sqlite repo: %v", err)
	}

	auditDB := NewRecordingDB()
	mailer := NewRecordingMailer()

	// Pass the RecordingDB as the service.DB (matching the memory harness):
	// the SQLite Repository handles all real persistence, while the entdb
	// graph surface is only used for audit writes (ExecuteAtomic) and the
	// test-only node-inspection helpers, both of which RecordingDB satisfies.
	return startHarness(t, cfg, built.Repository, auditDB, auditDB, mailer, hOpts)
}

// migratedSQLite is a database file with every migration applied and the
// default project seeded, built once per test binary. Each server starts from
// a copy of it: migrating a fresh database for every test grew with each
// release until the suite outran its budget, though a deployment migrates
// once. repo.Build finds the copy migrated and has nothing to apply.
var migratedSQLite struct {
	once sync.Once
	path string
	err  error
}

// copyMigratedSQLite returns the path of a fresh copy of the migrated
// database in the test's temporary directory.
func copyMigratedSQLite(t *testing.T) string {
	t.Helper()
	migratedSQLite.once.Do(func() {
		dir, err := os.MkdirTemp("", "identity-sqlite-template-")
		if err != nil {
			migratedSQLite.err = err
			return
		}
		migrated := filepath.Join(dir, "migrated.db")
		built, err := repo.Build(context.Background(), repo.Config{Driver: repo.DriverSQLite, ProjectID: sqliteIntegrationProjectID, SQLitePath: migrated}, zap.NewNop())
		if err != nil {
			migratedSQLite.err = err
			return
		}
		if closer, ok := built.Repository.(interface{ Close() }); ok {
			closer.Close()
		}
		// The template is a copy with no write-ahead log, so every test can
		// open it immutable: a WAL database's last connection checkpoints it
		// as it closes, which locks it against the copies running beside it.
		migratedSQLite.path = filepath.Join(dir, "template.db")
		migratedSQLite.err = vacuumInto(migrated, migratedSQLite.path)
	})
	if migratedSQLite.err != nil {
		t.Fatalf("migrate the template sqlite database: %v", migratedSQLite.err)
	}
	target := filepath.Join(t.TempDir(), "identity.db")
	if err := vacuumInto("file:"+migratedSQLite.path+"?mode=ro&immutable=1", target); err != nil {
		t.Fatalf("copy the template sqlite database: %v", err)
	}
	return target
}

// vacuumInto writes a copy of the database source opens to target.
func vacuumInto(source, target string) error {
	template, err := sql.Open("sqlite", source)
	if err != nil {
		return err
	}
	defer func() { _ = template.Close() }()
	_, err = template.ExecContext(context.Background(), "VACUUM INTO ?", target)
	return err
}
