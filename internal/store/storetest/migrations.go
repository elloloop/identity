package storetest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing/fstest"

	"github.com/golang-migrate/migrate/v4"
	pgxmigrate "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// folder is where the migrations are, from the root of the module.
const folder = "internal/repo/postgres/migrations"

// migrations are the files, read once, so that the digest of them is of what is run.
type migrations struct {
	files    fstest.MapFS
	versions map[string]uint // by the name of the file
}

// readMigrations reads them from the module the test is in: a test runs in the folder of its package.
func readMigrations() (*migrations, error) {
	root, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	for {
		if _, err := os.Stat(filepath.Join(root, "go.mod")); err == nil {
			break
		}
		if root == filepath.Dir(root) {
			return nil, errors.New("find the migrations: no go.mod in the folder of the test or above it")
		}
		root = filepath.Dir(root)
	}
	dir := filepath.Join(root, folder)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read the migrations: %w", err)
	}
	m := &migrations{files: fstest.MapFS{}, versions: map[string]uint{}}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		number, _, _ := strings.Cut(e.Name(), "_")
		version, err := strconv.ParseUint(number, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("the migration %s has no version: %w", e.Name(), err)
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name())) //nolint:gosec // G304: a file of the module's own folder.
		if err != nil {
			return nil, fmt.Errorf("read the migrations: %w", err)
		}
		m.files[e.Name()] = &fstest.MapFile{Data: data}
		m.versions[e.Name()] = uint(version)
	}
	if len(m.versions) == 0 {
		return nil, fmt.Errorf("no migrations in %s", folder)
	}
	return m, nil
}

func (m *migrations) newest() uint {
	var newest uint
	for _, version := range m.versions {
		newest = max(newest, version)
	}
	return newest
}

// digest names what a database of owner has after the migrations up to version.
func (m *migrations) digest(owner string, version uint) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s %d\n", owner, version)
	var names []string
	for name, v := range m.versions {
		if v <= version && strings.HasSuffix(name, ".up.sql") {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		_, _ = fmt.Fprintf(h, "%s %d\n%s\n", name, len(m.files[name].Data), m.files[name].Data)
	}
	return hex.EncodeToString(h.Sum(nil)[:10])
}

// migrate takes database to version, up or down.
func (s *server) migrate(ctx context.Context, database string, version uint) error {
	config, err := pgx.ParseConfig(s.dsn(database))
	if err != nil {
		return fmt.Errorf("read the address of the database server: %w", hidden(err))
	}
	conns := stdlib.OpenDB(*config)
	defer func() { _ = conns.Close() }()
	target, err := pgxmigrate.WithInstance(conns, &pgxmigrate.Config{})
	if err != nil {
		return fmt.Errorf("prepare the migrations: %w", hidden(err))
	}
	source, err := iofs.New(s.migrations.files, ".")
	if err != nil {
		return fmt.Errorf("prepare the migrations: %w", err)
	}
	m, err := migrate.NewWithInstance("module", source, "test", target)
	if err != nil {
		return fmt.Errorf("prepare the migrations: %w", err)
	}
	defer func() { _, _ = m.Close() }()
	stop := context.AfterFunc(ctx, func() { m.GracefulStop <- true })
	defer stop()
	if err := m.Migrate(version); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return fmt.Errorf("migrate to %d: %w", version, err)
	}
	if err := ctx.Err(); err != nil { // A run that is stopped ends between two migrations and gives no error.
		return fmt.Errorf("migrate to %d: %w", version, err)
	}
	return nil
}
