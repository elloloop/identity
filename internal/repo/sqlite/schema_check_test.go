package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/stretchr/testify/require"
)

func embeddedLatest(t *testing.T) uint {
	t.Helper()
	src, err := iofs.New(migrationFS, "migrations")
	require.NoError(t, err)
	latest, err := latestVersion(src)
	require.NoError(t, err)
	return latest
}

// TestCheckSchemaVersion: a schema newer than the binary's, or dirty, is
// refused with both versions named and what to do; an equal or older one is
// not, because New migrates an older schema itself.
func TestCheckSchemaVersion(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		version, latest uint
		dirty           bool
		want            []string
	}{
		"equal":      {version: 40, latest: 40},
		"older":      {version: 12, latest: 40},
		"none yet":   {version: 0, latest: 40},
		"newer":      {version: 41, latest: 40, want: []string{"version 41", "(40)", "newer"}},
		"dirty":      {version: 40, latest: 40, dirty: true, want: []string{"version 40", "dirty", "up to 40"}},
		"dirty past": {version: 99, latest: 40, dirty: true, want: []string{"version 99", "dirty", "up to 40"}},
	} {
		t.Run(name, func(t *testing.T) {
			err := checkSchemaVersion(tc.version, tc.latest, tc.dirty)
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

// recordedVersion rewrites the version golang-migrate keeps in the database
// file at path, as a newer release, or a migration that failed, leaves it.
func recordedVersion(t *testing.T, path string, version uint, dirty bool) {
	t.Helper()
	pool, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer func() { _ = pool.Close() }()
	_, err = pool.Exec(`UPDATE schema_migrations SET version=?, dirty=?`, version, dirty)
	require.NoError(t, err)
}

// TestNewRefusesASchemaItCannotMigrateFrom: opening a database file that a
// newer release migrated, or that a failed migration left dirty, fails with
// ErrSchemaVersion before any migration runs; the same file at this binary's
// version opens, and so does one an older release left, which New migrates.
func TestNewRefusesASchemaItCannotMigrateFrom(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	latest := embeddedLatest(t)
	open := func(path string) error {
		repo, err := New(ctx, Config{Path: path, ProjectID: "acme"})
		if err == nil {
			repo.Close()
		}
		return err
	}
	for name, tc := range map[string]struct {
		version uint
		dirty   bool
		wantErr bool
	}{
		"equal":      {version: latest},
		"older":      {version: latest - 1},
		"newer":      {version: latest + 1, wantErr: true},
		"dirty":      {version: latest, dirty: true, wantErr: true},
		"dirty past": {version: latest + 1, dirty: true, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "identity.db")
			require.NoError(t, open(path))
			if tc.version < latest {
				pool, err := sql.Open("sqlite", path)
				require.NoError(t, err)
				migrateTo(t, pool, tc.version)
				require.NoError(t, pool.Close())
			} else {
				recordedVersion(t, path, tc.version, tc.dirty)
			}

			err := open(path)
			if !tc.wantErr {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrSchemaVersion)
			require.ErrorContains(t, err, fmt.Sprintf("version %d", tc.version))
			require.ErrorContains(t, err, strconv.FormatUint(uint64(latest), 10))
		})
	}
}
