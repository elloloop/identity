package storetest

import (
	"context"
	"testing"
	"testing/fstest"
)

var (
	ConnectTo = connectTo
	DSNFor    = dsnFor
	Hidden    = hidden
)

// RunPrefix is how the names of this run's databases begin.
func RunPrefix() (string, error) {
	s, err := theServer()
	if err != nil {
		return "", err
	}
	return s.prefix, nil
}

// NewDatabase makes a database that only the end of the run drops.
func NewDatabase(ctx context.Context) (string, error) {
	s, err := theServer()
	if err != nil {
		return "", err
	}
	return s.make(ctx, s.migrations.newest())
}

// DropAll drops the databases whose names begin with prefix.
func DropAll(ctx context.Context, prefix string) error {
	s, err := theServer()
	if err != nil {
		return err
	}
	return s.dropAll(ctx, prefix)
}

// Migrate takes a new database, which has every migration, to version. Without a database server it skips the test.
func Migrate(ctx context.Context, tb testing.TB, version uint) error {
	tb.Helper()
	s := serverOf(tb)
	name, err := NewDatabase(context.WithoutCancel(ctx))
	if err != nil {
		return err
	}
	return s.migrate(ctx, name, version)
}

// Digests returns the names a template has for the same files at two versions, for two owners, and with one file more.
func Digests() (same, again, older, other, longer string) {
	files := &migrations{files: fstest.MapFS{
		"0001_a.up.sql": {Data: []byte("a")}, "0001_a.down.sql": {Data: []byte("b")}, "0002_b.up.sql": {Data: []byte("c")},
	}, versions: map[string]uint{"0001_a.up.sql": 1, "0001_a.down.sql": 1, "0002_b.up.sql": 2}}
	same, again, older, other = files.digest("x", 2), files.digest("x", 2), files.digest("x", 1), files.digest("y", 2)
	files.files["0002_b.up.sql"] = &fstest.MapFile{Data: []byte("d")}
	return same, again, older, other, files.digest("x", 2)
}
