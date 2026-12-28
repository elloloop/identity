package storetest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/elloloop/identity/internal/store"
)

// makeTimeout bounds the making of one database, with every migration where the template is not there yet.
const makeTimeout = 3 * time.Minute

// noRoom is what a server says that has no connection left to give: too_many_connections.
const noRoom = "53300"

// ownerRole runs the tests where the role Main was given is one that row security does not bind, such as a superuser.
const ownerRole = "identity_store_owner"

// server is the database server of the tests.
type server struct {
	run
	owner      string // the role that owns them and that the tests run as
	as         string // the role a connection takes on, or "" where it has it by signing in
	migrations *migrations
	made       atomic.Int64

	shared func() (string, error)    // the database the tests of the package share
	pool   func() (*store.DB, error) // and the connections to it
}

func newServer() (*server, error) {
	ctx := context.Background() // What all tests share does not end with the one that asked first.
	files, err := readMigrations()
	if err != nil {
		return nil, err
	}
	s := &server{run: *given, migrations: files}
	err = s.admin(ctx, func(ctx context.Context, conn *pgx.Conn) error {
		var free bool
		err := conn.QueryRow(ctx, `SELECT rolname, rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user`).Scan(&s.owner, &free)
		if err != nil {
			return fmt.Errorf("read the role of the tests: %w", err)
		}
		if !free {
			return nil
		}
		s.owner, s.as = ownerRole, ownerRole
		return makeOwner(ctx, conn)
	})
	if err != nil {
		return nil, err
	}
	s.shared = sync.OnceValues(func() (string, error) { return s.make(ctx, files.newest()) })
	s.pool = sync.OnceValues(func() (*store.DB, error) {
		database, err := s.shared()
		if err != nil {
			return nil, err
		}
		pool, err := s.newPool(database)
		if err != nil {
			return nil, err
		}
		return store.New(pool), nil // It ends with the process.
	})
	return s, nil
}

// makeOwner adds the role that owns the databases, which belongs to the whole server and stays.
func makeOwner(ctx context.Context, conn *pgx.Conn) error {
	var there bool
	if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, ownerRole).Scan(&there); err != nil {
		return fmt.Errorf("look for the role %s: %w", ownerRole, err)
	}
	if there {
		return nil
	}
	_, err := conn.Exec(ctx, "CREATE ROLE "+ownerRole+" NOLOGIN NOSUPERUSER NOBYPASSRLS")
	if code := codeOf(err); err != nil && code != "42710" && code != "23505" { // Another run may have added it just now.
		return fmt.Errorf("add the role %s: %w", ownerRole, err)
	}
	return nil
}

// admin calls do with a connection to the database its address names, where others are created and dropped.
func (s *server) admin(ctx context.Context, do func(ctx context.Context, conn *pgx.Conn) error) error {
	ctx, cancel := context.WithTimeout(ctx, makeTimeout)
	defer cancel()
	conn, err := connectTo(ctx, s.address)
	if err != nil {
		return fmt.Errorf("connect to the database server: %w", hidden(err))
	}
	defer func() { _ = conn.Close(ctx) }()
	return do(ctx, conn)
}

// connectTo returns a connection to the database at address.
func connectTo(ctx context.Context, address string) (*pgx.Conn, error) {
	config, err := pgx.ParseConfig(address)
	if err != nil {
		return nil, err
	}
	if err := WaitForRoom(ctx, config); err != nil {
		return nil, err
	}
	return pgx.ConnectConfig(ctx, config)
}

// WaitForRoom makes the connection that config is for wait some ten seconds where the server has none left to give. The
// tests of other packages and of other checkouts use the same server, often as the same role, and soon give theirs back.
//
// The driver goes on to the next address after such a refusal, so it is given the same one again and again. Only a server
// that says it is full is waited for, not one that is gone or that ends the connection.
func WaitForRoom(_ context.Context, config *pgx.ConnConfig) error {
	again := &pgconn.FallbackConfig{Host: config.Host, Port: config.Port, TLSConfig: config.TLSConfig}
	config.Fallbacks = append(slices.Clone(config.Fallbacks), slices.Repeat([]*pgconn.FallbackConfig{again}, 10)...)
	dial, hear, wait := config.DialFunc, config.OnPgError, time.Duration(0)
	config.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
		return dial(ctx, network, address)
	}
	config.OnPgError = func(conn *pgconn.PgConn, said *pgconn.PgError) bool {
		if said.Code == noRoom {
			wait = max(2*wait, 10*time.Millisecond)
		}
		return hear(conn, said)
	}
	return nil
}

// make returns the name of a new database at version.
func (s *server) make(ctx context.Context, version uint) (string, error) {
	name := fmt.Sprintf("%s%d", s.prefix, s.made.Add(1))
	err := s.admin(ctx, func(ctx context.Context, conn *pgx.Conn) error {
		template, err := s.template(ctx, conn, version)
		if err != nil {
			return err
		}
		return s.create(ctx, conn, name, template)
	})
	return name, err
}

func (s *server) create(ctx context.Context, conn *pgx.Conn, name, from string) error {
	_, err := conn.Exec(ctx, "CREATE DATABASE "+quoted(name)+" TEMPLATE "+quoted(from)+" OWNER "+quoted(s.owner))
	if err != nil {
		return fmt.Errorf("create the database %s: %w", name, err)
	}
	return nil
}

// template returns the name of the database that has the migrations up to version and nothing else, and makes it where
// the server has none. Its name is the digest of those migrations, so it is made once for each content of them, and
// everybody who has the same uses the same.
//
// It is made under another name and gets its own when it is whole, so one that was given up half way is never used.
func (s *server) template(ctx context.Context, conn *pgx.Conn, version uint) (string, error) {
	name := "identity_store_" + s.migrations.digest(s.owner, version)
	exists := func() (there bool, err error) {
		err = conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)`, name).Scan(&there)
		return there, err
	}
	if there, err := exists(); there || err != nil {
		return name, err
	}
	// The lock ends with the connection. It spares the work only: a run that uses another database of the server for it
	// does not wait, and then the first to give its database the name wins.
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(hashtextextended($1, 0))`, name); err != nil {
		return "", fmt.Errorf("wait for the template: %w", err)
	}
	if there, err := exists(); there || err != nil {
		return name, err
	}
	building := fmt.Sprintf("%s%d", s.prefix, s.made.Add(1))
	if err := s.create(ctx, conn, building, "template0"); err != nil {
		return "", err
	}
	if err := s.migrate(ctx, building, version); err != nil {
		return "", errors.Join(err, drop(ctx, conn, building))
	}
	// Nobody may be connected to a database that is copied.
	if _, err := conn.Exec(ctx, "ALTER DATABASE "+quoted(building)+" ALLOW_CONNECTIONS false"); err != nil {
		return "", fmt.Errorf("close the template: %w", err)
	}
	_, err := conn.Exec(ctx, "ALTER DATABASE "+quoted(building)+" RENAME TO "+quoted(name))
	if codeOf(err) == "42P04" { // There is one of that name by now.
		return name, drop(ctx, conn, building)
	}
	if err != nil {
		return "", fmt.Errorf("name the template: %w", err)
	}
	return name, nil
}

// own returns a database at version that is dropped when tb is over.
func (s *server) own(tb testing.TB, version uint) string {
	tb.Helper()
	database, err := s.make(tb.Context(), version)
	if err != nil {
		tb.Fatalf("storetest: %v", err)
	}
	tb.Cleanup(func() {
		err := s.admin(context.WithoutCancel(tb.Context()), func(ctx context.Context, conn *pgx.Conn) error { return drop(ctx, conn, database) })
		if err != nil {
			tb.Errorf("storetest: %v", err)
		}
	})
	return database
}

// changed returns the database the tests share over a pool of tb's own.
func (s *server) changed(tb testing.TB, change ...func(*pgxpool.Config)) (*store.DB, error) {
	tb.Helper()
	database, err := s.shared()
	if err != nil {
		return nil, err
	}
	pool, err := s.connect(tb, database, change...)
	if err != nil {
		return nil, err
	}
	return store.New(pool), nil
}

// connect returns a pool that is closed when tb is over.
func (s *server) connect(tb testing.TB, database string, change ...func(*pgxpool.Config)) (*pgxpool.Pool, error) {
	tb.Helper()
	pool, err := s.newPool(database, change...)
	if err != nil {
		return nil, err
	}
	tb.Cleanup(pool.Close)
	return pool, nil
}

func (s *server) newPool(database string, change ...func(*pgxpool.Config)) (*pgxpool.Pool, error) {
	config, err := pgxpool.ParseConfig(s.dsn(database))
	if err != nil {
		return nil, fmt.Errorf("read the address of the database server: %w", hidden(err))
	}
	config.BeforeConnect, config.PrepareConn = WaitForRoom, store.PrepareConn
	// The driver opens one for each processor. On a large machine two pools would take all that the role may have.
	config.MaxConns = 8
	for _, change := range change {
		change(config)
	}
	return pgxpool.NewWithConfig(context.Background(), config)
}

// dsn returns the address of database, for a connection with the role that owns it.
func (s *server) dsn(database string) string { return dsnFor(s.address, database, s.as) }

func dsnFor(address, database, role string) string {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "postgres" && u.Scheme != "postgresql" { // The other form: key=value, the last one counts.
		address += " dbname='" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(database) + "'"
		if role != "" {
			address += " role='" + role + "'"
		}
		return address
	}
	q := u.Query()
	q.Del("database")
	q.Del("dbname")
	if role != "" {
		q.Set("role", role)
	}
	u.Path, u.RawPath, u.RawQuery = "/"+database, "", q.Encode()
	return u.String()
}

func random() string {
	var b [6]byte
	_, _ = rand.Read(b[:]) // It never fails: crypto/rand ends the process instead.
	return hex.EncodeToString(b[:])
}

func quoted(name string) string { return pgx.Identifier{name}.Sanitize() }

func codeOf(err error) string {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		return pg.Code
	}
	return ""
}

// hidden returns what may be told of an error to connect, whose text has the address of the server in it.
func hidden(err error) error {
	if code := codeOf(err); code != "" {
		return fmt.Errorf("SQLSTATE %s", code)
	}
	return fmt.Errorf("%T", err)
}
