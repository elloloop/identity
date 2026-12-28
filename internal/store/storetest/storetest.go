// Package storetest gives a test the real database, with every migration run, and a project of its own in it. No test
// waits for another: rows are held to their project, as they are when the service runs.
//
// A package that uses it runs its tests with Main:
//
//	func TestMain(m *testing.M) { storetest.Main(m, os.Getenv("GATEWAY_TEST_POSTGRES_DSN")) }
//
//	func TestGroupsAdd(t *testing.T) {
//		t.Parallel()
//		db, ctx := storetest.New(tb)
//		require.NoError(t, store.NewGroups(db).Add(ctx, group))
//	}
//
// A test skips where Main got no address of a server. The role it signs in with needs to be allowed to create databases. storetest imports store, so a test that uses both is in the package store_test.
package storetest

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// New returns the database the tests of this package share, and a context for a new project in it. What change does to
// the settings of the connections is for this test alone, which then has a pool of its own: a tracer such as Cut, or
// the most connections there may be.
//
// Work on every project of the database sees those of other tests too.
func New(tb testing.TB, change ...func(*pgxpool.Config)) (*store.DB, context.Context) {
	tb.Helper()
	s := serverOf(tb)
	db, err := s.pool()
	if err == nil && len(change) > 0 {
		db, err = s.changed(tb, change...)
	}
	if err != nil {
		tb.Fatalf("storetest: %v", err)
	}
	return db, Project(tb, db)
}

// Project adds a project to the database and returns a context for it. It has no settings: a test that needs some puts
// them there with identity.WithProject.
//
//nolint:contextcheck // The context is another project's: it comes from the test, never from the caller's.
func Project(tb testing.TB, db *store.DB) context.Context {
	tb.Helper()
	id := "project-" + random()
	ctx := identity.WithProject(tb.Context(), identity.Project{ID: id})
	_, err := db.Exec(ctx, `INSERT INTO projects (id, storage_scope_id, name, created_at_ms, updated_at_ms) VALUES ($1, $1, 'Acme', $2, $2)`,
		id, time.Now().UnixMilli())
	if err != nil {
		tb.Fatalf("storetest: add a project: %v", err)
	}
	return ctx
}

// At returns a database of this test's own that has the migrations up to version and none after it, and a function that
// takes it to another version, up or down. The function returns the error of a migration that stops.
func At(tb testing.TB, version uint) (*store.DB, func(version uint) error) {
	tb.Helper()
	s := serverOf(tb)
	database := s.own(tb, version)
	pool, err := s.connect(tb, database)
	if err != nil {
		tb.Fatalf("storetest: %v", err)
	}
	return store.New(pool), func(version uint) error {
		// The connections were told the types of the older tables.
		defer pool.Reset()
		return s.migrate(tb.Context(), database, version)
	}
}

// Newest returns the version of the newest migration, for a test that wants a database of its own with all of them.
func Newest(tb testing.TB) uint {
	tb.Helper()
	return serverOf(tb).migrations.newest()
}

// DSN returns the address of a database of this test's own that has every migration, for a test that starts a whole
// server. It may hold a password: it is not for a log.
func DSN(tb testing.TB) string {
	tb.Helper()
	return DSNAt(tb, Newest(tb))
}

// DSNAt is DSN for a database that has the migrations up to version and none after it.
func DSNAt(tb testing.TB, version uint) string {
	tb.Helper()
	s := serverOf(tb)
	return s.dsn(s.own(tb, version))
}

// Accounts adds n people to the project of ctx. The nth, from 1, has the id AccountID gives and the name "Person n".
//
// They have no address, phone or username: a test adds the identifiers it is about. In a database of a version before
// 100, which has these in users, nine in ten have an address and three in ten a phone number, all of them proved.
func Accounts(ctx context.Context, tb testing.TB, db *store.DB, n int) {
	tb.Helper()
	_, err := db.Exec(ctx, `
		INSERT INTO users (id, project_id, name, email, email_verified, email_verified_at_ms,
			phone_number, phone_verified, phone_verified_at_ms, created_at_ms, updated_at_ms)
		SELECT $3 || n, $1, 'Person ' || n,
			CASE WHEN mail THEN 'user' || n || '@example.com' ELSE '' END, mail, CASE WHEN mail THEN n ELSE 0 END,
			CASE WHEN phone THEN '+1' || 2000000000 + n ELSE '' END, phone, CASE WHEN phone THEN n ELSE 0 END, n, n
		FROM schema_migrations, generate_series(1, $2::bigint) AS n,
			LATERAL (SELECT version < 100 AND n % 10 <> 0 AS mail, version < 100 AND n % 10 < 3 AS phone) AS has`, identity.ProjectOf(ctx).ID, n, accountPrefix(ctx))
	if err != nil {
		tb.Fatalf("storetest: add accounts: %v", err)
	}
}

// AccountID is the id of the nth account that Accounts added to the project of ctx.
func AccountID(ctx context.Context, n int) string { return accountPrefix(ctx) + strconv.Itoa(n) }

// Address gives an account of the project of ctx an address it signs in with, its main one, added and proved at atMs. It
// returns the id of the identifier, on which a place in a company hangs. The database is of version 99 or later.
func Address(ctx context.Context, tb testing.TB, db *store.DB, userID, address string, atMs int64) string {
	tb.Helper()
	id := identity.NewID()
	_, err := db.Exec(ctx, `
		INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, is_main, state, added_at_ms, proved_at_ms)
		VALUES ($1, $2, $3, 'email', $4::text, $4, substring($4 from '[^@]*$'), true, 'active', $5, $5)`,
		id, identity.ProjectOf(ctx).ID, userID, address, atMs)
	if err != nil {
		tb.Fatalf("storetest: add an address: %v", err)
	}
	return id
}

// LiveSessions lists the live sessions of an account, the oldest first.
func LiveSessions(ctx context.Context, db *store.DB, userID string) ([]store.SessionRow, error) {
	rows, err := db.Query(ctx, `
		SELECT sid FROM sessions WHERE project_id = $1 AND user_id = $2 AND revoked_at_ms = 0
		ORDER BY created_at_ms, sid`, identity.ProjectOf(ctx).ID, userID)
	if err != nil {
		return nil, err
	}
	sids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	live := make([]store.SessionRow, 0, len(sids))
	for _, sid := range sids {
		row, err := store.NewSessions(db).Get(ctx, sid)
		if err != nil {
			return nil, err
		}
		live = append(live, *row)
	}
	return live, nil
}

// Visit returns the visit of a session at a company, or nil.
func Visit(ctx context.Context, db *store.DB, sid, tenantID string) (*identity.TenantVisit, error) {
	rows, err := db.Query(ctx, `
		SELECT project_id, sid, tenant_id, membership_id, entered_at_ms, last_used_at_ms, break_glass_at_ms, ended_at_ms
		FROM tenant_visits WHERE project_id = $1 AND sid = $2 AND tenant_id = $3`,
		identity.ProjectOf(ctx).ID, sid, tenantID)
	if err != nil {
		return nil, err
	}
	visit, err := pgx.CollectOneRow(rows, pgx.RowToAddrOfStructByName[identity.TenantVisit])
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return visit, err
}

func accountPrefix(ctx context.Context) string { return identity.ProjectOf(ctx).ID + "-account-" }

var theServer = sync.OnceValues(newServer)

func serverOf(tb testing.TB) *server {
	tb.Helper()
	if given == nil {
		tb.Fatal("storetest: the TestMain of this package has to call storetest.Main, which drops the databases of its tests")
	}
	if given.address == "" {
		tb.Skip("no database server: GATEWAY_TEST_POSTGRES_DSN is not set")
	}
	s, err := theServer()
	if err != nil {
		tb.Fatalf("storetest: %v", err)
	}
	return s
}
