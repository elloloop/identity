package older_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/golang-migrate/migrate/v4"
	"github.com/golang-migrate/migrate/v4/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/repo/postgres"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/emailaddr"
)

// The tests here and in the copy files beside this one are about one migration, 0100_copy_names_and_rules. Each is
// about one group of its statements: a function of the migration that fills one thing for one project, and is dropped at
// the end of it. The migration sets app.current_project_id for one project after the other, as every table here is under
// forced row security, and calls the groups in the order the files have them.
//
// Every test starts a database at the version before, writes rows as real ones are, migrates, and reads what is there.

const (
	copyBefore = 99
	copyDone   = 100
	copyFile   = "../repo/postgres/migrations/0100_copy_names_and_rules.up.sql"

	// copyLater is a time no test reaches.
	copyLater = int64(32503680000000)

	// The codes of what refuses a statement: the fence, a check of the migration, and a lock that was not to be had.
	copyFenced   = "55000"
	copyBadData  = "22000"
	copyTimedOut = "55P03"
)

// copyFilled are the tables the migration fills. All of them are empty before it.
var copyFilled = []string{
	"identifiers", "session_proofs", "credentials_under_tenant", "directory_people", "apps", "app_access", "tenant_rules", "sign_in_connections",
}

// copyRow is the columns of a row that matter to a test.
type copyRow map[string]any

// copySeed is one row of a table.
type copySeed struct {
	table string
	row   copyRow
}

// copyAsIs is an id that is no row of the test's project.
type copyAsIs string

// copyTables is what the rows of a table have where a test names nothing else. An empty id is a new one.
var copyTables = map[string]copyRow{
	"users":                {"email": "", "created_at_ms": 1, "updated_at_ms": 1},
	"user_recovery_emails": {"id": "", "verified_at_ms": 1},
	"oauth_identities":     {"id": "", "provider": "google", "provider_user_id": "at-google", "created_at_ms": 1},
	"phone_number_claims":  {"claimed_at_ms": 1},
	"passkeys":             {"id": "", "credential_id": "credential", "public_key": "key", "created_at_ms": 1},
	"totp_secrets":         {"id": "", "secret_encrypted": "sealed", "verified": true, "created_at_ms": 1},
	"recovery_codes":       {"id": "", "code_hash": "hash", "created_at_ms": 1},
	"tenants":              {"name": "Acme", "status": "claimed", "created_at_ms": 1, "updated_at_ms": 1},
	"tenant_memberships":   {"id": "", "source": "invited", "created_at_ms": 1, "updated_at_ms": 1},
	"domains":              {"id": "", "verification_method": "dns_txt", "status": "verified", "created_at_ms": 1, "updated_at_ms": 1},
	"login_policies":       {"id": "", "created_at_ms": 1, "updated_at_ms": 1},
	"sessions":             {"id": "", "created_at_ms": 1},
	"refresh_tokens":       {"id": "", "expires_at_ms": copyLater, "created_at_ms": 1},
	"audit_events":         {"id": "", "event_type": "user_invited", "occurred_at_ms": 1},
	"oidc_clients": {
		"name": "Wiki", "type": "public", "redirect_uris": "[]", "scopes": `["openid"]`, "require_pkce": true, "require_consent": false,
		"access_token_seconds": 300, "id_token_seconds": 300, "revision": 1, "created_at_ms": 1, "updated_at_ms": 1,
	},
	"oauth_clients": {
		"kind": "native_public", "registration_json": "{}", "revision": 1, "consent_revision": 1, "created_at_ms": 1, "updated_at_ms": 1,
	},
	"non_human_identity_authorizations": {"id": "", "data_json": "{}", "revision": 1, "expires_at_ms": copyLater},
	"non_human_identity_keys": {
		"name": "build", "algorithm": "eddsa", "public_key": []byte{1}, "created_at_ms": 1, "expires_at_ms": copyLater,
	},
	"non_human_identity_states":   {},
	"non_human_identity_sessions": {"key_id": "key", "created_at_ms": 1, "renewed_at_ms": 1},
}

// copyIDs are the columns that hold an id. Most ids are one row in the whole database, so a test gives a row a short
// name and it is kept with the project before it.
var copyIDs = []string{
	"id", "user_id", "tenant_id", "client_id", "target", "sid", "recovery_email_id", "created_by", "identity_id", "owner_user_id",
	"owner_tenant_id", "managed_by_tenant_id", "merged_into_user_id", "owner_id", "non_human_identity_id", "human_sid",
}

// copyWorld is a database of a test's own that has everything but the copy.
type copyWorld struct {
	db *store.DB
	to func(version uint) error
}

func newCopyWorld(t *testing.T) *copyWorld {
	t.Helper()
	return copyWorldAt(t, copyBefore)
}

func copyWorldAt(t *testing.T, version uint) *copyWorld {
	t.Helper()
	db, to := storetest.At(t, version)
	return &copyWorld{db: db, to: to}
}

// copyIn is ctx for work on one project.
func copyIn(ctx context.Context, projectID string) context.Context {
	return identity.WithProject(ctx, identity.Project{ID: projectID})
}

// project adds a project that lets everybody in, with rows in it, and returns a context for it.
func (w *copyWorld) project(t *testing.T, id string, seeds ...copySeed) context.Context {
	t.Helper()
	ctx := copyIn(t.Context(), id)
	_, err := w.db.Exec(ctx, `
		INSERT INTO projects (id, storage_scope_id, name, config_json, created_at_ms, updated_at_ms)
		VALUES ($1, $1, 'Acme', '{"access": {"mode": "open"}}', 1, 1)`, id)
	require.NoError(t, err)
	w.add(ctx, t, seeds...)
	return ctx
}

// add adds rows to the project of ctx, all of them in one transaction, as some are only right together.
func (w *copyWorld) add(ctx context.Context, t *testing.T, seeds ...copySeed) {
	t.Helper()
	require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
		for _, seed := range seeds {
			if err := w.insert(ctx, seed); err != nil {
				return fmt.Errorf("%s %v: %w", seed.table, seed.row, err)
			}
		}
		return nil
	}))
}

func (w *copyWorld) insert(ctx context.Context, seed copySeed) error {
	projectID := identity.ProjectOf(ctx).ID
	row := maps.Clone(copyTables[seed.table])
	maps.Copy(row, seed.row)
	row["project_id"] = projectID
	for _, column := range copyIDs {
		switch id := row[column].(type) {
		case string:
			if id != "" {
				row[column] = projectID + "-" + id
			}
		case copyAsIs:
			row[column] = string(id)
		}
	}
	if row["id"] == "" {
		row["id"] = identity.NewID()
	}
	if _, named := row["token_hash"]; !named && seed.table == "refresh_tokens" {
		row["token_hash"] = row["id"]
	}
	names := slices.Sorted(maps.Keys(row))
	places, args := make([]string, len(names)), make([]any, len(names))
	for i, name := range names {
		places[i], args[i] = "$"+strconv.Itoa(i+1), row[name]
	}
	_, err := w.db.Exec(ctx, "INSERT INTO "+seed.table+" ("+strings.Join(names, ", ")+") VALUES ("+strings.Join(places, ", ")+")", args...)
	return err
}

// copies runs the migration.
func (w *copyWorld) copies(t *testing.T) {
	t.Helper()
	require.NoError(t, w.to(copyDone))
}

// newest runs every migration there is. The server and its stores read the tables as the last one leaves them.
func (w *copyWorld) newest(t *testing.T) {
	t.Helper()
	require.NoError(t, postgres.Migrate(w.dsn(t)))
}

// lines is the one text column that query selects for the project of ctx, which is $1. Every id of a row is the short
// name a test gave it.
func (w *copyWorld) lines(ctx context.Context, t *testing.T, query string, args ...any) []string {
	t.Helper()
	projectID := identity.ProjectOf(ctx).ID
	rows, err := w.db.Query(ctx, query, append([]any{projectID}, args...)...)
	require.NoError(t, err)
	found, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	for i, line := range found {
		found[i] = strings.ReplaceAll(line, projectID+"-", "")
	}
	return found
}

// count is the one number that query selects for the project of ctx, which is $1.
func (w *copyWorld) count(ctx context.Context, t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	require.NoError(t, w.db.QueryRow(ctx, query, append([]any{identity.ProjectOf(ctx).ID}, args...)...).Scan(&n))
	return n
}

// nothingCopied holds the project of ctx to what the version before the copy has: no row in any table it fills.
func (w *copyWorld) nothingCopied(ctx context.Context, t *testing.T) {
	t.Helper()
	for _, table := range copyFilled {
		assert.Zero(t, w.count(ctx, t, "SELECT count(*) FROM "+table+" WHERE project_id = $1"), table)
	}
	assert.Zero(t, w.count(ctx, t, `SELECT count(*) FROM tenant_memberships WHERE project_id = $1 AND identifier_id <> ''`))
	assert.Zero(t, w.count(ctx, t, `SELECT count(*) FROM non_human_identity_keys WHERE project_id = $1 AND (first_added_by <> '' OR first_added_at_ms <> 0)`))
}

// dsn is the address of the database, for a connection or a server of the test's own. It may hold a password: it is not
// for a log.
func (w *copyWorld) dsn(t *testing.T) string {
	t.Helper()
	var name, role string
	require.NoError(t, w.db.QueryRow(copyIn(t.Context(), "none"), `SELECT current_database()::text, current_user::text`).Scan(&name, &role))
	address := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "postgres" && u.Scheme != "postgresql" { // The other form: key=value, the last one counts.
		return address + " dbname='" + name + "' role='" + role + "'"
	}
	q := u.Query()
	q.Del("database")
	q.Del("dbname")
	q.Set("role", role)
	u.Path, u.RawPath, u.RawQuery = "/"+name, "", q.Encode()
	return u.String()
}

// conn is a connection of the test's own that is held to the project of ctx, for what a pool hides.
func (w *copyWorld) conn(ctx context.Context, t *testing.T, change ...func(*pgx.ConnConfig)) *pgx.Conn {
	t.Helper()
	settings, err := pgx.ParseConfig(w.dsn(t))
	require.NoError(t, err)
	for _, by := range change {
		by(settings)
	}
	conn, err := pgx.ConnectConfig(ctx, settings)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close(context.WithoutCancel(ctx)) })
	_, err = conn.Exec(ctx, `SELECT set_config('app.current_project_id', $1, false)`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return conn
}

// copyText is the migration as it is run.
func copyText(t *testing.T) string {
	t.Helper()
	text, err := os.ReadFile(copyFile)
	require.NoError(t, err)
	return string(text)
}

// copyCode is the code of the database's refusal in err, or "".
func copyCode(err error) string {
	var refused *pgconn.PgError
	if errors.As(err, &refused) {
		return refused.Code
	}
	return ""
}

// copyStopped is what stopped the migration. The error around it holds the whole file, so a test that looked for a text
// there would always find it.
func copyStopped(t *testing.T, err error) *pgconn.PgError {
	t.Helper()
	var stopped database.Error
	require.ErrorAs(t, err, &stopped)
	var refused *pgconn.PgError
	require.ErrorAs(t, stopped.OrigErr, &refused)
	return refused
}

// copyCase is a project of its own with some rows, and what is there after the copy.
type copyCase struct {
	name  string
	seeds []copySeed
	want  []string
}

// copyCases copies the projects of all cases at once, and holds what read finds in each to what the case wants.
func copyCases(t *testing.T, cases []copyCase, read func(ctx context.Context, t *testing.T, w *copyWorld) []string) {
	t.Helper()
	w := newCopyWorld(t)
	of := make([]context.Context, len(cases))
	for i, c := range cases {
		of[i] = w.project(t, "shop"+strconv.Itoa(i), c.seeds...)
	}
	w.copies(t)
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.ElementsMatch(t, c.want, read(of[i], t, w))
		})
	}
}

// copyWaits returns once the connection with this process waits for a lock. What the connection does must not end before.
func copyWaits(ctx context.Context, t *testing.T, looks *pgx.Conn, process uint32, ended <-chan error) {
	t.Helper()
	for waits := false; !waits; {
		select {
		case err := <-ended:
			require.FailNow(t, "it did not wait", "%v", err)
		default:
		}
		require.NoError(t, looks.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE pid = $1 AND NOT granted)`, process).Scan(&waits))
	}
}

// TestCopyWaitsForNobodyLong holds the head of the migration to what it may lock, and for how long it may wait for it.
func TestCopyWaitsForNobodyLong(t *testing.T) {
	t.Parallel()
	alice := copySeed{"users", copyRow{"id": "alice", "email": "alice@acme.example", "email_verified": true, "email_verified_at_ms": 5}}
	t.Run("who reads goes on, and who writes meets the fence", func(t *testing.T) {
		t.Parallel()
		w := newCopyWorld(t)
		ctx := w.project(t, "shop", alice)
		reads, writes, runs := w.conn(ctx, t), w.conn(ctx, t), w.conn(ctx, t)
		// It is run to its end and not committed, so every lock it takes anywhere is held.
		copying, err := runs.Begin(ctx)
		require.NoError(t, err)
		_, err = copying.Exec(ctx, copyText(t))
		require.NoError(t, err)

		_, err = reads.Exec(ctx, `SET lock_timeout = '5s'`)
		require.NoError(t, err)
		rows, err := reads.Query(ctx, `
			SELECT relname::text FROM pg_class
			WHERE relnamespace = 'public'::regnamespace AND relkind = 'r' AND relname::text <> ALL ($1) ORDER BY relname`, copyFilled)
		require.NoError(t, err)
		tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
		require.NoError(t, err)
		require.Greater(t, len(tables), 50)
		for _, table := range tables {
			_, err := reads.Exec(ctx, "SELECT count(*) FROM "+pgx.Identifier{table}.Sanitize())
			assert.NoError(t, err, table)
		}

		met, waiter := make(chan error, 1), writes.PgConn().PID()
		go func() {
			_, err := writes.Exec(ctx, `UPDATE users SET email = 'bob@acme.example' WHERE id = 'shop-alice'`)
			met <- err
		}()
		copyWaits(ctx, t, reads, waiter, met)
		require.NoError(t, copying.Commit(ctx))
		assert.Equal(t, copyFenced, copyCode(<-met))
		assert.Equal(t, []string{"alice email alice@acme.example active main proved 5"}, copyNamesOf(ctx, t, w))
	})

	t.Run("who began to write before it ends before it, in whatever order they write", func(t *testing.T) {
		t.Parallel()
		w := newCopyWorld(t)
		ctx := w.project(t, "shop", alice)
		writes, runs, looks := w.conn(ctx, t), w.conn(ctx, t), w.conn(ctx, t)
		change, err := writes.Begin(ctx)
		require.NoError(t, err)
		// First one of the tables that the migration takes last, then a row that is held before it is changed.
		_, err = change.Exec(ctx, `INSERT INTO sessions (id, project_id, sid, user_id, created_at_ms) VALUES ('laptop', 'shop', 'laptop', 'shop-alice', 9)`)
		require.NoError(t, err)
		_, err = change.Exec(ctx, `SELECT id FROM users WHERE id = 'shop-alice' FOR UPDATE`)
		require.NoError(t, err)

		text, ended := copyText(t), make(chan error, 1)
		copier := runs.PgConn().PID()
		go func() {
			_, err := runs.Exec(ctx, text)
			ended <- err
		}()
		copyWaits(ctx, t, looks, copier, ended)
		_, err = change.Exec(ctx, `UPDATE users SET email = 'alice@example.com', email_verified_at_ms = 9 WHERE id = 'shop-alice'`)
		require.NoError(t, err, "the database ends neither of the two for the other")
		require.NoError(t, change.Commit(ctx))
		require.NoError(t, <-ended)
		assert.Equal(t, []string{"alice email alice@example.com active main proved 9"}, copyNamesOf(ctx, t, w))
	})

	t.Run("a lock it does not get in time ends it with nothing changed", func(t *testing.T) {
		t.Parallel()
		w := newCopyWorld(t)
		ctx := w.project(t, "shop", alice)
		holds, err := w.conn(ctx, t).Begin(ctx)
		require.NoError(t, err)
		_, err = holds.Exec(ctx, `UPDATE users SET name = 'Alice' WHERE id = 'shop-alice'`)
		require.NoError(t, err)
		assert.Equal(t, copyTimedOut, copyStopped(t, w.to(copyDone)).Code)
		w.nothingCopied(ctx, t)

		var dirty migrate.ErrDirty
		require.ErrorAs(t, w.to(copyDone), &dirty, "the version is left dirty, and nothing runs until somebody looked")
		assert.Equal(t, copyDone, dirty.Version)
		require.NoError(t, holds.Rollback(ctx))
		was, err := postgres.ForceMigrationVersion(w.dsn(t), copyBefore, false)
		require.NoError(t, err)
		assert.Equal(t, copyDone, was.Version)
		assert.True(t, was.Dirty)
		w.copies(t)
		assert.Equal(t, []string{"alice email alice@acme.example active main proved 5"}, copyNamesOf(ctx, t, w))
	})
}

// TestCopyAddressForm holds identity_older_address, the form of an address in SQL, to the one sign-in compares.
func TestCopyAddressForm(t *testing.T) {
	t.Parallel()
	typed := []string{
		"alice@example.com", "  Alice@Example.COM ", "alice+news@example.com", "alice+a+b@example.com", "first.last@example.com",
		"first.last@gmail.com", "First.Last+tag@GMail.com", "f.i.r.s.t@googlemail.com", "first.last@gmail.com.", `"a@b"@example.com`,
		"+x@corp.example", "no-at-sign", "", "\talice@example.com\r\n", "alice@", "@example.com", "alice@.", "a+x@b@example.com", "...@gmail.com",
	}
	random := rand.New(rand.NewPCG(1, 2))
	some := func(from string, n int) string {
		var text strings.Builder
		for range n {
			text.WriteByte(from[random.IntN(len(from))])
		}
		return text.String()
	}
	domains := []string{"example.com", "GMail.com", "gmail.com.", "googlemail.com", "Googlemail.Com.", "ACME.example", "gmail.com.example"}
	for range 10_000 {
		domain := domains[random.IntN(len(domains))]
		if random.IntN(3) == 0 {
			domain = some("abcXYZ019", 1+random.IntN(8)) + "." + some("abcXYZ", 2+random.IntN(3))
		}
		at := "@"
		if random.IntN(50) == 0 {
			at = some("@", 2*random.IntN(2)) // None, or one too many.
		}
		space := some(" \t", random.IntN(2))
		typed = append(typed, space+some("abcdeABCDE0123.+-_'", random.IntN(12))+at+domain+space)
	}
	want := make([]*string, len(typed))
	for i, address := range typed {
		form := emailaddr.Canonicalize(address)
		name, domain, _ := strings.Cut(form, "@")
		if strings.Count(address, "@") == 1 && name != "" && domain != "" {
			want[i] = &form
		}
	}

	file := copyText(t)
	from := strings.Index(file, "CREATE FUNCTION identity_older_address(")
	require.Positive(t, from)
	length := strings.Index(file[from:], "END; $$;")
	require.Positive(t, length)
	db, ctx := storetest.New(t)
	undone := errors.New("the function is for this test alone")
	var got []*string
	require.ErrorIs(t, db.InTx(ctx, func(ctx context.Context) error {
		if _, err := db.Exec(ctx, file[from:from+length]+"END; $$;"); err != nil {
			return err
		}
		rows, err := db.Query(ctx, `SELECT identity_older_address(t.typed) FROM unnest($1::text[]) WITH ORDINALITY AS t (typed, nth) ORDER BY t.nth`, typed)
		if err != nil {
			return err
		}
		if got, err = pgx.CollectRows(rows, pgx.RowTo[*string]); err != nil {
			return err
		}
		return undone
	}), undone)
	require.Len(t, got, len(want))
	read := func(form *string) string {
		if form == nil {
			return "no address"
		}
		return *form
	}
	refused := 0
	for i, address := range typed {
		require.Equal(t, read(want[i]), read(got[i]), "%q", address)
		if want[i] == nil {
			refused++
		}
	}
	assert.Greater(t, refused, 100)
	assert.Less(t, refused, len(typed)/2)
}

// TestCopyStopsAtAnAddressItCannotRead stops the migration before it writes anything when an address has no form it can
// make.
func TestCopyStopsAtAnAddressItCannotRead(t *testing.T) {
	t.Parallel()
	const first = "nothing was copied, as this has to be put right first:"
	says := func(project string, n int) string {
		return "\nproject " + project + ": " + strconv.Itoa(n) + " addresses that cannot be read. identity migrate check lists their accounts."
	}
	account := func(id, address string) copySeed { return copySeed{"users", copyRow{"id": id, "email": address}} }
	good := account("alice", "alice@acme.example")
	for _, c := range []struct {
		name  string
		seeds map[string][]copySeed
		want  string // "" goes on
	}{
		{"an umlaut in a domain", map[string][]copySeed{"shop": {good, account("bob", "bob@büro.example")}}, first + says("shop", 1)},
		{"two at signs", map[string][]copySeed{"shop": {good, account("bob", "bob@acme@beta.example")}}, first + says("shop", 1)},
		{"no name", map[string][]copySeed{"shop": {good, account("bob", "+news@acme.example")}}, first + says("shop", 1)},
		{"no domain", map[string][]copySeed{"shop": {good, account("bob", "bob@")}}, first + says("shop", 1)},
		{"a space inside", map[string][]copySeed{"shop": {good, account("bob", "b ob@acme.example")}}, first + says("shop", 1)},
		{"each of the three places an address is in", map[string][]copySeed{"shop": {
			good, account("bob", "bob@büro.example"),
			{"users", copyRow{"id": "carol", "recovery_email": "carol@büro.example"}},
			{"user_recovery_emails", copyRow{"user_id": "alice", "email": "alice"}},
		}}, first + says("shop", 3)},
		{"two projects, and one of them is clean", map[string][]copySeed{
			"clean": {good}, "shop": {good, account("bob", "bob@büro.example"), account("carol", "carol")},
		}, first + says("shop", 2)},
		{"two projects, and neither is", map[string][]copySeed{
			"other": {account("bob", "bob")}, "shop": {account("bob", "bob@büro.example")},
		}, first + says("other", 1) + says("shop", 1)},
		{"on accounts that get no names", map[string][]copySeed{"shop": {
			good,
			{"users", copyRow{"id": "bob", "email": "bob@büro.example", "recovery_email": "bob", "status": "deactivated"}},
			{"user_recovery_emails", copyRow{"user_id": "bob", "email": "bob@büro2.example"}},
			{"users", copyRow{"id": "carol", "email": "carol@büro.example", "merged_into_user_id": "alice"}},
		}}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newCopyWorld(t)
			for id, seeds := range c.seeds {
				w.project(t, id, seeds...)
			}
			if c.want == "" {
				w.copies(t)
				assert.Equal(t, []string{"alice email alice@acme.example unproved main"}, copyNamesOf(copyIn(t.Context(), "shop"), t, w))
				return
			}
			stopped := copyStopped(t, w.to(copyDone))
			assert.Equal(t, c.want, stopped.Message, "it has the counts, and no address")
			assert.Equal(t, copyBadData, stopped.Code)
			assert.Empty(t, stopped.Detail)
			for id := range c.seeds {
				w.nothingCopied(copyIn(t.Context(), id), t)
			}
		})
	}
}
