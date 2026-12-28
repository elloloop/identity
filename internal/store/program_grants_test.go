package store_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const (
	programNow   = int64(1_800_000_000_000)
	programMail  = "https://mail.example.com"
	programFiles = "https://files.example.com"
)

// programID makes an id of a name. The ids of grants and requests are unique in the whole database, so the project is in
// it, and those of one project are in the order of their names.
func programID(ctx context.Context, name string) string {
	return identity.ProjectOf(ctx).ID + "/" + name
}

// programDigest is the digest of a code or a token of this project.
func programDigest(ctx context.Context, name string) []byte {
	sum := sha256.Sum256([]byte(programID(ctx, name)))
	return sum[:]
}

// programRows returns the rows a project has in a table, each as text.
func programRows(ctx context.Context, t *testing.T, db *store.DB, table string) []string {
	t.Helper()
	rows, err := store.All[string](ctx, db, `SELECT r::text FROM `+table+` AS r WHERE r.project_id = $1 ORDER BY 1`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return rows
}

// programLeft returns the names of the grants or the requests that a project has.
func programLeft(ctx context.Context, t *testing.T, db *store.DB, table string) []string {
	t.Helper()
	names, err := store.All[string](ctx, db, `SELECT id FROM `+table+` WHERE project_id = $1 ORDER BY id`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	for i, id := range names {
		names[i] = strings.TrimPrefix(id, programID(ctx, ""))
	}
	return names
}

// programGrantAdd writes a grant and returns it: the nth account let the program "agent" read its mail in its own space.
func programGrantAdd(ctx context.Context, t *testing.T, db *store.DB, name string, n int, change ...func(*identity.ProgramGrant)) identity.ProgramGrant {
	t.Helper()
	row := identity.ProgramGrant{
		ID: programID(ctx, name), ProjectID: identity.ProjectOf(ctx).ID, UserID: storetest.AccountID(ctx, n), ClientID: "agent",
		Resource: programMail, Scopes: []string{"read"}, Proofs: json.RawMessage(`[]`), MadeAtMs: programNow,
	}
	for _, change := range change {
		change(&row)
	}
	require.NoError(t, store.NewProgramGrants(db).Insert(ctx, row), name)
	return row
}

// programEnded is a grant that the person ended.
func programEnded(atMs int64) func(*identity.ProgramGrant) {
	return func(g *identity.ProgramGrant) { g.EndedAtMs, g.EndedWhy, g.EndedBy = atMs, "ended_by_person", g.UserID }
}

// programGrantsAdd writes four live grants and one that ended, and returns them by their names. The first two are the
// first account's. The third is the second account's and acts as the first.
func programGrantsAdd(ctx context.Context, t *testing.T, db *store.DB) map[string]identity.ProgramGrant {
	t.Helper()
	storetest.Accounts(ctx, t, db, 2)
	return map[string]identity.ProgramGrant{
		"a": programGrantAdd(ctx, t, db, "a", 1),
		"b": programGrantAdd(ctx, t, db, "b", 1, func(g *identity.ProgramGrant) {
			g.TenantID, g.ClientID, g.Resource = "acme", "tool", programFiles
		}),
		"c": programGrantAdd(ctx, t, db, "c", 2, func(g *identity.ProgramGrant) {
			g.TenantID, g.ActsAsUserID, g.Resource = "acme", storetest.AccountID(ctx, 1), programFiles
		}),
		"d": programGrantAdd(ctx, t, db, "d", 1, programEnded(programNow+1)),
		"e": programGrantAdd(ctx, t, db, "e", 2, func(g *identity.ProgramGrant) { g.TenantID = "beta" }),
	}
}

// programNamed are the ways to name some of the grants that programGrantsAdd writes, and the live ones each names.
var programNamed = []struct {
	name string
	of   func(ctx context.Context) store.ProgramGrantsOf
	live []string
}{
	{"by its id", func(ctx context.Context) store.ProgramGrantsOf { return store.ProgramGrantsOf{ID: programID(ctx, "a")} }, []string{"a"}},
	{"by a company", func(context.Context) store.ProgramGrantsOf { return store.ProgramGrantsOf{TenantID: "acme"} }, []string{"b", "c"}},
	{
		"by an account, whose own they are or as which one acts",
		func(ctx context.Context) store.ProgramGrantsOf {
			return store.ProgramGrantsOf{UserID: storetest.AccountID(ctx, 1)}
		},
		[]string{"a", "b", "c"},
	},
	{"by a program", func(context.Context) store.ProgramGrantsOf { return store.ProgramGrantsOf{ClientID: "agent"} }, []string{"a", "c", "e"}},
	{"by a service", func(context.Context) store.ProgramGrantsOf { return store.ProgramGrantsOf{Resource: programFiles} }, []string{"b", "c"}},
	{
		"by several at once",
		func(ctx context.Context) store.ProgramGrantsOf {
			return store.ProgramGrantsOf{TenantID: "acme", UserID: storetest.AccountID(ctx, 1), ClientID: "agent"}
		},
		[]string{"c"},
	},
	{"one that ended", func(ctx context.Context) store.ProgramGrantsOf { return store.ProgramGrantsOf{ID: programID(ctx, "d")} }, []string{}},
	{"one that there is none of", func(context.Context) store.ProgramGrantsOf { return store.ProgramGrantsOf{ClientID: "nobody"} }, []string{}},
}

// programGrantNames are the names of grants, in their order.
func programGrantNames(rows []identity.ProgramGrant) []string {
	names := make([]string, 0, len(rows))
	for _, row := range rows {
		names = append(names, strings.TrimPrefix(row.ID, row.ProjectID+"/"))
	}
	return names
}

func programGrantRead(ctx context.Context, t *testing.T, db *store.DB, name string) *identity.ProgramGrant {
	t.Helper()
	row, err := store.NewProgramGrants(db).Get(ctx, programID(ctx, name))
	require.NoError(t, err)
	return row
}

// programStatements keeps the statements a test runs on the tables of programs, so that it can ask for their plans.
type programStatements struct {
	mu   sync.Mutex
	seen []pgx.TraceQueryStartData
}

func (s *programStatements) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, "program_") && !strings.HasPrefix(data.SQL, "EXPLAIN") {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.seen = append(s.seen, data)
	}
	return ctx
}

func (*programStatements) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (s *programStatements) of(c *pgxpool.Config) { c.ConnConfig.Tracer = s }

// take returns the statements that were run since it was last called.
func (s *programStatements) take() []pgx.TraceQueryStartData {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := s.seen
	s.seen = nil
	return seen
}

// plans returns each of the statements that take returns, with its plan after it.
func (s *programStatements) plans(ctx context.Context, t *testing.T, db *store.DB) []string {
	t.Helper()
	seen := s.take()
	plans := make([]string, 0, len(seen))
	for _, data := range seen {
		lines, err := store.All[string](ctx, db, "EXPLAIN "+data.SQL, data.Args...)
		require.NoError(t, err, data.SQL)
		plans = append(plans, data.SQL+"\n"+strings.Join(lines, "\n"))
	}
	return plans
}

func TestProgramGrantsOfNamed(t *testing.T) {
	t.Parallel()
	const person = " AND (user_id = $%d OR acts_as_user_id <> '' AND acts_as_user_id = $%d)"
	for _, tc := range []struct {
		name  string
		of    store.ProgramGrantsOf
		args  []any
		where string
		added []any
	}{
		{"an id", store.ProgramGrantsOf{ID: "one"}, []any{"project"}, " AND id = $2", []any{"one"}},
		{"a company", store.ProgramGrantsOf{TenantID: "acme"}, []any{"project"}, " AND tenant_id <> '' AND tenant_id = $2", []any{"acme"}},
		{"a person", store.ProgramGrantsOf{UserID: "alice"}, []any{"project"}, strings.ReplaceAll(person, "%d", "2"), []any{"alice"}},
		{"a program", store.ProgramGrantsOf{ClientID: "agent"}, []any{"project"}, " AND client_id = $2", []any{"agent"}},
		{"a service", store.ProgramGrantsOf{Resource: programMail}, []any{"project"}, " AND resource = $2", []any{programMail}},
		{"nothing before it", store.ProgramGrantsOf{ID: "one"}, nil, " AND id = $1", []any{"one"}},
		{
			"all at once, after four",
			store.ProgramGrantsOf{ID: "one", TenantID: "acme", UserID: "alice", ClientID: "agent", Resource: programMail},
			[]any{"project", "why", "by", int64(9)},
			" AND id = $5 AND tenant_id <> '' AND tenant_id = $6" + strings.ReplaceAll(person, "%d", "7") + " AND client_id = $8 AND resource = $9",
			[]any{"one", "acme", "alice", "agent", programMail},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			where, args, err := store.GrantsNamed(tc.of, tc.args...)
			require.NoError(t, err)
			assert.Equal(t, tc.where, where)
			assert.Equal(t, slices.Concat(tc.args, tc.added), args)
		})
	}
	where, args, err := store.GrantsNamed(store.ProgramGrantsOf{}, "project")
	require.ErrorIs(t, err, store.ErrNoGrantNamed)
	assert.Empty(t, where)
	assert.Empty(t, args)
}

func TestProgramGrantsGet(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 1)
	live := programGrantAdd(ctx, t, db, "live", 1)
	ended := programGrantAdd(ctx, t, db, "ended", 1, func(g *identity.ProgramGrant) {
		g.TenantID, g.ActsAsUserID, g.ClientID, g.Name = "acme", "helper", "", "Reports"
		g.Scopes, g.ByCode, g.Proofs = []string{"write", "read"}, true, json.RawMessage(`[{"way": "password", "proved_at_ms": 5}]`)
		g.MadeFrom, g.ClientRequestID, g.LastUsedAtMs, g.EndsAtMs = "203.0.113.7", "request", programNow+1, programNow+2
		g.EndedAtMs, g.EndedWhy, g.EndedBy = programNow+3, "unused", "sweep"
	})
	grants := store.NewProgramGrants(db)

	for _, want := range []identity.ProgramGrant{live, ended} {
		got, err := grants.Get(ctx, want.ID)
		require.NoError(t, err)
		assert.Equal(t, &want, got, "every column is read back")

		got, err = grants.Get(other, want.ID)
		require.NoError(t, err)
		assert.Nil(t, got, "another project's")
	}
	got, err := grants.Get(ctx, programID(ctx, "none"))
	require.NoError(t, err)
	assert.Nil(t, got)
}

func TestProgramGrantsOfRequest(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 2)
	asked := func(id string) func(*identity.ProgramGrant) {
		return func(g *identity.ProgramGrant) { g.ClientRequestID = id }
	}
	programGrantAdd(ctx, t, db, "alice", 1, asked("one"))
	programGrantAdd(ctx, t, db, "bob", 2, asked("one"))
	programGrantAdd(ctx, t, db, "over", 1, asked("two"), programEnded(programNow+1))
	programGrantAdd(ctx, t, db, "plain", 1)
	grants, alice, bob := store.NewProgramGrants(db), storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)

	for _, tc := range []struct {
		name, userID, id, want string
	}{
		{"hers", alice, "one", "alice"},
		{"somebody else with the same id", bob, "one", "bob"},
		{"one that ended", alice, "two", "over"},
		{"another's id", bob, "two", ""},
		{"an empty id finds no grant that has none", alice, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := grants.OfRequest(ctx, tc.userID, tc.id)
			require.NoError(t, err)
			if tc.want == "" {
				assert.Nil(t, got)
				return
			}
			assert.Equal(t, programGrantRead(ctx, t, db, tc.want), got)
		})
	}
	got, err := grants.OfRequest(other, alice, "one")
	require.NoError(t, err)
	assert.Nil(t, got, "another project")

	twice := programGrantRead(ctx, t, db, "plain")
	twice.ID, twice.ClientRequestID = programID(ctx, "twice"), "one"
	usersRefused(t, grants.Insert(ctx, *twice), "program_grants_one_request")
}

func TestProgramGrantsLock(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	other := storetest.Project(t, db)
	programGrantsAdd(ctx, t, db)
	grants := store.NewProgramGrants(db)
	lock := func(ctx context.Context, t *testing.T, of store.ProgramGrantsOf) (names []string) {
		t.Helper()
		require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
			rows, err := grants.Lock(ctx, of)
			names = programGrantNames(rows)
			return err
		}))
		return names
	}
	for _, tc := range programNamed {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.live, lock(ctx, t, tc.of(ctx)))
			assert.Empty(t, lock(other, t, tc.of(ctx)), "another project's")
		})
	}

	_, err := grants.Lock(ctx, store.ProgramGrantsOf{ClientID: "agent"})
	require.ErrorIs(t, err, store.ErrNoTransaction)
	err = db.InTx(ctx, func(ctx context.Context) error {
		_, err := grants.Lock(ctx, store.ProgramGrantsOf{})
		return err
	})
	require.ErrorIs(t, err, store.ErrNoGrantNamed)

	var found []string
	sessionTurns(ctx, t, db, func(ctx context.Context) error {
		if _, err := grants.Lock(ctx, store.ProgramGrantsOf{UserID: storetest.AccountID(ctx, 1)}); err != nil {
			return err
		}
		_, err := grants.End(ctx, store.ProgramGrantsOf{ID: programID(ctx, "b")}, "unused", "sweep", programNow+5)
		return err
	}, func(ctx context.Context) error {
		rows, err := grants.Lock(ctx, store.ProgramGrantsOf{TenantID: "acme"})
		found = programGrantNames(rows)
		return err
	})
	assert.Equal(t, []string{"c"}, found, "the second waits, and one that ended meanwhile is none of them")
}

func TestProgramGrantsEnd(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t, sessionConns)
	grants := store.NewProgramGrants(db)

	for _, tc := range programNamed {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, other := storetest.Project(t, db), storetest.Project(t, db)
			rows := programGrantsAdd(ctx, t, db)
			programGrantsAdd(other, t, db)
			theirs := programRows(other, t, db, "program_grants")

			want := make([]identity.ProgramGrant, 0, len(tc.live))
			for _, name := range tc.live {
				row := rows[name]
				row.EndedAtMs, row.EndedWhy, row.EndedBy = programNow+5, "program_refused", "staff"
				rows[name] = row
				want = append(want, row)
			}
			ended, err := grants.End(ctx, tc.of(ctx), "program_refused", "staff", programNow+5)
			require.NoError(t, err)
			assert.Equal(t, want, ended, "those it ended, in the order of their ids")
			for name, row := range rows {
				assert.Equal(t, &row, programGrantRead(ctx, t, db, name), "%s: one that ended before keeps its own reason, and the others go on", name)
			}

			again, err := grants.End(ctx, tc.of(ctx), "unused", "sweep", programNow+9)
			require.NoError(t, err)
			assert.Empty(t, again)
			assert.Equal(t, theirs, programRows(other, t, db, "program_grants"))
		})
	}

	t.Run("none named ends nothing", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		programGrantsAdd(ctx, t, db)
		before := programRows(ctx, t, db, "program_grants")
		ended, err := grants.End(ctx, store.ProgramGrantsOf{}, "unused", "sweep", programNow+5)
		require.ErrorIs(t, err, store.ErrNoGrantNamed)
		assert.Empty(t, ended)
		assert.Equal(t, before, programRows(ctx, t, db, "program_grants"))
	})

	t.Run("two at the same moment", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		storetest.Accounts(ctx, t, db, 1)
		all := strings.Split("abcdefghijklmnopqrst", "")
		for _, name := range all {
			programGrantAdd(ctx, t, db, name, 1)
		}
		ended := make([][]identity.ProgramGrant, 2)
		end := func(i int, of store.ProgramGrantsOf, why string) func(ctx context.Context) error {
			return func(ctx context.Context) (err error) {
				ended[i], err = grants.End(ctx, of, why, "somebody", programNow+5)
				return err
			}
		}
		sessionAtOnce(ctx, t, db,
			end(0, store.ProgramGrantsOf{UserID: storetest.AccountID(ctx, 1)}, "signed_out"),
			end(1, store.ProgramGrantsOf{ClientID: "agent"}, "program_refused"))
		both := slices.Concat(ended[0], ended[1])
		names := programGrantNames(both)
		slices.Sort(names)
		assert.Equal(t, all, names, "each is ended once")
		for _, row := range both {
			assert.Equal(t, &row, programGrantRead(ctx, t, db, strings.TrimPrefix(row.ID, row.ProjectID+"/")))
		}
	})
}

func TestProgramGrantsProvedWith(t *testing.T) {
	t.Parallel()
	var statements programStatements
	db, ctx := storetest.New(t, sessionConns, statements.of)
	other := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 2)
	proved := func(proofs string) func(*identity.ProgramGrant) {
		return func(g *identity.ProgramGrant) { g.Proofs = json.RawMessage(proofs) }
	}
	programGrantAdd(ctx, t, db, "a", 1, proved(
		`[{"way": "email_link", "identifier_id": "mail"}, {"way": "passkey", "source": "device", "credential_id": "key"}]`))
	programGrantAdd(ctx, t, db, "b", 2, proved(`[{"way": "passkey", "credential_id": "other key"}]`))
	programGrantAdd(ctx, t, db, "c", 1, proved(`[{"way": "email_link", "identifier_id": "mail"}]`), programEnded(programNow+1))
	programGrantAdd(ctx, t, db, "d", 1, proved(`[{"way": "mail", "source": "key"}]`))
	programGrantAdd(ctx, t, db, "e", 1)
	grants := store.NewProgramGrants(db)
	with := func(ctx context.Context, t *testing.T, ids ...string) (names []string) {
		t.Helper()
		require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
			rows, err := grants.ProvedWith(ctx, ids)
			names = programGrantNames(rows)
			return err
		}))
		return names
	}
	for _, tc := range []struct {
		name string
		ids  []string
		want []string
	}{
		{"by an identifier, and not in one that ended or in another field", []string{"mail"}, []string{"a"}},
		{"by a credential", []string{"other key"}, []string{"b"}},
		{"two of one grant give it once", []string{"key", "mail"}, []string{"a"}},
		{"those of two people", []string{"other key", "key"}, []string{"a", "b"}},
		{"a part of an id", []string{"mai", ""}, []string{}},
		{"an id with a quote in it", []string{`mail"}]`}, []string{}},
		{"none", nil, []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, with(ctx, t, tc.ids...))
			assert.Empty(t, with(other, t, tc.ids...), "another project's")
		})
	}

	for _, ids := range [][]string{{"mail"}, nil} {
		_, err := grants.ProvedWith(ctx, ids)
		require.ErrorIs(t, err, store.ErrNoTransaction)
	}

	sessionTurns(ctx, t, db, func(ctx context.Context) error {
		_, err := grants.ProvedWith(ctx, []string{"other key"})
		return err
	}, func(ctx context.Context) error {
		_, err := grants.End(ctx, store.ProgramGrantsOf{UserID: storetest.AccountID(ctx, 2)}, "signed_out", "", programNow+5)
		return err
	})

	require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
		// A table with a few rows is read whole whatever its indexes, unless the database is asked not to.
		if _, err := db.Exec(ctx, `SET LOCAL enable_seqscan = off`); err != nil {
			return err
		}
		statements.take()
		if _, err := grants.ProvedWith(ctx, []string{"mail"}); err != nil {
			return err
		}
		plans := statements.plans(ctx, t, db)
		require.Len(t, plans, 1)
		assert.Contains(t, plans[0], "program_grants_", "it reads the live grants of this project, and no others")
		assert.NotContains(t, plans[0], "Seq Scan")
		return nil
	}))
}

func TestProgramGrantsSetProofs(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 1)
	proofs := json.RawMessage(`[{"way": "password"}, {"way": "passkey"}]`)
	proved := func(g *identity.ProgramGrant) { g.Proofs = proofs }
	want := programGrantAdd(ctx, t, db, "live", 1, proved)
	ended := programGrantAdd(ctx, t, db, "ended", 1, proved, programEnded(programNow+1))
	grants := store.NewProgramGrants(db)

	for _, left := range []string{`[{"way": "passkey"}]`, `[]`} {
		require.NoError(t, grants.SetProofs(ctx, want.ID, json.RawMessage(left)))
		want.Proofs = json.RawMessage(left)
		assert.Equal(t, &want, programGrantRead(ctx, t, db, "live"), "nothing but its proofs is written")
	}
	require.ErrorIs(t, grants.SetProofs(ctx, ended.ID, json.RawMessage(`[]`)), store.ErrNoLiveGrant)
	assert.Equal(t, &ended, programGrantRead(ctx, t, db, "ended"))
	require.ErrorIs(t, grants.SetProofs(ctx, programID(ctx, "none"), json.RawMessage(`[]`)), store.ErrNoLiveGrant)
	require.ErrorIs(t, grants.SetProofs(other, want.ID, proofs), store.ErrNoLiveGrant)
	assert.Equal(t, &want, programGrantRead(ctx, t, db, "live"))
}

func TestProgramGrantsUsed(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 1)
	want := programGrantAdd(ctx, t, db, "live", 1)
	ended := programGrantAdd(ctx, t, db, "ended", 1, programEnded(programNow+1))
	grants := store.NewProgramGrants(db)
	const every = int64(60_000)

	for _, tc := range []struct {
		name       string
		at, usedAt int64
	}{
		{"the first use", programNow, programNow},
		{"one within the time", programNow + every - 1, programNow},
		{"one after it", programNow + every, programNow + every},
		{"a clock that is behind", programNow, programNow + every},
	} {
		require.NoError(t, grants.Used(ctx, want.ID, tc.at, every), tc.name)
		want.LastUsedAtMs = tc.usedAt
		assert.Equal(t, &want, programGrantRead(ctx, t, db, "live"), tc.name)
	}
	require.NoError(t, grants.Used(ctx, ended.ID, programNow+2, every))
	assert.Equal(t, &ended, programGrantRead(ctx, t, db, "ended"))
	require.NoError(t, grants.Used(other, want.ID, programNow+9*every, every))
	assert.Equal(t, &want, programGrantRead(ctx, t, db, "live"), "from another project")
	require.NoError(t, grants.Used(ctx, programID(ctx, "none"), programNow, every))
}

func TestProgramGrantsCountOf(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	programGrantsAdd(ctx, t, db)
	storetest.Accounts(other, t, db, 1)
	grants := store.NewProgramGrants(db)

	for _, tc := range []struct {
		name   string
		ctx    context.Context
		userID string
		live   int
	}{
		{"two live and one that ended, and one that acts as the account", ctx, storetest.AccountID(ctx, 1), 2},
		{"one that acts as another is of the one who gave it", ctx, storetest.AccountID(ctx, 2), 2},
		{"none", other, storetest.AccountID(other, 1), 0},
		{"from another project", other, storetest.AccountID(ctx, 1), 0},
		{"nobody", ctx, "", 0},
	} {
		live, err := grants.CountOf(tc.ctx, tc.userID)
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.live, live, tc.name)
	}
}

func TestProgramGrantsPage(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 2)
	in := func(tenantID, clientID string, afterMs int64) func(*identity.ProgramGrant) {
		return func(g *identity.ProgramGrant) {
			g.TenantID, g.ClientID, g.MadeAtMs = tenantID, clientID, programNow+afterMs
		}
	}
	programGrantAdd(ctx, t, db, "one", 1, in("", "agent", 1))
	programGrantAdd(ctx, t, db, "two", 1, in("acme", "tool", 2))
	programGrantAdd(ctx, t, db, "three a", 1, in("acme", "agent", 3))
	programGrantAdd(ctx, t, db, "three b", 1, in("beta", "agent", 3))
	programGrantAdd(ctx, t, db, "four", 1, in("", "tool", 4))
	programGrantAdd(ctx, t, db, "over", 1, in("acme", "agent", 5), programEnded(programNow+6))
	programGrantAdd(ctx, t, db, "bob", 2, in("acme", "agent", 7))
	grants, alice := store.NewProgramGrants(db), store.ProgramGrantsOf{UserID: storetest.AccountID(ctx, 1)}

	t.Run("three pages", func(t *testing.T) {
		var beforeMs int64
		var beforeID string
		for _, want := range [][]string{{"four", "three b"}, {"three a", "two"}, {"one"}, {}} {
			page, err := grants.Page(ctx, alice, nil, beforeMs, beforeID, 2)
			require.NoError(t, err)
			require.Equal(t, want, programGrantNames(page))
			if len(page) > 0 {
				beforeMs, beforeID = page[len(page)-1].MadeAtMs, page[len(page)-1].ID
			}
		}
	})

	for _, tc := range []struct {
		name      string
		of        store.ProgramGrantsOf
		tenantIDs []string
		want      []string
	}{
		{"every place", alice, nil, []string{"four", "three b", "three a", "two", "one"}},
		{"the own space", alice, []string{""}, []string{"four", "one"}},
		{"one company", alice, []string{"acme"}, []string{"three a", "two"}},
		{"both", alice, []string{"", "acme"}, []string{"four", "three a", "two", "one"}},
		{"no place at all", alice, []string{}, []string{}},
		{"a program of a person", store.ProgramGrantsOf{UserID: alice.UserID, ClientID: "tool"}, nil, []string{"four", "two"}},
		{"a program of a person in a company", store.ProgramGrantsOf{UserID: alice.UserID, ClientID: "tool"}, []string{"acme"}, []string{"two"}},
		{"whoever is in a company", store.ProgramGrantsOf{}, []string{"acme"}, []string{"bob", "three a", "two"}},
		{"nobody in no company", store.ProgramGrantsOf{}, []string{}, []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			page, err := grants.Page(ctx, tc.of, tc.tenantIDs, 0, "", 10)
			require.NoError(t, err)
			assert.Equal(t, tc.want, programGrantNames(page))
			page, err = grants.Page(other, tc.of, tc.tenantIDs, 0, "", 10)
			require.NoError(t, err)
			assert.Empty(t, page, "another project")
		})
	}

	_, err := grants.Page(ctx, store.ProgramGrantsOf{}, nil, 0, "", 10)
	require.ErrorIs(t, err, store.ErrNoGrantNamed, "a whole project is no page")
}

func TestProgramGrantsLive(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	programGrantsAdd(ctx, t, db)
	storetest.Accounts(other, t, db, 1)
	programGrantAdd(other, t, db, "b", 1)
	grants := store.NewProgramGrants(db)

	after := ""
	for _, want := range [][]string{{"a", "b", "c"}, {"e"}, {}} {
		page, err := grants.Live(ctx, after, 3)
		require.NoError(t, err)
		require.Equal(t, want, programGrantNames(page), "the one that ended is not among them")
		if len(page) > 0 {
			after = page[len(page)-1].ID
		}
	}
	page, err := grants.Live(other, "", 3)
	require.NoError(t, err)
	assert.Equal(t, []string{"b"}, programGrantNames(page), "each project has its own")
}

func TestProgramGrantsCounts(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 3)
	in := func(tenantID, clientID string, usedAtMs int64) func(*identity.ProgramGrant) {
		return func(g *identity.ProgramGrant) { g.TenantID, g.ClientID, g.LastUsedAtMs = tenantID, clientID, usedAtMs }
	}
	programGrantAdd(ctx, t, db, "a", 1, in("acme", "agent", 3))
	programGrantAdd(ctx, t, db, "b", 1, in("beta", "agent", 9))
	programGrantAdd(ctx, t, db, "c", 2, in("acme", "agent", 5))
	programGrantAdd(ctx, t, db, "d", 1, in("", "agent", 7))
	programGrantAdd(ctx, t, db, "e", 3, in("gamma", "agent", 99), programEnded(programNow+1))
	programGrantAdd(ctx, t, db, "f", 3, in("", "tool", 0))
	programGrantAdd(ctx, t, db, "g", 3, in("acme", "over", 1), programEnded(programNow+1))
	programGrantAdd(ctx, t, db, "h", 3, in("acme", "unasked", 1))
	grants, asked := store.NewProgramGrants(db), []string{"agent", "tool", "over", "never seen"}

	for _, tc := range []struct {
		name      string
		ctx       context.Context
		tenantID  string
		clientIDs []string
		want      map[string]store.ProgramCount
	}{
		{"the whole project", ctx, "", asked, map[string]store.ProgramCount{
			"agent": {ClientID: "agent", People: 2, Tenants: 2, LastUsedAtMs: 9},
			"tool":  {ClientID: "tool", People: 1},
		}},
		{"one company", ctx, "acme", asked, map[string]store.ProgramCount{
			"agent": {ClientID: "agent", People: 2, Tenants: 1, LastUsedAtMs: 5},
		}},
		{"a company with none", ctx, "delta", asked, map[string]store.ProgramCount{}},
		{"no programs", ctx, "", nil, map[string]store.ProgramCount{}},
		{"another project", other, "", asked, map[string]store.ProgramCount{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			counts, err := grants.Counts(tc.ctx, tc.tenantID, tc.clientIDs)
			require.NoError(t, err)
			assert.Equal(t, tc.want, counts)
		})
	}
}

func TestProgramGrantsDropEnded(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	other := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 1)
	storetest.Accounts(other, t, db, 1)
	for _, ended := range []struct {
		name string
		atMs int64
	}{{"a", 30}, {"b", 10}, {"c", 20}, {"d", 40}} {
		programGrantAdd(ctx, t, db, ended.name, 1, programEnded(ended.atMs))
		programTokenAdd(ctx, t, db, ended.name, ended.name)
	}
	programGrantAdd(ctx, t, db, "live", 1)
	programTokenAdd(ctx, t, db, "live", "live")
	programGrantAdd(other, t, db, "b", 1, programEnded(10))
	grants := store.NewProgramGrants(db)
	left := func(ctx context.Context) []string { return programLeft(ctx, t, db, "program_grants") }

	n, err := grants.DropEnded(ctx, 10, 5)
	require.NoError(t, err)
	assert.Zero(t, n, "one that ended at that time is not older than it")

	require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
		if _, err := db.Exec(inside, `SELECT id FROM program_grants WHERE project_id = $1 AND id = $2 FOR UPDATE`,
			identity.ProjectOf(ctx).ID, programID(ctx, "b")); err != nil {
			return err
		}
		n, err := grants.DropEnded(ctx, 40, 1)
		assert.Equal(t, 1, n)
		assert.Equal(t, []string{"a", "b", "d", "live"}, left(ctx), "the oldest goes first, but for one that is held")
		return err
	}))

	n, err = grants.DropEnded(ctx, 40, 5)
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	assert.Equal(t, []string{"d", "live"}, left(ctx))
	assert.Equal(t, []string{"b"}, left(other), "another project's stay")
	tokens := store.NewProgramTokens(db)
	for name, stays := range map[string]bool{"a": false, "b": false, "c": false, "d": true, "live": true} {
		token, err := tokens.Get(ctx, programDigest(ctx, name))
		require.NoError(t, err)
		assert.Equal(t, stays, token != nil, "the token of %s goes with its grant", name)
	}
}
