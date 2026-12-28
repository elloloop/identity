package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// group is a row of a table that is held to its project.
type group struct {
	ID        string `db:"id"`
	ProjectID string `db:"project_id"`
	Name      string `db:"name"`
	CreatedAt int64  `db:"created_at_ms"`
	UpdatedAt int64  `db:"updated_at_ms"`
}

func addGroup(ctx context.Context, db *store.DB, name string) error {
	project := identity.ProjectOf(ctx).ID
	return store.Insert(ctx, db, "groups", group{ID: project + "/" + name, ProjectID: project, Name: name, CreatedAt: 1, UpdatedAt: 1})
}

// groups returns the names of the groups the project of ctx has, by the policy of the table alone.
func groups(ctx context.Context, t *testing.T, db *store.DB) []string {
	t.Helper()
	names, err := store.All[string](ctx, db, `SELECT name FROM groups ORDER BY name`)
	require.NoError(t, err)
	return names
}

var errMine = errors.New("mine")

func TestInTxKeepsAllOrNothing(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)

	require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
		require.NoError(t, addGroup(ctx, db, "a"))
		return addGroup(ctx, db, "b")
	}))
	assert.Equal(t, []string{"a", "b"}, groups(ctx, t, db))

	err := db.InTx(ctx, func(ctx context.Context) error {
		require.NoError(t, addGroup(ctx, db, "c"))
		assert.Equal(t, []string{"a", "b", "c"}, groups(ctx, t, db), "it reads what it wrote")
		return errMine
	})
	assert.Equal(t, errMine, err, "the error comes back as it was")
	assert.Equal(t, []string{"a", "b"}, groups(ctx, t, db))
}

func TestInTxUndoesAPanic(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, func(c *pgxpool.Config) { c.MaxConns = 1 })

	assert.PanicsWithValue(t, "no", func() {
		_ = db.InTx(ctx, func(ctx context.Context) error {
			require.NoError(t, addGroup(ctx, db, "a"))
			return db.InTx(ctx, func(context.Context) error { panic("no") })
		})
	})
	var wg sync.WaitGroup
	wg.Go(func() {
		_ = db.InTx(ctx, func(ctx context.Context) error {
			_ = addGroup(ctx, db, "b")
			runtime.Goexit() // As a test that fails does.
			return nil
		})
	})
	wg.Wait()
	assert.Empty(t, groups(ctx, t, db), "nothing is kept, and the one connection is free again")
}

func TestInTxInsideAnotherIsASavepoint(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)

	require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
		require.NoError(t, addGroup(ctx, db, "a"))
		assert.ErrorIs(t, db.InTx(ctx, func(ctx context.Context) error {
			require.NoError(t, addGroup(ctx, db, "b"))
			require.NoError(t, db.InTx(ctx, func(ctx context.Context) error { return addGroup(ctx, db, "c") }))
			return errMine
		}), errMine)
		assert.Equal(t, []string{"a"}, groups(ctx, t, db), "what the inner one kept went with the middle one")

		err := db.InTx(ctx, func(ctx context.Context) error { return addGroup(ctx, db, "a") })
		assert.True(t, store.Violates(err, "groups_pkey"), "a row that is refused: %v", err)
		return addGroup(ctx, db, "d")
	}))
	assert.Equal(t, []string{"a", "d"}, groups(ctx, t, db), "and the transaction went on after both")
}

func TestInTxKeepsNothingAfterAFailedStatement(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	require.NoError(t, addGroup(ctx, db, "a"))
	swallow := func(ctx context.Context) error {
		require.NoError(t, addGroup(ctx, db, "b"))
		require.Error(t, addGroup(ctx, db, "a"))
		return nil
	}

	require.ErrorIs(t, db.InTx(ctx, swallow), store.ErrSwallowed)
	require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
		require.ErrorIs(t, db.InTx(ctx, swallow), store.ErrSwallowed)
		return addGroup(ctx, db, "c")
	}))
	assert.Equal(t, []string{"a", "c"}, groups(ctx, t, db))
}

func TestInTxOfACallerThatWentAway(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, func(c *pgxpool.Config) { c.MaxConns = 1 })
	called, cancel := context.WithCancel(ctx)

	var told []string
	err := db.InTx(called, func(ctx context.Context) error {
		store.After(ctx, func(context.Context) { told = append(told, "after") })
		store.OnEnd(ctx, func(ctx context.Context) {
			assert.NoError(t, ctx.Err())
			told = append(told, "end")
		})
		require.NoError(t, addGroup(ctx, db, "a"))
		cancel()
		return nil
	})
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, []string{"end"}, told)
	assert.Empty(t, groups(ctx, t, db))
}

func TestStatementsWithoutAProject(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	require.NoError(t, addGroup(ctx, db, "a"))
	none := t.Context()

	_, err := db.Exec(none, `DELETE FROM groups`)
	require.ErrorIs(t, err, store.ErrNoProject)
	_, err = db.Query(none, `SELECT name FROM groups`)
	require.ErrorIs(t, err, store.ErrNoProject)
	require.ErrorIs(t, db.QueryRow(none, `SELECT name FROM groups`).Scan(new(string)), store.ErrNoProject)
	require.ErrorIs(t, db.InTx(none, func(context.Context) error { panic("it began") }), store.ErrNoProject)
	require.NoError(t, db.Ping(none))
	assert.Equal(t, []string{"a"}, groups(ctx, t, db))
}

func TestStatementsSeeTheirProjectOnly(t *testing.T) {
	t.Parallel()
	db, one := storetest.New(t, func(c *pgxpool.Config) { c.MaxConns = 1 }) // Both use the same connection.
	two := storetest.Project(t, db)
	require.NoError(t, addGroup(one, db, "a"))
	require.NoError(t, addGroup(two, db, "b"))

	assert.Equal(t, []string{"a"}, groups(one, t, db))
	assert.Equal(t, []string{"b"}, groups(two, t, db))
	_, err := db.Exec(one, `UPDATE groups SET project_id = $1`, identity.ProjectOf(two).ID)
	require.Error(t, err, "nor can a row be given to another")

	require.NoError(t, db.InTx(one, func(ctx context.Context) error {
		inside := identity.WithProject(ctx, identity.ProjectOf(two))
		require.ErrorIs(t, addGroup(inside, db, "c"), store.ErrOtherProject)
		_, err := db.Query(inside, `SELECT name FROM groups`)
		require.ErrorIs(t, err, store.ErrOtherProject)
		require.ErrorIs(t, db.QueryRow(inside, `SELECT 1`).Scan(new(int)), store.ErrOtherProject)
		require.ErrorIs(t, db.InTx(inside, func(context.Context) error { panic("it began") }), store.ErrOtherProject)
		return addGroup(ctx, db, "d")
	}))
	assert.Equal(t, []string{"a", "d"}, groups(one, t, db))
	assert.Equal(t, []string{"b"}, groups(two, t, db))
}

func TestAboveProjects(t *testing.T) {
	t.Parallel()
	db, one := storetest.New(t)
	two := storetest.Project(t, db)
	require.NoError(t, addGroup(one, db, "a"))
	known := func(ctx context.Context, project context.Context) bool {
		id, err := store.One[string](store.AboveProjects(ctx), db, `SELECT id FROM projects WHERE id = $1`, identity.ProjectOf(project).ID)
		require.NoError(t, err)
		return id != nil
	}

	assert.True(t, known(t.Context(), one), "it needs no project")
	assert.Empty(t, groups(store.AboveProjects(one), t, db), "and finds nothing where a table has one")
	require.NoError(t, db.InTx(one, func(ctx context.Context) error {
		assert.True(t, known(ctx, two), "inside the transaction of a project it is part of it")
		return addGroup(ctx, db, "b")
	}))

	step := func(end error) error {
		return db.InTx(store.AboveProjects(one), func(ctx context.Context) error {
			require.ErrorIs(t, addGroup(ctx, db, "x"), store.ErrNoProject, "what runs inside says for whom")
			in := func(project context.Context) context.Context {
				return identity.WithProject(ctx, identity.ProjectOf(project))
			}
			require.NoError(t, addGroup(in(one), db, "c"))
			require.NoError(t, addGroup(in(two), db, "c"))
			assert.Equal(t, []string{"a", "b", "c"}, groups(in(one), t, db))
			assert.Empty(t, groups(store.AboveProjects(ctx), t, db))
			require.ErrorIs(t, db.InTx(in(two), func(ctx context.Context) error {
				require.NoError(t, addGroup(ctx, db, "d"))
				require.ErrorIs(t, addGroup(identity.WithProject(ctx, identity.ProjectOf(one)), db, "d"), store.ErrOtherProject)
				assert.True(t, known(ctx, one))
				return errMine
			}), errMine)
			assert.Equal(t, []string{"a", "b", "c"}, groups(in(one), t, db), "the savepoint gave the setting back")
			assert.Equal(t, []string{"c"}, groups(in(two), t, db))
			return end
		})
	}
	require.ErrorIs(t, step(errMine), errMine)
	assert.Equal(t, []string{"a", "b"}, groups(one, t, db), "all projects or none")
	assert.Empty(t, groups(two, t, db))
	require.NoError(t, step(nil))
	assert.Equal(t, []string{"a", "b", "c"}, groups(one, t, db))
	assert.Equal(t, []string{"c"}, groups(two, t, db))
}

func TestAStatementWhoseProjectCannotBeSetDoesNotRun(t *testing.T) {
	t.Parallel()
	for name, do := range map[string]func(ctx context.Context, db *store.DB) error{
		"a statement": func(ctx context.Context, db *store.DB) error { return addGroup(ctx, db, "b") },
		"a savepoint": func(ctx context.Context, db *store.DB) error {
			return db.InTx(ctx, func(context.Context) error { panic("it began") })
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cut := &storetest.Cut{}
			db, one := storetest.New(t, cut.Into)
			two := storetest.Project(t, db)
			require.Error(t, db.InTx(store.AboveProjects(t.Context()), func(ctx context.Context) error {
				require.NoError(t, addGroup(identity.WithProject(ctx, identity.ProjectOf(one)), db, "a"))
				cut.When(func(sql string) storetest.Fate {
					if strings.HasPrefix(sql, "SELECT set_config") {
						return storetest.Lost
					}
					return storetest.Answered
				})
				return do(identity.WithProject(ctx, identity.ProjectOf(two)), db)
			}))
			cut.When(nil)
			assert.Empty(t, groups(one, t, db))
			assert.Empty(t, groups(two, t, db))
		})
	}
}

func TestAfterAndOnEnd(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, func(c *pgxpool.Config) { c.MaxConns = 1 })
	var told []string
	tell := func(what string) func(context.Context) {
		return func(ctx context.Context) {
			assert.False(t, store.Inside(ctx))
			assert.Equal(t, "alice", identity.CallerOf(ctx).UserID)
			// There is one connection, so this waits for ever where the transaction still has it.
			require.NoError(t, addGroup(ctx, db, what))
			told = append(told, what)
		}
	}
	ctx = identity.WithCaller(ctx, identity.Caller{UserID: "alice"})

	assert.False(t, store.Inside(ctx))
	store.After(ctx, tell("after at once"))
	store.OnEnd(ctx, tell("end at once"))
	assert.Equal(t, []string{"after at once", "end at once"}, told)

	told = nil
	var left context.Context
	require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
		left = ctx
		assert.True(t, store.Inside(ctx))
		store.After(ctx, tell("1"))
		store.OnEnd(ctx, tell("5"))
		require.ErrorIs(t, db.InTx(ctx, func(ctx context.Context) error {
			store.After(ctx, tell("never"))
			require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
				store.After(ctx, tell("never either"))
				return nil
			}))
			store.OnEnd(ctx, tell("6"))
			return errMine
		}), errMine)
		require.NoError(t, db.InTx(ctx, func(inner context.Context) error {
			store.After(inner, tell("2"))
			return db.InTx(inner, func(inner context.Context) error {
				left = inner
				store.After(inner, tell("3"))
				return nil
			})
		}))
		store.After(left, tell("4")) // The savepoint is over, and what it did was kept.
		assert.Empty(t, told, "nothing runs before the end")
		return nil
	}))
	assert.Equal(t, []string{"1", "2", "3", "4", "5", "6"}, told)
	store.After(left, tell("7"))
	assert.Equal(t, "7", told[len(told)-1], "all is committed by now")
	require.ErrorIs(t, addGroup(left, db, "late"), pgx.ErrTxClosed)

	told = nil
	require.ErrorIs(t, db.InTx(ctx, func(ctx context.Context) error {
		left = ctx
		store.After(ctx, tell("never"))
		store.OnEnd(ctx, tell("8"))
		return errMine
	}), errMine)
	store.After(left, tell("never"))
	assert.Equal(t, []string{"8"}, told)
}

func TestOnEndAfterAPanic(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	told := 0
	assert.Panics(t, func() {
		_ = db.InTx(ctx, func(ctx context.Context) error {
			store.OnEnd(ctx, func(context.Context) { told++ })
			panic("no")
		})
	})
	assert.Panics(t, func() {
		_ = db.InTx(ctx, func(ctx context.Context) error {
			store.After(ctx, func(context.Context) { panic("no") })
			store.OnEnd(ctx, func(context.Context) { told++ })
			return nil
		})
	})
	assert.Equal(t, 2, told)
}

func TestTxFor(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	own := identity.ProjectOf(ctx).ID
	_, ok, err := store.TxFor(ctx, own)
	require.NoError(t, err)
	assert.False(t, ok)
	require.ErrorIs(t, db.InTx(ctx, func(ctx context.Context) error {
		tx, ok, err := store.TxFor(ctx, own)
		require.NoError(t, err)
		require.True(t, ok)
		_, err = tx.Exec(ctx, `INSERT INTO groups (id, project_id, name, created_at_ms, updated_at_ms) VALUES ($1, $1, 'a', 1, 1)`, own)
		require.NoError(t, err)

		var seen int
		tx, _, err = store.TxFor(ctx, "another")
		require.NoError(t, err)
		require.NoError(t, tx.QueryRow(ctx, `SELECT count(*) FROM groups`).Scan(&seen))
		assert.Zero(t, seen, "what the other project sees")
		assert.Equal(t, []string{"a"}, groups(ctx, t, db), "the next statement is held to the transaction's own again")
		return errMine
	}), errMine)
	assert.Empty(t, groups(ctx, t, db))

	require.NoError(t, addGroup(ctx, db, "b"))
	require.NoError(t, db.InTx(store.AboveProjects(ctx), func(ctx context.Context) error {
		tx, ok, err := store.TxFor(ctx, own)
		require.NoError(t, err)
		require.True(t, ok)
		var seen int
		require.NoError(t, tx.QueryRow(ctx, `SELECT count(*) FROM groups`).Scan(&seen))
		assert.Equal(t, 1, seen, "in a transaction for all projects")
		return nil
	}))
}

func TestOneAndAll(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	require.NoError(t, addGroup(ctx, db, "a"))
	require.NoError(t, addGroup(ctx, db, "b"))
	type named struct {
		group

		Members int64 `db:"members"`
	}
	const from = ` FROM groups g WHERE g.project_id = $1 AND g.name = ANY($2) ORDER BY g.name`
	project := identity.ProjectOf(ctx).ID

	found, err := store.One[named](ctx, db, `SELECT `+store.Columns[group]("g")+`, 7 AS members`+from, project, []string{"a"})
	require.NoError(t, err)
	assert.Equal(t, &named{group: group{project + "/a", project, "a", 1, 1}, Members: 7}, found)
	none, err := store.One[group](ctx, db, `SELECT `+store.Columns[group]()+from, project, []string{"c"})
	require.NoError(t, err)
	assert.Nil(t, none)
	_, err = store.One[group](ctx, db, `SELECT `+store.Columns[group]()+from, project, []string{"a", "b"})
	require.ErrorContains(t, err, "2 rows")

	both, err := store.All[group](ctx, db, `SELECT `+store.Columns[group]()+from, project, []string{"b", "a"})
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "b"}, []string{both[0].Name, both[1].Name})
	nobody, err := store.All[group](ctx, db, `SELECT `+store.Columns[group]()+from, project, []string{})
	require.NoError(t, err)
	assert.Empty(t, nobody)

	when, err := store.One[time.Time](ctx, db, `SELECT 'epoch'::timestamptz`)
	require.NoError(t, err)
	assert.Zero(t, when.Unix())
	count, err := store.One[int](ctx, db, `SELECT count(*) FROM groups`)
	require.NoError(t, err)
	assert.Equal(t, 2, *count)

	_, err = store.All[group](ctx, db, `SELECT id FROM groups`)
	require.Error(t, err, "a field no column fills")
	_, err = store.All[string](ctx, db, `SELECT nothing FROM groups`)
	var pg *pgconn.PgError
	require.ErrorAs(t, err, &pg)
	_, err = store.One[string](t.Context(), db, `SELECT 1`)
	require.ErrorIs(t, err, store.ErrNoProject)
}

type kind string

type thing struct {
	ID       string          `db:"id"`
	Kinds    []kind          `db:"kinds"`
	Settings json.RawMessage `db:"settings"`
	Rule     json.RawMessage `db:"rule"`
	Digest   []byte          `db:"digest"`
	Limit    *int64          `db:"most"`
	Count    int32           `db:"count"`

	thingMore

	Told  string `db:"-"`
	quiet string
}

type thingMore struct {
	Level int16 `db:"level"`
	On    bool  `db:"is_on"`
}

func TestInsertWritesEveryColumn(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, func(c *pgxpool.Config) { c.MaxConns = 1 }) // The table lives as long as the connection.
	_, err := db.Exec(ctx, `CREATE TEMPORARY TABLE store_things (id text PRIMARY KEY, kinds text[] NOT NULL, settings jsonb NOT NULL, rule jsonb,
		digest bytea, most bigint, count integer NOT NULL, level smallint NOT NULL, is_on boolean NOT NULL, other text NOT NULL DEFAULT 'x')`)
	require.NoError(t, err)
	read := func() []thing {
		t.Helper()
		things, err := store.All[thing](ctx, db, `SELECT `+store.Columns[thing]()+` FROM store_things ORDER BY id`)
		require.NoError(t, err)
		return things
	}

	most := int64(3)
	full := thing{
		ID: "a", Kinds: []kind{"one", "two"}, Settings: json.RawMessage(`{"a": 1}`), Rule: json.RawMessage(`[]`), Digest: []byte{1, 2},
		Limit: &most, Count: 4, thingMore: thingMore{Level: 5, On: true},
	}
	written := full
	written.Told, written.quiet = "not a column", "nor this"
	require.NoError(t, store.Insert(ctx, db, "store_things", written))
	assert.Equal(t, []thing{full}, read())

	bare := func(id string) thing { return thing{ID: id, Settings: json.RawMessage(`{}`)} }
	require.NoError(t, store.Insert(ctx, db, "store_things", bare("b"), bare("c")))
	require.NoError(t, store.Insert[thing](ctx, db, "store_things"), "none is no statement")
	empty := read()[1]
	assert.Equal(t, []kind{}, empty.Kinds, "a list that was not filled is empty and not NULL")
	assert.Nil(t, empty.Rule)
	assert.Nil(t, empty.Digest)
	assert.Nil(t, empty.Limit)
	assert.True(t, store.Violates(store.Insert(ctx, db, "store_things", bare("b")), "store_things_pkey"))

	added, err := store.InsertNew(ctx, db, "store_things", "(id)", bare("c"), bare("d"), bare("e"))
	require.NoError(t, err)
	assert.Equal(t, 2, added)
	added, err = store.InsertNew(ctx, db, "store_things", "", bare("e"))
	require.NoError(t, err)
	assert.Zero(t, added)
	added, err = store.InsertNew[thing](ctx, db, "store_things", "")
	require.NoError(t, err)
	assert.Zero(t, added)
	assert.Len(t, read(), 5)
}

func TestColumns(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "id, kinds, settings, rule, digest, most, count, level, is_on", store.Columns[thing]())
	assert.Equal(t, "g.id, g.project_id, g.name, g.created_at_ms, g.updated_at_ms", store.Columns[group]("g"))
	assert.PanicsWithValue(t, "store: field Untagged of struct { Untagged string } has no db tag",
		func() { store.Columns[struct{ Untagged string }]() })
}

// waiting says whether a transaction waits for key.
func waiting(ctx context.Context, t *testing.T, db *store.DB, key string) bool {
	t.Helper()
	found, err := store.One[bool](ctx, db, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
		AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
		AND (classid::bigint << 32 | objid::bigint) = hashtextextended($1, 0))`, key)
	return assert.NoError(t, err) && *found
}

func TestHold(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	require.ErrorIs(t, store.Hold(ctx, db, "key"), store.ErrNoTransaction)

	key := identity.ProjectOf(ctx).ID
	var order []string
	first := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		<-first
		assert.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
			if err := store.Hold(ctx, db, key); err != nil {
				return err
			}
			order = append(order, "second")
			return nil
		}))
	})
	outside := ctx
	require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
		require.NoError(t, store.Hold(ctx, db, key))
		require.NoError(t, store.Hold(ctx, db, key+"|other"))
		close(first)
		require.Eventually(t, func() bool { return waiting(outside, t, db, key) }, 5*time.Second, 5*time.Millisecond)
		order = append(order, "first")
		return nil
	}))
	wg.Wait()
	assert.Equal(t, []string{"first", "second"}, order)
}

// TestSpans is not parallel: the tracer it reads is that of the whole process.
func TestSpans(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	before := otel.GetTracerProvider()
	otel.SetTracerProvider(provider)
	t.Cleanup(func() {
		otel.SetTracerProvider(before)
		_ = provider.Shutdown(context.Background())
	})
	db, ctx := storetest.New(t)
	ended := func() (names []string, spans []sdktrace.ReadOnlySpan) {
		spans = recorder.Ended()
		recorder.Reset()
		for _, s := range spans {
			names = append(names, s.Name())
		}
		return names, spans
	}
	ended()

	const secret = "alice@acme.example"
	require.NoError(t, addGroup(ctx, db, secret))
	require.Error(t, addGroup(ctx, db, secret))
	names, spans := ended()
	require.Equal(t, []string{"postgres.Exec", "postgres.Exec"}, names)
	assert.Equal(t, codes.Unset, spans[0].Status().Code)
	assert.Equal(t, sdktrace.Status{Code: codes.Error, Description: "SQLSTATE 23505, constraint groups_pkey"}, spans[1].Status())
	said := fmt.Sprint(spans[1].Attributes(), spans[1].Events())
	assert.Contains(t, said, "INSERT INTO groups")
	assert.NotContains(t, said, secret, "the database quotes the value in its error")

	rows, err := db.Query(ctx, `SELECT 1 / (2 - n) FROM generate_series(1, 2) AS n`)
	require.NoError(t, err)
	names, _ = ended()
	require.Empty(t, names, "the statement is not over before its rows are")
	for rows.Next() {
	}
	require.Error(t, rows.Err())
	rows.Close()
	require.ErrorIs(t, db.QueryRow(ctx, `SELECT 1 WHERE false`).Scan(new(int)), pgx.ErrNoRows)
	require.Error(t, db.QueryRow(ctx, `SELECT 1 / 0`).Scan(new(int)))
	names, spans = ended()
	require.Equal(t, []string{"postgres.Query", "postgres.QueryRow", "postgres.QueryRow"}, names)
	assert.Equal(t, "SQLSTATE 22012", spans[0].Status().Description, "an error that comes with the rows counts too")
	assert.Equal(t, codes.Unset, spans[1].Status().Code, "none found is an answer")
	assert.Equal(t, "SQLSTATE 22012", spans[2].Status().Description)

	require.NoError(t, db.InTx(ctx, func(ctx context.Context) error { return addGroup(ctx, db, "a") }))
	require.ErrorIs(t, db.InTx(ctx, func(context.Context) error { return errMine }), errMine)
	names, _ = ended()
	assert.Equal(t, []string{"postgres.Begin", "postgres.Exec", "postgres.Commit", "postgres.Begin", "postgres.Rollback"}, names)

	_, err = db.Exec(ctx, "SELECT 1 -- "+strings.Repeat("x", 600))
	require.NoError(t, err)
	_, spans = ended()
	for _, a := range spans[0].Attributes() {
		assert.Less(t, len(a.Value.AsString()), 520)
	}
}

func TestSpanErrorNeverQuotesAValue(t *testing.T) {
	t.Parallel()
	for want, err := range map[string]error{
		"SQLSTATE 22P02":            &pgconn.PgError{Code: "22P02", Message: `invalid input: "alice"`},
		"context canceled":          fmt.Errorf("ask alice: %w", context.Canceled),
		"context deadline exceeded": fmt.Errorf("ask alice: %w", context.DeadlineExceeded),
		store.ErrNoProject.Error():  store.ErrNoProject,
		"*errors.errorString":       errors.New("alice"),
	} {
		assert.EqualError(t, store.SpanError(err), want)
	}
	assert.NoError(t, store.SpanError(nil))
}

func TestViolates(t *testing.T) {
	t.Parallel()
	refused := fmt.Errorf("add: %w", &pgconn.PgError{Code: "23505", ConstraintName: "groups_pkey"})
	assert.True(t, store.Violates(refused, "groups_pkey"))
	assert.False(t, store.Violates(refused, "groups_project_name_uidx"))
	assert.False(t, store.Violates(&pgconn.PgError{Code: "23503", ConstraintName: "groups_pkey"}, "groups_pkey"))
	assert.False(t, store.Violates(errMine, "groups_pkey"))
	assert.False(t, store.Violates(nil, "groups_pkey"))
}
