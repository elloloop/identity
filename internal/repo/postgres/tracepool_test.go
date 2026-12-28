package postgres

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

var errUndo = errors.New("undo")

// sharedPool is one pool that store.DB and the tracedPools of two projects share.
type sharedPool struct {
	db       *store.DB
	one, two *tracedPool
}

func (sharedPool) ctx(ctx context.Context, p *tracedPool) context.Context {
	return identity.WithProject(ctx, identity.Project{ID: p.projectID})
}

func newSharedPool(t *testing.T) sharedPool {
	t.Helper()
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN is not set")
	}
	require.NoError(t, truncateAll(t.Context(), dsn))
	// The rules that keep the rows of two projects apart do not bind a superuser, which a test database may be opened as.
	dsn = provisionRLSAppRole(t.Context(), t, dsn)
	repo, err := New(t.Context(), Config{DSN: dsn, MaxConns: 4, ConnTimeout: 5 * time.Second, ProjectID: "one"})
	require.NoError(t, err)
	t.Cleanup(repo.Close)
	seedProject(t.Context(), t, repo, "one")
	seedProject(t.Context(), t, repo, "two")
	return sharedPool{db: store.New(repo.pool.inner), one: repo.pool, two: repo.pool.forProject("two")}
}

const addName = `INSERT INTO groups (id, project_id, name, created_at_ms, updated_at_ms) VALUES ($1, $2, $1, 1, 1)`

func add(ctx context.Context, p *tracedPool, name string) error {
	_, err := p.Exec(ctx, addName, name, p.projectID)
	return err
}

func names(ctx context.Context, t *testing.T, p *tracedPool) (names []string) {
	t.Helper()
	require.NoError(t, p.QueryRow(ctx, `SELECT coalesce(array_agg(name ORDER BY name), '{}') FROM groups`).Scan(&names))
	return names
}

func TestTracedPoolJoinsTheTransactionOfItsProject(t *testing.T) {
	f := newSharedPool(t)
	ctx := f.ctx(t.Context(), f.one)

	require.ErrorIs(t, f.db.InTx(ctx, func(ctx context.Context) error {
		require.NoError(t, add(ctx, f.one, "a"))
		_, err := f.db.Exec(ctx, addName, "b", "one")
		require.NoError(t, err)
		assert.Equal(t, []string{"a", "b"}, names(ctx, t, f.one), "each reads what the other wrote")
		rows, err := f.one.Query(ctx, `SELECT name FROM groups`)
		require.NoError(t, err)
		n := 0
		for rows.Next() {
			n++
		}
		require.NoError(t, rows.Err())
		assert.Equal(t, 2, n)
		return errUndo
	}), errUndo)
	assert.Empty(t, names(ctx, t, f.one), "and both are undone together")

	require.NoError(t, f.db.InTx(ctx, func(ctx context.Context) error { return add(ctx, f.one, "c") }))
	assert.Equal(t, []string{"c"}, names(ctx, t, f.one))
}

func TestTracedPoolJoinsTheTransactionOfAnotherProject(t *testing.T) {
	f := newSharedPool(t)
	// each writes in both projects, and reads after every write what the project of the pool has and no more.
	each := func(end error) func(ctx context.Context) error {
		return func(ctx context.Context) error {
			require.NoError(t, add(ctx, f.one, "a"))
			require.NoError(t, add(ctx, f.two, "b"))
			assert.Equal(t, []string{"a"}, names(ctx, t, f.one))
			tx, err := f.two.Begin(ctx)
			require.NoError(t, err)
			_, err = tx.Exec(ctx, addName, "c", "two")
			require.NoError(t, err)
			require.NoError(t, tx.Commit(ctx))
			assert.Equal(t, []string{"b", "c"}, names(ctx, t, f.two))
			return end
		}
	}
	ctx := f.ctx(t.Context(), f.one)
	require.ErrorIs(t, f.db.InTx(ctx, each(errUndo)), errUndo)
	assert.Empty(t, names(ctx, t, f.one))
	assert.Empty(t, names(ctx, t, f.two), "it was part of it")
	require.NoError(t, f.db.InTx(ctx, each(nil)))
	assert.Equal(t, []string{"a"}, names(t.Context(), t, f.one))
	assert.Equal(t, []string{"b", "c"}, names(t.Context(), t, f.two))
}

// TestTracedPoolTakesNoSecondConnection has as many calls as the pool has connections hold one each, before any of them
// asks for the rows of another project.
func TestTracedPoolTakesNoSecondConnection(t *testing.T) {
	f := newSharedPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var inside, over sync.WaitGroup
	for range f.one.inner.Config().MaxConns {
		inside.Add(1)
		over.Go(func() {
			assert.NoError(t, f.db.InTx(f.ctx(ctx, f.one), func(ctx context.Context) error {
				inside.Done()
				inside.Wait()
				var n int
				return f.two.QueryRow(ctx, `SELECT count(*) FROM groups`).Scan(&n)
			}))
		})
	}
	over.Wait()
}

func TestTracedPoolInATransactionThatFailed(t *testing.T) {
	f := newSharedPool(t)
	require.Error(t, f.db.InTx(f.ctx(t.Context(), f.one), func(ctx context.Context) error {
		_, err := f.one.Exec(ctx, "SELECT 1/0")
		require.Error(t, err)
		require.Error(t, add(ctx, f.two, "b"))
		_, err = f.two.Query(ctx, `SELECT name FROM groups`)
		require.Error(t, err)
		var n int
		require.Error(t, f.two.QueryRow(ctx, `SELECT 1`).Scan(&n))
		_, err = f.two.Begin(ctx)
		require.Error(t, err)
		return nil
	}))
}

func TestTracedPoolBeginInsideIsASavepoint(t *testing.T) {
	f := newSharedPool(t)
	ctx := f.ctx(t.Context(), f.one)

	require.NoError(t, f.db.InTx(ctx, func(ctx context.Context) error {
		undone, err := f.one.Begin(ctx)
		require.NoError(t, err)
		_, err = undone.Exec(ctx, addName, "a", "one")
		require.NoError(t, err)
		require.NoError(t, undone.Rollback(ctx))

		failed, err := f.one.Begin(ctx)
		require.NoError(t, err)
		_, err = failed.Exec(ctx, "SELECT 1/0")
		require.Error(t, err)
		require.Error(t, failed.Commit(ctx), "what failed is not kept")
		require.NoError(t, failed.Rollback(ctx))

		kept, err := f.one.Begin(ctx)
		require.NoError(t, err)
		_, err = kept.Exec(ctx, addName, "b", "one")
		require.NoError(t, err)
		require.NoError(t, kept.Commit(ctx))
		return nil
	}))
	assert.Equal(t, []string{"b"}, names(ctx, t, f.one))

	require.ErrorIs(t, f.db.InTx(ctx, func(ctx context.Context) error {
		tx, err := f.one.Begin(ctx)
		require.NoError(t, err)
		_, err = tx.Exec(ctx, addName, "c", "one")
		require.NoError(t, err)
		require.NoError(t, tx.Commit(ctx))
		return errUndo
	}), errUndo)
	assert.Equal(t, []string{"b"}, names(ctx, t, f.one), "a commit inside keeps nothing by itself")
}

func TestTracedPoolGivesTheProjectBack(t *testing.T) {
	f := newSharedPool(t)
	ctx := f.ctx(t.Context(), f.one)
	require.NoError(t, add(ctx, f.one, "a"))

	for name, end := range map[string]func(tx pgx.Tx, ctx context.Context) error{
		"commit":   pgx.Tx.Commit,
		"rollback": pgx.Tx.Rollback,
	} {
		require.NoError(t, f.db.InTx(ctx, func(ctx context.Context) error {
			tx, err := f.one.Begin(ctx)
			require.NoError(t, err)
			require.NoError(t, setTxProject(ctx, tx, "test", "two"))
			_, err = tx.Exec(ctx, addName, name, "two")
			require.NoError(t, err)
			require.NoError(t, end(tx, ctx))
			assert.Equal(t, []string{"a"}, names(ctx, t, f.one), "the transaction is again for its own project")
			return nil
		}), name)
	}
	assert.Equal(t, []string{"commit"}, names(t.Context(), t, f.two))
}

func TestPrepareConnNeedsAProject(t *testing.T) {
	f := newSharedPool(t)
	_, err := f.one.inner.Acquire(t.Context())
	require.ErrorIs(t, err, store.ErrNoProject)
}
