package store_test

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// upgradeStep is a step of the test's own. The table belongs to the whole server, so the tests share it.
func upgradeStep(ctx context.Context, name string) string {
	return identity.ProjectOf(ctx).ID + "-" + name
}

// upgradeAccounts is how many accounts the project of ctx has.
func upgradeAccounts(ctx context.Context, t *testing.T, db *store.DB) int {
	t.Helper()
	n, err := store.One[int](ctx, db, `SELECT count(*) FROM users WHERE project_id = $1`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return *n
}

func TestUpgradeStepsOnce(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	steps := store.NewUpgradeSteps(db)

	t.Run("it runs once", func(t *testing.T) {
		t.Parallel()
		runs, step := 0, upgradeStep(ctx, "once")
		do := func(context.Context) error { runs++; return nil }

		before := identity.NowMs()
		ran, err := steps.Once(ctx, step, do)
		require.NoError(t, err)
		assert.True(t, ran)
		done, err := store.One[int64](ctx, db, `SELECT done_at_ms FROM upgrade_steps WHERE name = $1`, step)
		require.NoError(t, err)
		require.NotNil(t, done)
		assert.GreaterOrEqual(t, *done, before)

		ran, err = steps.Once(ctx, step, do)
		require.NoError(t, err)
		assert.False(t, ran)
		assert.Equal(t, 1, runs)
	})
	t.Run("one that is not over runs again, and what it wrote stays", func(t *testing.T) {
		t.Parallel()
		step, wrote := upgradeStep(ctx, "until"), upgradeStep(ctx, "until-wrote")
		over, runs := false, 0
		project := identity.ProjectOf(ctx)
		do := func(ctx context.Context) (bool, error) {
			runs++
			_, err := db.Exec(identity.WithProject(ctx, project), `INSERT INTO upgrade_steps (name, done_at_ms) VALUES ($1, $2)`, wrote+strconv.Itoa(runs), 1)
			return over, err
		}
		for _, last := range []bool{false, true} {
			over = last
			ran, err := steps.Until(ctx, step, do)
			require.NoError(t, err)
			assert.True(t, ran)
		}
		ran, err := steps.Until(ctx, step, do)
		require.NoError(t, err)
		assert.False(t, ran, "it was over")
		kept, err := store.One[int](ctx, db, `SELECT count(*) FROM upgrade_steps WHERE name LIKE $1 || '%'`, wrote)
		require.NoError(t, err)
		assert.Equal(t, 2, *kept)
	})
	t.Run("one name is not another", func(t *testing.T) {
		t.Parallel()
		runs := 0
		for _, name := range []string{"first", "second"} {
			ran, err := steps.Once(ctx, upgradeStep(ctx, name), func(context.Context) error { runs++; return nil })
			require.NoError(t, err)
			assert.True(t, ran, name)
		}
		assert.Equal(t, 2, runs)
	})
	t.Run("a context without a project will do", func(t *testing.T) {
		t.Parallel()
		ran, err := steps.Once(t.Context(), upgradeStep(ctx, "bare"), func(context.Context) error { return nil })
		require.NoError(t, err)
		assert.True(t, ran)
	})
	t.Run("two at once run it once", func(t *testing.T) {
		t.Parallel()
		for round := range 10 {
			var (
				both  sync.WaitGroup
				runs  atomic.Int32
				start = make(chan struct{})
				ran   [2]bool
				errs  [2]error
			)
			for i := range ran {
				both.Go(func() {
					<-start
					ran[i], errs[i] = steps.Once(ctx, upgradeStep(ctx, "race-"+strconv.Itoa(round)), func(context.Context) error {
						runs.Add(1)
						return nil
					})
				})
			}
			close(start)
			both.Wait()
			require.NoError(t, errors.Join(errs[:]...))
			assert.EqualValues(t, 1, runs.Load())
			assert.NotEqual(t, ran[0], ran[1], "one of the two ran it")
		}
	})
	t.Run("an error leaves neither the work nor the record", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		fault, step := errors.New("a fault"), upgradeStep(ctx, "fault")
		ran, err := steps.Once(ctx, step, func(tx context.Context) error {
			storetest.Accounts(identity.WithProject(tx, identity.ProjectOf(ctx)), t, db, 1)
			return fault
		})
		assert.False(t, ran)
		assert.Equal(t, fault, err, "it comes back as it was")
		assert.Zero(t, upgradeAccounts(ctx, t, db))

		ran, err = steps.Once(ctx, step, func(tx context.Context) error {
			storetest.Accounts(identity.WithProject(tx, identity.ProjectOf(ctx)), t, db, 1)
			return nil
		})
		require.NoError(t, err)
		assert.True(t, ran, "the next one tries again")
		assert.Equal(t, 1, upgradeAccounts(ctx, t, db))
	})
	t.Run("one transaction is for every project", func(t *testing.T) {
		t.Parallel()
		one, two := storetest.Project(t, db), storetest.Project(t, db)
		both := func(fault error) func(context.Context) error {
			return func(tx context.Context) error {
				_, err := db.Exec(tx, `SELECT 1`)
				require.ErrorIs(t, err, store.ErrNoProject, "it names a project before it reads")
				storetest.Accounts(identity.WithProject(tx, identity.ProjectOf(one)), t, db, 1)
				storetest.Accounts(identity.WithProject(tx, identity.ProjectOf(two)), t, db, 2)
				return fault
			}
		}
		_, err := steps.Once(ctx, upgradeStep(ctx, "projects"), both(errors.New("a fault")))
		require.Error(t, err)
		assert.Zero(t, upgradeAccounts(one, t, db))
		assert.Zero(t, upgradeAccounts(two, t, db))

		_, err = steps.Once(ctx, upgradeStep(ctx, "projects"), both(nil))
		require.NoError(t, err)
		assert.Equal(t, 1, upgradeAccounts(one, t, db))
		assert.Equal(t, 2, upgradeAccounts(two, t, db))
	})
	t.Run("a transaction of one project cannot do it", func(t *testing.T) {
		t.Parallel()
		step := upgradeStep(ctx, "inside")
		err := db.InTx(ctx, func(ctx context.Context) error {
			_, err := steps.Once(ctx, step, func(tx context.Context) error {
				_, err := db.Exec(identity.WithProject(tx, identity.Project{ID: "another"}), `SELECT 1`)
				return err
			})
			return err
		})
		require.ErrorIs(t, err, store.ErrOtherProject)
	})
}

func TestUpgradeStepsInParts(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	steps, step := store.NewUpgradeSteps(db), upgradeStep(ctx, "parts")
	fault := errors.New("a fault")
	runs := func(step string, waits []string, fails error) (ran, first bool, waited []string) {
		t.Helper()
		ran, err := steps.InParts(ctx, step, func(_ context.Context, isFirst bool, was []string) ([]string, error) {
			first, waited = isFirst, was
			return waits, fails
		})
		assert.Equal(t, fails, err)
		return ran, first, waited
	}

	ran, _, _ := runs(step, []string{"acme"}, fault)
	assert.False(t, ran)
	ran, first, waited := runs(step, []string{"", "acme", "beta"}, nil)
	assert.True(t, ran)
	assert.True(t, first, "a fault leaves no record")
	assert.Empty(t, waited)

	require.NoError(t, steps.Forget(ctx, step, "beta"))
	require.NoError(t, steps.Forget(ctx, step, "nobody"))
	runs(step+"-another", []string{"theirs"}, nil)
	ran, first, waited = runs(step, []string{"acme"}, nil)
	assert.True(t, ran)
	assert.False(t, first)
	assert.Equal(t, []string{"", "acme"}, waited, "what was forgotten does not wait, nor what waits of another step")

	_, _, waited = runs(step, nil, nil)
	assert.Equal(t, []string{"acme"}, waited)
	ran, _, _ = runs(step, []string{"late"}, nil)
	assert.False(t, ran, "nothing waited")

	runs(step+"-undone", []string{"acme"}, nil)
	_, err := db.Exec(ctx, `DELETE FROM upgrade_steps WHERE name = $1`, step+"-undone")
	require.NoError(t, err)
	_, first, waited = runs(step+"-undone", nil, nil)
	assert.True(t, first)
	assert.Empty(t, waited, "what is left of the time before counts for nothing")
	ran, _, _ = runs(step+"-undone", nil, nil)
	assert.False(t, ran, "and is gone")
}
