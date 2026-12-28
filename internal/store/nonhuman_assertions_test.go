package store_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// nonHumanAssertionsOf adds two identities of Alice to the project of ctx.
func nonHumanAssertionsOf(ctx context.Context, t *testing.T, db *store.DB) (reports, backup string) {
	t.Helper()
	storetest.Accounts(ctx, t, db, 1)
	alice := storetest.AccountID(ctx, 1)
	return adminMachine(ctx, t, db, "reports", alice, ""), adminMachine(ctx, t, db, "backup", alice, "")
}

func nonHumanAssertion(ctx context.Context, identityID, jti string, expiresAtMs int64) store.NonHumanAssertion {
	return store.NonHumanAssertion{
		ProjectID: identity.ProjectOf(ctx).ID, IdentityID: identityID, JTI: jti, ExpiresAtMs: expiresAtMs,
	}
}

// nonHumanAssertionsKept is what the table has of a project, in the order of the ids.
func nonHumanAssertionsKept(ctx context.Context, t *testing.T, db *store.DB) []string {
	t.Helper()
	kept, err := store.All[string](ctx, db, `SELECT jti FROM non_human_identity_assertions WHERE project_id = $1 ORDER BY jti`,
		identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return kept
}

func TestNonHumanAssertionsUse(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	elsewhere := storetest.Project(t, db)
	reports, backup := nonHumanAssertionsOf(ctx, t, db)
	theirs, _ := nonHumanAssertionsOf(elsewhere, t, db)
	assertions := store.NewNonHumanAssertions(db)

	for _, use := range []struct {
		name  string
		ctx   context.Context
		by    string
		first bool
	}{
		{"the first time", ctx, reports, true},
		{"again", ctx, reports, false},
		{"the same id from another identity", ctx, backup, true},
		{"the same id in another project", elsewhere, theirs, true},
		{"and again there", elsewhere, theirs, false},
	} {
		first, err := assertions.Use(use.ctx, nonHumanAssertion(use.ctx, use.by, "one", 100))
		require.NoError(t, err, use.name)
		assert.Equal(t, use.first, first, use.name)
	}

	t.Run("a later end changes nothing about one that was used", func(t *testing.T) {
		first, err := assertions.Use(ctx, nonHumanAssertion(ctx, reports, "one", 200))
		require.NoError(t, err)
		assert.False(t, first)
		ends, err := store.One[int64](ctx, db, `
			SELECT expires_at_ms FROM non_human_identity_assertions WHERE project_id = $1 AND identity_id = $2 AND jti = 'one'`,
			identity.ProjectOf(ctx).ID, reports)
		require.NoError(t, err)
		assert.Equal(t, int64(100), *ends)
	})

	t.Run("one of twenty at once is accepted", func(t *testing.T) {
		var accepted atomic.Int32
		errs := make([]error, 20)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range errs {
			wg.Go(func() {
				<-start
				first, err := assertions.Use(ctx, nonHumanAssertion(ctx, reports, "at once", 100))
				if first {
					accepted.Add(1)
				}
				errs[i] = err
			})
		}
		close(start)
		wg.Wait()
		for _, err := range errs {
			require.NoError(t, err)
		}
		assert.Equal(t, int32(1), accepted.Load())
	})
}

func TestNonHumanAssertionsDeleteExpired(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	elsewhere := storetest.Project(t, db)
	reports, backup := nonHumanAssertionsOf(ctx, t, db)
	theirs, _ := nonHumanAssertionsOf(elsewhere, t, db)
	assertions := store.NewNonHumanAssertions(db)
	projectID := identity.ProjectOf(ctx).ID
	require.NoError(t, store.Insert(ctx, db, "non_human_identity_assertions",
		nonHumanAssertion(ctx, reports, "a, long over", 100),
		nonHumanAssertion(ctx, backup, "b, over before", 199),
		nonHumanAssertion(ctx, reports, "c, over this moment", 200),
		nonHumanAssertion(ctx, reports, "d, good for a millisecond", 201),
	))
	require.NoError(t, store.Insert(elsewhere, db, "non_human_identity_assertions", nonHumanAssertion(elsewhere, theirs, "theirs", 100)))

	for _, sweep := range []struct {
		name  string
		limit int
		gone  int
		left  []string
	}{
		{"the oldest two first", 2, 2, []string{"c, over this moment", "d, good for a millisecond"}},
		{"then what is left", 2, 1, []string{"d, good for a millisecond"}},
		{"then nothing", 2, 0, []string{"d, good for a millisecond"}},
	} {
		gone, err := assertions.DeleteExpired(ctx, projectID, 200, sweep.limit)
		require.NoError(t, err, sweep.name)
		assert.Equal(t, sweep.gone, gone, sweep.name)
		assert.Equal(t, sweep.left, nonHumanAssertionsKept(ctx, t, db), sweep.name)
	}
	assert.Equal(t, []string{"theirs"}, nonHumanAssertionsKept(elsewhere, t, db))
}
