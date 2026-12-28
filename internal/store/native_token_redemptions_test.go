package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

func TestNativeTokenRedemptionsTake(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	redemptions := store.NewNativeTokenRedemptions(db)
	now := time.Now().Add(-time.Minute).UnixMilli()
	expires := now + time.Hour.Milliseconds()

	t.Run("once, and not twice", func(t *testing.T) {
		taken, err := redemptions.Take(ctx, "once", expires, now)
		require.NoError(t, err)
		assert.True(t, taken)
		taken, err = redemptions.Take(ctx, "once", expires, now)
		require.NoError(t, err)
		assert.False(t, taken)

		var project string
		var until, at int64
		err = db.QueryRow(ctx, `SELECT project_id, expires_at_ms, created_at_ms FROM native_token_redemptions WHERE project_id = $1 AND replay_key = 'once'`,
			identity.ProjectOf(ctx).ID).Scan(&project, &until, &at)
		require.NoError(t, err)
		assert.Equal(t, identity.ProjectOf(ctx).ID, project)
		assert.Equal(t, expires, until)
		assert.Equal(t, now, at)
	})
	t.Run("one whose time is over is still taken", func(t *testing.T) {
		taken, err := redemptions.Take(ctx, "over", 1, now)
		require.NoError(t, err)
		assert.True(t, taken)
		taken, err = redemptions.Take(ctx, "over", expires, now)
		require.NoError(t, err)
		assert.False(t, taken)
	})
	t.Run("the same key in another project", func(t *testing.T) {
		taken, err := redemptions.Take(ctx, "shared", expires, now)
		require.NoError(t, err)
		assert.True(t, taken)
		taken, err = redemptions.Take(storetest.Project(t, db), "shared", expires, now)
		require.NoError(t, err)
		assert.True(t, taken)
	})
	t.Run("an empty key", func(t *testing.T) {
		taken, err := redemptions.Take(ctx, "", expires, now)
		require.Error(t, err)
		assert.False(t, taken)
	})
	t.Run("no project", func(t *testing.T) {
		_, err := redemptions.Take(t.Context(), "nowhere", expires, now)
		require.ErrorIs(t, err, store.ErrNoProject)
	})

	errUndone := errors.New("the sign-in failed")
	for _, tc := range []struct {
		name  string
		first error // how the first transaction ends
		want  bool
	}{
		{name: "two at once, the first commits", want: false},
		{name: "two at once, the first is undone", first: errUndone, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			type answer struct {
				taken bool
				err   error
			}
			second := make(chan answer, 1)
			err := db.InTx(ctx, func(inside context.Context) error {
				taken, err := redemptions.Take(inside, tc.name, expires, now)
				if err != nil {
					return err
				}
				assert.True(t, taken)
				go func() {
					taken, err := redemptions.Take(ctx, tc.name, expires, now)
					second <- answer{taken, err}
				}()
				for waits := false; !waits && len(second) == 0; {
					if waits, err = tokenWaits(inside, ctx, db); err != nil {
						return err
					}
				}
				assert.Empty(t, second, "it waits for the first")
				return tc.first
			})
			require.ErrorIs(t, err, tc.first)
			got := <-second
			require.NoError(t, got.err)
			assert.Equal(t, tc.want, got.taken)
		})
	}
}

// tokenWaits says whether anybody waits for the transaction holder is inside of.
func tokenWaits(holder, ctx context.Context, db *store.DB) (waits bool, err error) {
	var pid int32
	if err := db.QueryRow(holder, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		return false, err
	}
	err = db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))`, pid).Scan(&waits)
	return waits, err
}
