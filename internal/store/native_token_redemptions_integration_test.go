package store_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

func TestATokenServesOnce(t *testing.T) {
	t.Parallel()
	const requests = 10
	db, ctx := storetest.New(t)
	redemptions := store.NewNativeTokenRedemptions(db)
	now := time.Now().UnixMilli()
	expires := now + time.Hour.Milliseconds()

	taken, errs := make([]bool, requests), make([]error, requests)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range requests {
		wg.Go(func() {
			<-start
			errs[i] = db.InTx(ctx, func(ctx context.Context) (err error) {
				taken[i], err = redemptions.Take(ctx, "token", expires, now)
				return err
			})
		})
	}
	close(start)
	wg.Wait()
	require.NoError(t, errors.Join(errs...))
	served := 0
	for _, one := range taken {
		if one {
			served++
		}
	}
	assert.Equal(t, 1, served, "the requests that a token served")

	errUndone := errors.New("the sign-in failed")
	err := db.InTx(ctx, func(ctx context.Context) error {
		first, err := redemptions.Take(ctx, "undone", expires, now)
		require.NoError(t, err)
		assert.True(t, first)
		return errUndone
	})
	require.ErrorIs(t, err, errUndone)
	again, err := redemptions.Take(ctx, "undone", expires, now)
	require.NoError(t, err)
	assert.True(t, again, "a sign-in that was undone used no token up")

	elsewhere, err := redemptions.Take(storetest.Project(t, db), "token", expires, now)
	require.NoError(t, err)
	assert.True(t, elsewhere, "the same key in another project is another key")
}
