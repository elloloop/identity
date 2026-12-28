package store_test

import (
	"context"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// publicKept asks for the public key of a project in a transaction of its own.
func publicKept(ctx context.Context, t *testing.T, db *store.DB, fresh string) (key string, given bool) {
	t.Helper()
	require.NoError(t, db.InTx(ctx, func(ctx context.Context) (err error) {
		key, given, err = store.NewPublicKeys(db).Keep(ctx, fresh, 5)
		return err
	}))
	return key, given
}

func TestPublicKeysKeep(t *testing.T) {
	t.Parallel()

	t.Run("once, and again when none is left", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		other := storetest.Project(t, db)
		adminExec(other, t, db, `INSERT INTO project_credentials (id, project_id, kind, public_id, status, created_at_ms)
			VALUES ('theirs', $1, 'publishable', 'pk_theirs', 'active', 1)`)
		adminExec(ctx, t, db, `INSERT INTO project_credentials (id, project_id, kind, public_id, secret_hash, status, created_at_ms)
			VALUES ('secret', $1, 'secret', 'sk_ours', 'hash', 'active', 1)`)

		key, given := publicKept(ctx, t, db, "pk_first")
		assert.Equal(t, "pk_first", key, "neither another project's key nor a secret one is its own public key")
		assert.True(t, given)
		key, given = publicKept(ctx, t, db, "pk_second")
		assert.Equal(t, "pk_first", key)
		assert.False(t, given)

		// Somebody made another, and ended the one from before.
		adminExec(ctx, t, db, `INSERT INTO project_credentials (id, project_id, kind, public_id, status, created_at_ms)
			VALUES ('later', $1, 'publishable', 'pk_later', 'active', 9)`)
		key, _ = publicKept(ctx, t, db, "pk_third")
		assert.Equal(t, "pk_first", key, "the one from before is the one")
		adminExec(ctx, t, db, `UPDATE project_credentials SET status = 'revoked', revoked_at_ms = 9
			WHERE project_id = $1 AND public_id = 'pk_first'`)
		key, given = publicKept(ctx, t, db, "pk_fourth")
		assert.Equal(t, "pk_later", key)
		assert.False(t, given)

		adminExec(ctx, t, db, `UPDATE project_credentials SET status = 'revoked', revoked_at_ms = 9
			WHERE project_id = $1 AND kind = 'publishable'`)
		key, given = publicKept(ctx, t, db, "pk_fifth")
		assert.Equal(t, "pk_fifth", key)
		assert.True(t, given)
	})

	t.Run("outside a transaction", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		_, _, err := store.NewPublicKeys(db).Keep(ctx, "pk_first", 5)
		require.Error(t, err)
		key, _ := publicKept(ctx, t, db, "pk_second")
		assert.Equal(t, "pk_second", key, "nothing was given")
	})

	t.Run("two at once", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		var (
			all   sync.WaitGroup
			start = make(chan struct{})
			keys  [2]string
			given [2]bool
			errs  [2]error
		)
		for i := range keys {
			all.Go(func() {
				<-start
				errs[i] = db.InTx(ctx, func(ctx context.Context) (err error) {
					keys[i], given[i], err = store.NewPublicKeys(db).Keep(ctx, "pk_"+strconv.Itoa(i), 5)
					return err
				})
			})
		}
		close(start)
		all.Wait()
		require.NoError(t, errs[0])
		require.NoError(t, errs[1])
		assert.Equal(t, keys[0], keys[1])
		assert.NotEqual(t, given[0], given[1], "one gives it, and the other finds it")
	})
}
