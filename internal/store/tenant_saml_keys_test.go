package store_test

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// samlKeyRow is a key that alice made at 1000 for a company of the project of ctx.
func samlKeyRow(ctx context.Context, tenantID, sealed string) identity.TenantSAMLKey {
	return identity.TenantSAMLKey{
		ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, SealedKey: sealed, Certificate: []byte("certificate"),
		MadeAtMs: 1000, MadeBy: "alice",
	}
}

func TestTenantSAMLKeys(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	keys := store.NewTenantSAMLKeys(db)
	company := func(ctx context.Context, name string) string {
		row := companyRow(ctx, name, 1)
		companyAdd(ctx, t, db, row)
		return row.ID
	}
	added := func(ctx context.Context, row identity.TenantSAMLKey) bool {
		t.Helper()
		written, err := keys.Add(ctx, row)
		require.NoError(t, err)
		return written
	}
	of := func(ctx context.Context, tenantID string) *identity.TenantSAMLKey {
		t.Helper()
		row, err := keys.Of(ctx, tenantID)
		require.NoError(t, err)
		return row
	}

	t.Run("one is added, and no other over it", func(t *testing.T) {
		acme := company(ctx, "acme")
		assert.Nil(t, of(ctx, acme))
		first := samlKeyRow(ctx, acme, "first")
		assert.True(t, added(ctx, first))
		assert.False(t, added(ctx, samlKeyRow(ctx, acme, "second")))
		assert.Equal(t, &first, of(ctx, acme))
	})

	t.Run("two at once make one", func(t *testing.T) {
		beta := company(ctx, "beta")
		var written [2]bool
		var errs [2]error
		var wg sync.WaitGroup
		for i, sealed := range []string{"one", "other"} {
			wg.Go(func() { written[i], errs[i] = keys.Add(ctx, samlKeyRow(ctx, beta, sealed)) })
		}
		wg.Wait()
		require.NoError(t, errs[0])
		require.NoError(t, errs[1])
		assert.NotEqual(t, written[0], written[1])
	})

	t.Run("it is locked and replaced", func(t *testing.T) {
		gamma := company(ctx, "gamma")
		first := samlKeyRow(ctx, gamma, "first")
		next := samlKeyRow(ctx, gamma, "next")
		next.Certificate, next.RetiringCertificate, next.RetiringUntilMs = []byte("new"), first.Certificate, 9000
		next.MadeAtMs, next.MadeBy = 2000, "bob"

		written, err := keys.Replace(ctx, next)
		require.NoError(t, err)
		assert.False(t, written, "there is none to replace")
		assert.Nil(t, of(ctx, gamma))

		require.True(t, added(ctx, first))
		outside := ctx
		require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
			locked, err := keys.Lock(ctx, gamma)
			require.NoError(t, err)
			assert.Equal(t, &first, locked)
			assert.True(t, namesWaits(outside, t, db, func(ctx context.Context) error {
				_, err := keys.Lock(ctx, gamma)
				return err
			}), "whoever comes second waits")
			written, err := keys.Replace(ctx, next)
			assert.True(t, written)
			return err
		}))
		assert.Equal(t, &next, of(ctx, gamma))
		none, err := keys.Lock(ctx, "nobody")
		require.NoError(t, err)
		assert.Nil(t, none)
	})

	t.Run("another project sees and changes none of it", func(t *testing.T) {
		delta := company(ctx, "delta")
		first := samlKeyRow(ctx, delta, "first")
		require.True(t, added(ctx, first))
		other := storetest.Project(t, db)
		assert.Nil(t, of(other, delta))
		written, err := keys.Replace(other, samlKeyRow(other, delta, "theirs"))
		require.NoError(t, err)
		assert.False(t, written)
		assert.Equal(t, &first, of(ctx, delta))
	})

	t.Run("it goes with the company", func(t *testing.T) {
		gone := company(ctx, "gone")
		require.True(t, added(ctx, samlKeyRow(ctx, gone, "sealed")))
		_, err := db.Exec(ctx, `DELETE FROM tenants WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, gone)
		require.NoError(t, err)
		assert.Nil(t, of(ctx, gone))
	})
}
