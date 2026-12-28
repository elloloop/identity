package store_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// domainAttemptsAt returns when a company added or checked a domain, the oldest first.
func domainAttemptsAt(ctx context.Context, t *testing.T, db *store.DB, tenantID string) []int64 {
	t.Helper()
	at, err := store.All[int64](ctx, db, `
		SELECT attempted_at_ms FROM domain_attempts WHERE project_id = $1 AND tenant_id = $2 ORDER BY attempted_at_ms`,
		identity.ProjectOf(ctx).ID, tenantID)
	require.NoError(t, err)
	return at
}

func TestDomainAttemptsAdd(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	attempts := store.NewDomainAttempts(db)

	for name, test := range map[string]struct {
		before []int64
		most   int
		want   bool
		after  []int64
	}{
		"the first":                                   {nil, 3, true, []int64{5000}},
		"the one that reaches the limit":              {[]int64{3000, 4000}, 3, true, []int64{3000, 4000, 5000}},
		"past the limit writes nothing":               {[]int64{3000, 4000, 4500}, 3, false, []int64{3000, 4000, 4500}},
		"one at exactly the beginning counts":         {[]int64{2000}, 1, false, []int64{2000}},
		"older ones are deleted and do not count":     {[]int64{1000, 1999, 3000}, 2, true, []int64{3000, 5000}},
		"older ones are deleted also past the limit":  {[]int64{1000, 3000}, 1, false, []int64{3000}},
		"two in one millisecond are two of the limit": {[]int64{5000, 5000}, 2, false, []int64{5000, 5000}},
	} {
		t.Run(name, func(t *testing.T) {
			acme, beta := domainTenant(ctx, t, db, "Acme"), domainTenant(ctx, t, db, "Beta")
			for _, at := range test.before {
				added, err := attempts.Add(ctx, acme, at, 0, len(test.before))
				require.NoError(t, err)
				require.True(t, added)
			}
			for _, at := range []int64{1500, 4000, 4500} {
				added, err := attempts.Add(ctx, beta, at, 0, 3)
				require.NoError(t, err)
				require.True(t, added)
			}

			added, err := attempts.Add(ctx, acme, 5000, 2000, test.most)
			require.NoError(t, err)
			assert.Equal(t, test.want, added)
			assert.Equal(t, test.after, domainAttemptsAt(ctx, t, db, acme))
			assert.Equal(t, []int64{1500, 4000, 4500}, domainAttemptsAt(ctx, t, db, beta), "another company's")
		})
	}

	t.Run("two at once at one below the limit write one", func(t *testing.T) {
		acme := domainTenant(ctx, t, db, "Acme")
		var added [2]bool
		call := func(n int) func(context.Context) error {
			return func(ctx context.Context) (err error) {
				if _, err = store.NewTenants(db).Lock(ctx, acme); err != nil {
					return err
				}
				added[n], err = attempts.Add(ctx, acme, 5000, 2000, 1)
				return err
			}
		}
		sessionAtOnce(ctx, t, db, call(0), call(1))
		assert.NotEqual(t, added[0], added[1])
		assert.Len(t, domainAttemptsAt(ctx, t, db, acme), 1)
	})
}
