package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A merge gives the survivor the retired account's non-human identities, so it
// is held to the project's per-owner cap as creation, a transfer and the
// orphan reassignment are (ADR-0014, ADR-0025 section 10).
func TestMergeAccounts_HoldsTheSurvivorToThePerOwnerCap(t *testing.T) {
	cases := map[string]struct {
		limit, survivorOwns, retiredOwns int
		suspendOne                       bool
		refused                          bool
	}{
		"together under the cap":                               {limit: 3, survivorOwns: 1, retiredOwns: 1},
		"together exactly at the cap":                          {limit: 3, survivorOwns: 2, retiredOwns: 1},
		"together one over the cap":                            {limit: 3, survivorOwns: 2, retiredOwns: 2, refused: true},
		"the retired account alone is over":                    {limit: 2, survivorOwns: 0, retiredOwns: 3, refused: true},
		"nothing moves, the survivor is over":                  {limit: 2, survivorOwns: 3, retiredOwns: 0},
		"nothing moves, neither owns any":                      {limit: 2},
		"a suspended identity counts, as it does for creation": {limit: 2, survivorOwns: 1, retiredOwns: 2, suspendOne: true, refused: true},
		"survivor over a lowered cap, none moves":              {limit: 1, survivorOwns: 2},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			svc, repo, survivor, native, base := mergeFixture(t)
			svc.cfg.NonHumanIdentitiesEnabled = true
			scope := *ProjectScopeFromContext(base)
			scope.NonHumanIdentities.MaxPerOwner = tc.limit
			ctx := WithProjectScope(context.Background(), &scope)

			var retiredOwned []string
			for range tc.survivorOwns {
				seedNonHumanIdentity(repo, survivor.ID)
			}
			for range tc.retiredOwns {
				retiredOwned = append(retiredOwned, seedNonHumanIdentity(repo, native.ID).ID)
			}
			if tc.suspendOne {
				repo.mu.Lock()
				repo.users[retiredOwned[0]].Status = StatusDeactivated
				repo.mu.Unlock()
			}

			_, err := svc.MergeAccounts(ctx, survivor.ID, freshAuth(svc), "bob", accessTestPassword, "203.0.113.10", "agent", false)
			owners := func(ids []string) (n int) {
				repo.mu.Lock()
				defer repo.mu.Unlock()
				for _, id := range ids {
					if repo.users[id].OwnerUserID == survivor.ID {
						n++
					}
				}
				return n
			}
			if !tc.refused {
				require.NoError(t, err)
				assert.Equal(t, tc.retiredOwns, owners(retiredOwned), "the identities moved to the survivor")
				return
			}
			require.ErrorIs(t, err, ErrMergeRefused)
			assert.Contains(t, err.Error(), "non-human identities")
			assert.Zero(t, owners(retiredOwned), "a refused merge moved none of them")
			retired, getErr := repo.GetUser(ctx, native.ID)
			require.NoError(t, getErr)
			assert.Equal(t, StatusActive, retired.Status, "a refused merge retired nothing")
			assert.Empty(t, retired.MergedIntoUserID)
		})
	}
}

// The store's guard is what holds under a race; the pure rule is what each
// driver applies in its own transaction.
func TestAccountMerge_NonHumanIdentityRefusal(t *testing.T) {
	m := AccountMerge{NonHumanIdentitiesMax: 3}
	assert.NoError(t, m.NonHumanIdentityRefusal(2, 1))
	assert.ErrorIs(t, m.NonHumanIdentityRefusal(2, 2), ErrNonHumanIdentityLimitReached)
	assert.NoError(t, m.NonHumanIdentityRefusal(5, 0), "a merge that moves none is never refused")
	assert.ErrorIs(t, (AccountMerge{}).NonHumanIdentityRefusal(0, 1), ErrNonHumanIdentityLimitReached, "an unset cap allows none, as an unset recovery-email cap does")
}
