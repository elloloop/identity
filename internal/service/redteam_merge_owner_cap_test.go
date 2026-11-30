package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Red-team reproduction for G13 of ADR-0025, "a cap on identities per owner"
// (non_human_identities.max_per_owner). It FAILS while the defect is present.
//
// A merge moves the retired account's identities to the survivor
// (AccountMerge.ApplyToNonHumanIdentity, and the UPDATE of owner_user_id in the
// SQL drivers' ApplyAccountMerge) and counts nothing, where every other way an
// identity changes owner checks the recipient's cap
// (AcceptNonHumanIdentityTransfer, reassignOrphanNonHumanIdentity, the store's
// CreateNonHumanIdentity). One human who may sign up twice and merge
// (GATEWAY_ACCOUNT_MERGE_ENABLED) therefore holds any multiple of the cap:
// fill a second account, merge it in, repeat.
func TestRedteamMerge_MergePassesThePerOwnerCap(t *testing.T) {
	const limit = 2
	svc, repo, survivor, native, base := mergeFixture(t)
	svc.cfg.NonHumanIdentitiesEnabled = true
	scope := *ProjectScopeFromContext(base)
	scope.NonHumanIdentities.MaxPerOwner = limit
	ctx := WithProjectScope(context.Background(), &scope)

	create := func(owner *User) error {
		_, err := svc.CreateNonHumanIdentity(ctx, HumanCaller(owner.ID, SessionSignIn{}, "", ""), "Builder", "", "", "")
		return err
	}
	for _, owner := range []*User{survivor, native} {
		for range limit {
			require.NoError(t, create(owner))
		}
		require.ErrorIs(t, create(owner), ErrNonHumanIdentityLimitReached, "each account is held to the cap by itself")
	}

	_, err := svc.MergeAccounts(ctx, survivor.ID, freshAuth(svc), "bob", accessTestPassword, "203.0.113.10", "agent", false)
	if err != nil {
		// Refusing a merge that would pass the cap is one way to hold it.
		return
	}
	owned, err := repo.CountUsers(ctx, UserListFilter{Kinds: UserKindsNonHuman, IncludeAnonymous: true, OwnerUserID: survivor.ID})
	require.NoError(t, err)
	assert.LessOrEqual(t, owned, limit, "one owner must not hold more identities than max_per_owner")
}
