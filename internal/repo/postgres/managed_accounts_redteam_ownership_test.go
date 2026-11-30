package postgres

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// Red-team reproductions for tenant ownership (v6.0.0 re-pass). Each test
// FAILS while the defect it names is present.

// An admin may not reset an owner (ResetManaged refuses it), so an admin must
// never end up holding the only way into an owner's account. The rule is
// checked when the reset is issued but not when its link is redeemed:
//
//  1. ann, a managed account, is an admin of the tenant; the owner is about
//     to hand the tenant to her. TransferTenantOwnership reads her account
//     (active, verified) before its transaction starts.
//  2. In that window admin A resets ann and has her new set-up link
//     delivered to a mailbox of A's choosing. ann is now "invited".
//  3. The transfer's transaction checks only memberships, so it makes ann
//     the owner although her account is no longer active.
//  4. A redeems the link: CompleteManagedSetup checks only that A is still
//     an owner or admin, keeps ann's (now owner) membership, and sets the
//     password A chose. A signs in as the tenant's sole owner and can remove
//     the previous one.
//
// The store-level interleaving below is the outcome of that race: the reset
// lands, then the transfer's transaction. Either write should refuse — the
// transfer, an account that is not active; the set-up, a link whose issuer
// may not reset the account as it now stands (an admin's link to an owner).
func TestRedTeamOwnership_AdminResetLinkSetsUpAnOwnerAfterTransfer(t *testing.T) {
	ctx, f := newManagedFixture(t)
	owner := f.other
	ann := f.setUpAccount(ctx, t, service.RoleAdmin)
	admin := f.user
	f.grant(ctx, t, admin, service.RoleAdmin)

	// The admin resets ann (allowed: she is an admin, not an owner) and
	// sends the link to their own mailbox.
	done, err := f.ms.ResetManaged(ctx, f.reset(ann, "attacker@example.net", admin))
	require.NoError(t, err)
	require.Equal(t, service.StatusInvited, f.readUser(ctx, t, ann).Status)

	// The owner's transfer, whose account check passed before the reset.
	_, _, transferErr := f.ms.TransferOwnership(ctx, f.projectID, f.tenantID, owner, ann)

	// The admin redeems the link they were sent.
	set, setErr := f.complete(ctx, done.Invitation)

	annIsOwner := f.membership(ctx, t, ann).Role == service.RoleOwner
	adminHoldsOwner := annIsOwner && setErr == nil && set != nil && set.User.Status == service.StatusActive
	assert.False(t, adminHoldsOwner,
		"an admin's reset link set up the tenant's owner with a password the admin chose "+
			"(transfer err: %v, set-up err: %v)", transferErr, setErr)
}

// The same defect without the transfer: CompleteManagedSetup honours an
// admin-issued link for an account that has since become an owner, by any
// path. ResetManaged's own rule ("only an owner may reset an owner") is not
// held when the link is redeemed.
func TestRedTeamOwnership_AdminLinkRedeemedForAnAccountNowOwner(t *testing.T) {
	ctx, f := newManagedFixture(t)
	ann := f.setUpAccount(ctx, t, service.RoleAdmin)
	admin := f.user
	f.grant(ctx, t, admin, service.RoleAdmin)

	done, err := f.ms.ResetManaged(ctx, f.reset(ann, "attacker@example.net", admin))
	require.NoError(t, err)

	// ann becomes an owner after the link was issued (an operator's grant
	// here; the transfer race above is the in-band way).
	_, err = f.ms.UpsertMembership(ctx, &service.TenantMembership{
		ProjectID: f.projectID, TenantID: f.tenantID, UserID: ann,
		Source: service.MembershipSourceInvited, Role: service.RoleOwner, Status: service.MembershipStatusActive,
	})
	require.NoError(t, err)

	_, err = f.complete(ctx, done.Invitation)
	assert.ErrorIs(t, err, service.ErrPermissionDenied,
		"an admin-issued link must not set up an account that is now an owner")
}
