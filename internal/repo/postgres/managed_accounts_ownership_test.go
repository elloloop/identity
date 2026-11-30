package postgres

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// resetPending has by reset account and leaves the account active again, as
// it stands when a link is pending for an account that can sign in: the state
// a transfer must meet if it is not to make an owner of an account a link can
// still reach. Returns the pending link.
func (f *managedFixture) resetPending(ctx context.Context, t *testing.T, account, by string) *service.TenantInvitation {
	t.Helper()
	done, err := f.ms.ResetManaged(ctx, f.reset(account, "delivery-"+managedToken()+"@example.net", by))
	require.NoError(t, err)
	_, err = f.ms.pool.Exec(ctx, `UPDATE users SET status = $3 WHERE project_id = $1 AND id = $2`,
		f.projectID, account, service.StatusActive)
	require.NoError(t, err)
	return done.Invitation
}

// setUpAccountAt sets up username@acme.com as a managed account with role.
func (f *managedFixture) setUpAccountAt(ctx context.Context, t *testing.T, username, role string) string {
	t.Helper()
	s := f.setup(username+"@acme.com", username+".home@example.com", f.other)
	s.Role = role
	issued := f.create(ctx, t, s)
	_, err := f.complete(ctx, issued.Invitation)
	require.NoError(t, err)
	return issued.User.ID
}

// An owner may reset an owner, so a link an owner issued is redeemed for an
// account that has become an owner since.
func TestCompleteManagedSetup_OwnersLinkStillSetsUpAnOwner(t *testing.T) {
	ctx, f := newManagedFixture(t)
	ann := f.setUpOwner(ctx, t)
	done, err := f.ms.ResetManaged(ctx, f.reset(ann, "ann.new@example.com", f.other))
	require.NoError(t, err)

	set, err := f.complete(ctx, done.Invitation)

	require.NoError(t, err)
	assert.Equal(t, service.RoleOwner, set.Membership.Role)
}

// An admin's link is redeemed for an admin or a member as before.
func TestCompleteManagedSetup_AdminsLinkSetsUpAnAdminOrAMember(t *testing.T) {
	for _, role := range []string{service.RoleAdmin, service.RoleMember} {
		t.Run(role, func(t *testing.T) {
			ctx, f := newManagedFixture(t)
			ann := f.setUpAccount(ctx, t, role)
			f.grant(ctx, t, f.user, service.RoleAdmin)
			done, err := f.ms.ResetManaged(ctx, f.reset(ann, "ann.new@example.com", f.user))
			require.NoError(t, err)

			set, err := f.complete(ctx, done.Invitation)

			require.NoError(t, err)
			assert.Equal(t, role, set.Membership.Role)
		})
	}
}

// A transfer refuses an account whose reset is under way: it is invited, not
// active, so its set-up link would set the password of the tenant's owner.
// The refusal is the store's, under the account's lock, whatever the service
// read before.
func TestTransferOwnership_RefusesAnAccountInTheMiddleOfAReset(t *testing.T) {
	ctx, f := newManagedFixture(t)
	ann := f.setUpAccount(ctx, t, service.RoleAdmin)
	f.grant(ctx, t, f.user, service.RoleAdmin)
	done, err := f.ms.ResetManaged(ctx, f.reset(ann, "attacker@example.net", f.user))
	require.NoError(t, err)

	_, _, err = f.ms.TransferOwnership(ctx, f.projectID, f.tenantID, f.other, ann)

	require.ErrorIs(t, err, service.ErrIneligibleTenantOwner)
	assert.Equal(t, service.RoleAdmin, f.membership(ctx, t, ann).Role)
	assert.Equal(t, service.RoleOwner, f.membership(ctx, t, f.other).Role)
	assert.Equal(t, service.InvitationStatusPending, f.invitation(ctx, t, done.Invitation).Status)
}

// A transfer refuses every account that may not own a tenant, as the service
// does, and an account the project does not hold is no member.
func TestTransferOwnership_RefusesAnAccountThatMayNotOwn(t *testing.T) {
	for name, set := range map[string]string{
		"deactivated": `UPDATE users SET status = 'deactivated' WHERE project_id = $1 AND id = $2`,
		"unverified":  `UPDATE users SET email_verified = FALSE WHERE project_id = $1 AND id = $2`,
	} {
		t.Run(name, func(t *testing.T) {
			ctx, f := newManagedFixture(t)
			ann := f.setUpAccount(ctx, t, service.RoleAdmin)
			_, err := f.ms.pool.Exec(ctx, set, f.projectID, ann)
			require.NoError(t, err)

			_, _, err = f.ms.TransferOwnership(ctx, f.projectID, f.tenantID, f.other, ann)

			require.ErrorIs(t, err, service.ErrIneligibleTenantOwner)
			assert.Equal(t, service.RoleOwner, f.membership(ctx, t, f.other).Role)
		})
	}
}

// Every write that makes an account an owner revokes the account's pending
// set-up links that an owner did not issue, and keeps an owner's. A transfer
// also makes the owner who issued a link an admin, so it revokes that
// owner's links too: an admin may not redeem a link for an owner.
func TestOwnerWrites_RevokeSetUpLinksBelowOwner(t *testing.T) {
	type writer struct {
		write func(ctx context.Context, f *managedFixture, ann string) error
		// ownersLink is the status an owner's link has afterwards.
		ownersLink string
	}
	writers := map[string]writer{
		"transfer": {func(ctx context.Context, f *managedFixture, ann string) error {
			_, _, err := f.ms.TransferOwnership(ctx, f.projectID, f.tenantID, f.other, ann)
			return err
		}, service.InvitationStatusRevoked},
		"upsert": {func(ctx context.Context, f *managedFixture, ann string) error {
			_, err := f.ms.UpsertMembership(ctx, &service.TenantMembership{
				ProjectID: f.projectID, TenantID: f.tenantID, UserID: ann,
				Source: service.MembershipSourceAdded, Role: service.RoleOwner, Status: service.MembershipStatusActive,
			})
			return err
		}, service.InvitationStatusPending},
		"grant": {func(ctx context.Context, f *managedFixture, ann string) error {
			_, _, err := f.ms.GrantMembership(ctx, &service.TenantMembership{
				ProjectID: f.projectID, TenantID: f.tenantID, UserID: ann,
				Source: service.MembershipSourceAdded, Role: service.RoleOwner,
			})
			return err
		}, service.InvitationStatusPending},
	}
	for name, w := range writers {
		write := w.write
		for issuer, want := range map[string]string{
			"admin": service.InvitationStatusRevoked,
			"owner": w.ownersLink,
		} {
			t.Run(name+"/"+issuer+"-issued", func(t *testing.T) {
				ctx, f := newManagedFixture(t)
				ann := f.setUpAccount(ctx, t, service.RoleAdmin)
				by := f.other
				if issuer == "admin" {
					by = f.user
					f.grant(ctx, t, by, service.RoleAdmin)
				}
				link := f.resetPending(ctx, t, ann, by)

				require.NoError(t, write(ctx, f, ann))

				assert.Equal(t, service.RoleOwner, f.membership(ctx, t, ann).Role)
				assert.Equal(t, want, f.invitation(ctx, t, link).Status)
			})
		}
	}
}

// A link an admin issued and a transfer revoked cannot be redeemed.
func TestCompleteManagedSetup_RefusesALinkRevokedByAnOwnership(t *testing.T) {
	ctx, f := newManagedFixture(t)
	ann := f.setUpAccount(ctx, t, service.RoleAdmin)
	f.grant(ctx, t, f.user, service.RoleAdmin)
	link := f.resetPending(ctx, t, ann, f.user)
	_, _, err := f.ms.TransferOwnership(ctx, f.projectID, f.tenantID, f.other, ann)
	require.NoError(t, err)

	_, err = f.complete(ctx, link)

	require.ErrorIs(t, err, service.ErrManagedSetupStale)
	assert.Equal(t, service.InvitationStatusRevoked, f.invitation(ctx, t, link).Status)
}

// raceStep is how much later each round of the race starts its transfer.
const raceStep = 3 * time.Millisecond

// Racing a transfer against an admin's reset and redemption never leaves an
// admin-issued link redeemed for an owner: either the reset is refused (the
// transfer came first), the transfer is refused (the account is invited), or
// the redemption came first and the account was an admin when it was set up.
// Both writes lock the account's membership first, so their commits are in
// the order of their transaction ids.
func TestTransferOwnership_RaceWithAnAdminsResetNeverLeavesAnOwnerSetUpByAnAdmin(t *testing.T) {
	ctx, f := newManagedFixture(t)
	f.grant(ctx, t, f.user, service.RoleAdmin)
	const rounds = 16
	var transferred, redeemed int
	for i := range rounds {
		ann := f.setUpAccountAt(ctx, t, fmt.Sprintf("racer%d", i), service.RoleAdmin)
		start := make(chan struct{})
		var wg sync.WaitGroup
		var transferErr, resetErr, setUpErr error
		var link *service.TenantInvitation
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			// Walk the transfer across the reset and the redemption, whose
			// durations are tens of milliseconds, so rounds meet in every order.
			time.Sleep(time.Duration(i) * raceStep)
			_, _, transferErr = f.ms.TransferOwnership(ctx, f.projectID, f.tenantID, f.other, ann)
		}()
		go func() {
			defer wg.Done()
			<-start
			var done *service.ManagedResetDone
			if done, resetErr = f.ms.ResetManaged(ctx, f.reset(ann, fmt.Sprintf("racer%d@example.net", i), f.user)); resetErr == nil {
				link = done.Invitation
				_, setUpErr = f.complete(ctx, link)
			}
		}()
		close(start)
		wg.Wait()

		if transferErr == nil {
			transferred++
		}
		if resetErr == nil && setUpErr == nil {
			redeemed++
		}
		assert.True(t, transferErr == nil || isOneOf(transferErr, service.ErrIneligibleTenantOwner), "transfer: %v", transferErr)
		assert.True(t, resetErr == nil || isOneOf(resetErr, service.ErrPermissionDenied), "reset: %v", resetErr)
		assert.True(t, setUpErr == nil || isOneOf(setUpErr, service.ErrManagedSetupStale, service.ErrPermissionDenied), "set-up: %v", setUpErr)

		if transferErr == nil && resetErr == nil && setUpErr == nil {
			var linkXid, membershipXid int64
			require.NoError(t, f.ms.pool.QueryRow(ctx, `SELECT i.xmin::text::bigint, m.xmin::text::bigint
				FROM tenant_invitations i, tenant_memberships m
				WHERE i.project_id = $1 AND i.id = $2
				  AND m.project_id = $1 AND m.tenant_id = i.tenant_id AND m.user_id = $3`,
				f.projectID, link.ID, ann).Scan(&linkXid, &membershipXid))
			assert.Less(t, linkXid, membershipXid, "round %d: the link was redeemed after the account became an owner", i)
		}
		if resetErr == nil && setUpErr != nil && transferErr == nil {
			assert.Equal(t, service.RoleOwner, f.membership(ctx, t, ann).Role)
			assert.NotEqual(t, service.InvitationStatusAccepted, f.invitation(ctx, t, link).Status)
		}

		// Hand the tenant back so the next round starts as this one did.
		_, err := f.ms.pool.Exec(ctx, `UPDATE tenant_memberships SET role = CASE user_id WHEN $3 THEN 'owner' ELSE 'member' END
			WHERE project_id = $1 AND tenant_id = $2 AND user_id IN ($3, $4)`, f.projectID, f.tenantID, f.other, ann)
		require.NoError(t, err)
	}
	t.Logf("%d of %d transfers and %d of %d redemptions went through", transferred, rounds, redeemed, rounds)
}

// isOneOf reports whether err is one of targets.
func isOneOf(err error, targets ...error) bool {
	for _, target := range targets {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}
