package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// TestMembershipStore_GrantInvitedMembershipNeedsTheInviter: an invitation
// grants only while its inviter is still an active owner or admin of the
// tenant at a role at least the invitation's, checked in the grant's own
// transaction; a refusal grants nothing.
func TestMembershipStore_GrantInvitedMembershipNeedsTheInviter(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping invited grant test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	require.NoError(t, truncateAll(ctx, dsn))
	ms, _, projectID, tenantID, inviter, invitee := newMembershipFixture(ctx, t, dsn)

	holds := func(role, status string) {
		t.Helper()
		_, err := ms.UpsertMembership(ctx, &service.TenantMembership{
			ProjectID: projectID, TenantID: tenantID, UserID: inviter, Role: role,
			Source: service.MembershipSourceAdded, Status: status,
		})
		require.NoError(t, err)
	}
	invited := func(role string) *service.TenantInvitation {
		return &service.TenantInvitation{ProjectID: projectID, TenantID: tenantID, InvitedBy: inviter, Role: role}
	}
	inviteeHolds := func() *service.TenantMembership {
		t.Helper()
		got, err := ms.GetMembership(ctx, projectID, tenantID, invitee)
		require.NoError(t, err)
		return got
	}

	for name, c := range map[string]struct {
		inviterRole, inviterStatus, invited string
		granted                             bool
	}{
		"an owner invites an admin":     {service.RoleOwner, service.MembershipStatusActive, service.RoleAdmin, true},
		"an admin invites an admin":     {service.RoleAdmin, service.MembershipStatusActive, service.RoleAdmin, true},
		"an admin invites a member":     {service.RoleAdmin, service.MembershipStatusActive, service.RoleMember, true},
		"a demoted inviter, an admin":   {service.RoleMember, service.MembershipStatusActive, service.RoleAdmin, false},
		"a demoted inviter, a member":   {service.RoleMember, service.MembershipStatusActive, service.RoleMember, false},
		"an ended inviter, an admin":    {service.RoleAdmin, service.MembershipStatusInactive, service.RoleAdmin, false},
		"an ended inviter, a member":    {service.RoleOwner, service.MembershipStatusInactive, service.RoleMember, false},
		"a suspended inviter, a member": {service.RoleAdmin, service.MembershipStatusSuspended, service.RoleMember, false},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ms.RemoveMembership(ctx, projectID, tenantID, invitee)
			require.NoError(t, err)
			holds(c.inviterRole, c.inviterStatus)

			m, changed, err := ms.GrantInvitedMembership(ctx, invited(c.invited), invitee)

			if c.granted {
				require.NoError(t, err)
				require.True(t, changed)
				require.Equal(t, c.invited, m.Role)
				require.Equal(t, service.MembershipSourceInvited, m.Source)
				return
			}
			require.ErrorIs(t, err, service.ErrInviterMayNoLongerInvite)
			require.Nil(t, inviteeHolds(), "a refused invitation granted a membership")
		})
	}

	t.Run("an inviter with no membership at all", func(t *testing.T) {
		_, err := ms.RemoveMembership(ctx, projectID, tenantID, invitee)
		require.NoError(t, err)
		_, _, err = ms.GrantInvitedMembership(ctx, &service.TenantInvitation{
			ProjectID: projectID, TenantID: tenantID, InvitedBy: "00000000-0000-0000-0000-000000000000", Role: service.RoleMember,
		}, invitee)
		require.ErrorIs(t, err, service.ErrInviterMayNoLongerInvite)
		require.Nil(t, inviteeHolds())
	})

	t.Run("an invitation naming no inviter", func(t *testing.T) {
		_, _, err := ms.GrantInvitedMembership(ctx, &service.TenantInvitation{
			ProjectID: projectID, TenantID: tenantID, Role: service.RoleMember,
		}, invitee)
		require.ErrorIs(t, err, service.ErrInviterMayNoLongerInvite)
		require.Nil(t, inviteeHolds())
	})
}
