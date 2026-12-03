package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An invitation takes effect when it is accepted and is its inviter's act, so
// it gives no more than the inviter still may: the inviter must still be an
// active owner or admin of the tenant, at a role at least the invitation's.
// An invitation for a member needs the same authority to invite at all.
func TestAcceptTenantInvitation_NeedsTheInviterToStillMayInvite(t *testing.T) {
	const inviterID = "user-inviter"
	for name, c := range map[string]struct {
		invited string
		strip   func(t *testing.T, f *membershipFixture)
		refused bool
	}{
		"inviter_unchanged_admin_invitation":               {RoleAdmin, func(*testing.T, *membershipFixture) {}, false},
		"demoted_inviter_admin_invitation":                 {RoleAdmin, setInviterRole(inviterID, RoleMember), true},
		"demoted_inviter_member_invitation":                {RoleMember, setInviterRole(inviterID, RoleMember), true},
		"admin_inviter_member_invitation":                  {RoleMember, func(*testing.T, *membershipFixture) {}, false},
		"removed_inviter_admin_invitation":                 {RoleAdmin, removeInviter(inviterID), true},
		"removed_inviter_member_invitation":                {RoleMember, removeInviter(inviterID), true},
		"suspended_inviter_admin_invitation":               {RoleAdmin, suspendInviter(inviterID), true},
		"inviter_role_rewritten_as_admin_admin_invitation": {RoleAdmin, setInviterRole(inviterID, RoleAdmin), false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newMembershipFixtureNoMail()
			f.seedAdmin(mTestProject, mTestTenant, mAdminID)
			f.seedMember(mTestProject, mTestTenant, inviterID, RoleAdmin)
			out, err := f.svc.CreateTenantInvitation(withProject(mTestProject), inviterID, SessionSignIn{}, mTestTenant, mInvitee, c.invited, "")
			require.NoError(t, err)
			f.users.put(mTestProject, mInviteeID, mInvitee)
			c.strip(t, f)

			m, err := f.svc.AcceptTenantInvitation(withProject(mTestProject), mInviteeID, SessionSignIn{}, out.RawToken)

			stored, getErr := f.memberships.GetMembership(context.Background(), mTestProject, mTestTenant, mInviteeID)
			require.NoError(t, getErr)
			if !c.refused {
				require.NoError(t, err)
				assert.Equal(t, c.invited, m.Role)
				return
			}
			require.ErrorIs(t, err, ErrInviterMayNoLongerInvite)
			require.ErrorIs(t, err, ErrPermissionDenied, "the typed refusal is a permission denial on the wire")
			assert.Nil(t, stored, "an invitation whose inviter may no longer invite gave a membership")
			invs, listErr := f.invitations.ListInvitationsForTenant(context.Background(), mTestProject, mTestTenant)
			require.NoError(t, listErr)
			require.Len(t, invs, 1)
			assert.Equal(t, InvitationStatusPending, invs[0].Status, "a refused invitation stays unspent")
		})
	}
}

// An owner who sent an admin invitation keeps the authority to give it.
func TestAcceptTenantInvitation_AnOwnersAdminInvitationStands(t *testing.T) {
	f := newMembershipFixtureNoMail()
	rawToken := f.seedInvite(t)
	f.users.put(mTestProject, mInviteeID, mInvitee)

	m, err := f.svc.AcceptTenantInvitation(withProject(mTestProject), mInviteeID, SessionSignIn{}, rawToken)
	require.NoError(t, err)
	assert.Equal(t, RoleAdmin, m.Role)
}

func setInviterRole(inviterID, role string) func(*testing.T, *membershipFixture) {
	return func(t *testing.T, f *membershipFixture) {
		t.Helper()
		f.seedMember(mTestProject, mTestTenant, inviterID, role)
	}
}

func removeInviter(inviterID string) func(*testing.T, *membershipFixture) {
	return func(t *testing.T, f *membershipFixture) {
		t.Helper()
		_, err := f.memberships.RemoveMembership(context.Background(), mTestProject, mTestTenant, inviterID)
		require.NoError(t, err)
	}
}

func suspendInviter(inviterID string) func(*testing.T, *membershipFixture) {
	return func(t *testing.T, f *membershipFixture) {
		t.Helper()
		_, _, err := f.memberships.SuspendMembership(context.Background(), mTestProject, mTestTenant, inviterID)
		require.NoError(t, err)
	}
}
