package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// adminRolesOn is a request in ssProject whose project lets a non-human
// identity hold an admin role.
func adminRolesOn() context.Context {
	return WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{
		EmailDelivery:      testHostMail,
		ProjectID:          ssProject,
		Access:             ProjectAccessConfig{Mode: AccessModeOpen},
		NonHumanIdentities: ProjectNonHumanIdentitiesConfig{AllowAdminRoles: true},
	}))
}

// seedIdentity makes an active identity owned by ownerID a member of
// ownTenant.
func (f *roleFixture) seedIdentity(id, ownerID string) {
	f.users.set(ssProject, &User{ID: id, Kind: UserKindNonHuman, OwnerUserID: ownerID, Status: StatusActive})
	f.seed(id, MembershipSourceAdded, RoleMember, MembershipStatusActive)
}

// An admin of a tenant is not by that someone to every identity in it:
// raising an identity above member takes the authority over it that widening
// its reach asks for as well, and a tenant admin who is not its owner is
// refused, with nothing changed and the refusal on the record.
func TestSetTenantMemberRole_RaisingAnIdentityNeedsAuthorityOverIt(t *testing.T) {
	f := newRoleFixture()
	f.human("user-admin", RoleAdmin, MembershipStatusActive)
	f.seedIdentity("bot", ssOtherID)

	_, err := f.svc.SetTenantMemberRole(adminRolesOn(), "user-admin", SessionSignIn{}, ownTenant, "bot", RoleAdmin, "", "")
	require.ErrorIs(t, err, ErrPermissionDenied)
	assert.Equal(t, RoleMember, f.membership(t, "bot").Role)
	f.requireRefused(t, "user-admin", "bot", "no_authority_over_identity")
	assert.Zero(t, f.audit.countByEventType(roleChangedEvent))

	_, err = f.svc.SetTenantMemberRole(adminRolesOn(), ssOwnerID, SessionSignIn{}, ownTenant, "bot", RoleAdmin, "", "")
	require.ErrorIs(t, err, ErrPermissionDenied, "a tenant owner who does not own the identity is no one to it either")
	assert.Equal(t, RoleMember, f.membership(t, "bot").Role)
}

// The identity's owner, who also governs the tenant, raises it, and the
// membership records who did.
func TestSetTenantMemberRole_TheIdentitysOwnerRaisesItAndIsRecorded(t *testing.T) {
	f := newRoleFixture()
	f.seedIdentity("bot", ssOwnerID)

	got, err := f.svc.SetTenantMemberRole(adminRolesOn(), ssOwnerID, SessionSignIn{}, ownTenant, "bot", RoleAdmin, "", "")
	require.NoError(t, err)
	assert.Equal(t, RoleAdmin, got.Role)
	assert.Equal(t, ssOwnerID, got.RoleGrantedBy)
	assert.Equal(t, ssOwnerID, f.membership(t, "bot").RoleGrantedBy)
	assert.Equal(t, 1, f.audit.countByEventTypeActorTarget(roleChangedEvent, ssOwnerID, "bot"))
}

// Only a raise above member asks for the authority: any admin of the tenant
// may make an identity a member again, which narrows it, and the authority is
// not asked for a human.
func TestSetTenantMemberRole_OnlyARaiseAsksForTheAuthority(t *testing.T) {
	f := newRoleFixture()
	reach := newOwnerReach(f.users, ssProject)
	f.svc.WithNonHumanIdentityReach(reach)
	f.human("user-admin", RoleAdmin, MembershipStatusActive)
	f.seedIdentity("bot", ssOtherID)
	f.seed("bot", MembershipSourceAdded, RoleAdmin, MembershipStatusActive)

	got, err := f.svc.SetTenantMemberRole(adminRolesOn(), "user-admin", SessionSignIn{}, ownTenant, "bot", RoleMember, "", "")
	require.NoError(t, err, "a tenant admin may cut an identity back to a member")
	assert.Equal(t, RoleMember, got.Role)
	assert.Equal(t, "user-admin", got.RoleGrantedBy)
	f.human("user-human", RoleMember, MembershipStatusActive)
	_, err = f.svc.SetTenantMemberRole(adminRolesOn(), "user-admin", SessionSignIn{}, ownTenant, "user-human", RoleAdmin, "", "")
	require.NoError(t, err)
	assert.Empty(t, reach.asked, "neither asked who has authority over an identity")
}

// Without the authority wired, no identity is raised.
func TestSetTenantMemberRole_RaisingAnIdentityIsRefusedWithoutTheAuthority(t *testing.T) {
	f := newRoleFixture()
	f.svc.reach = nil
	f.seedIdentity("bot", ssOwnerID)

	_, err := f.svc.SetTenantMemberRole(adminRolesOn(), ssOwnerID, SessionSignIn{}, ownTenant, "bot", RoleAdmin, "", "")
	require.ErrorIs(t, err, ErrServiceUnavailable)
	assert.Equal(t, RoleMember, f.membership(t, "bot").Role)
}

// The project's allow_admin_roles still governs whether an identity may be an
// admin at all, on top of the authority over it.
func TestSetTenantMemberRole_AnIdentityIsNoAdminWhileTheProjectDoesNotAllowIt(t *testing.T) {
	f := newRoleFixture()
	f.seedIdentity("bot", ssOwnerID)

	_, err := f.setRole(ssOwnerID, "bot", RoleAdmin)
	assert.ErrorContains(t, err, "does not let a non-human identity be an admin")
	assert.Equal(t, RoleMember, f.membership(t, "bot").Role)
}

// A promotion records who made it as the role's grantor, so the reach rule
// can tell a project admin's grant from a stranger's.
func TestSetTenantMemberRole_RecordsWhoGrantedTheRole(t *testing.T) {
	f := newRoleFixture()

	got, err := f.setRole(ssOwnerID, ssOtherID, RoleAdmin)
	require.NoError(t, err)
	assert.Equal(t, ssOwnerID, got.RoleGrantedBy)
	assert.Equal(t, ssOwnerID, f.membership(t, ssOtherID).RoleGrantedBy)
}
