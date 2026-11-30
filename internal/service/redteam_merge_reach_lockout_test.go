package service

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Red-team reproductions for the reach rule of ADR-0025 §8 turned against the
// people it protects. Both tests FAIL while the defect is present.
//
// "Nobody widens the reach of an identity above them": to add a key to an
// identity, reactivate it, hand it on or widen its networks, a caller must
// hold at least the identity's role in every tenant where the identity is an
// admin (mayExtendReach). But an identity is added to a tenant by its id, by
// any owner or admin of that tenant, with no word from the identity's owner
// (AddNonHumanIdentityTenantMember), and the same tenant admin may then make
// it an admin there (SetTenantMemberRole) once the project's
// allow_admin_roles is on.
//
// So the owner or admin of any tenant, one they made for the purpose
// included, names somebody else's identity, makes it an admin of their tenant,
// and from then on its owner, and every project admin who is no admin of that
// tenant (a console member never is), can no longer reactivate it, enroll a
// key for it (every key expires, so the identity dies with its last one),
// transfer it or widen its networks. They are told only errReachAboveCaller.
// The stranger gained no authority over the identity; its owner and the
// project's admins lost theirs.

// reachLockout is the fixture's identity, owned by the fixture's owner, after
// the fixture's stranger added it to a tenant of their own and made it an
// admin there.
type reachLockout struct {
	*nhiFixture
	tenants *membershipFixture
	tenant  string
}

func newReachLockout(t *testing.T) *reachLockout {
	t.Helper()
	f := newNHIFixture(t)
	f.scope.NonHumanIdentities.AllowAdminRoles = true

	// The stranger's own tenant. The stranger is a plain member of the project
	// and holds nothing over the identity.
	l := &reachLockout{nhiFixture: f, tenants: newMembershipFixture(), tenant: "tenant-of-the-stranger"}
	l.tenants.svc.cfg.NonHumanIdentitiesEnabled = true
	l.tenants.memberships.tenants = l.tenants.tenants
	l.tenants.seedAdmin(nhiTestProject, l.tenant, f.stranger.ID)
	f.repo.mu.Lock()
	for _, u := range []*User{f.owner, f.admin, f.stranger, f.identity} {
		c := *u
		c.EmailVerified = true
		l.tenants.users.set(nhiTestProject, &c)
	}
	f.repo.mu.Unlock()
	f.svc.WithTenantSelection(l.tenants.memberships)
	f.svc.WithTenantReach(l.tenants.memberships)
	l.tenants.svc.WithNonHumanIdentityReach(f.svc)

	// Before: the owner runs its identity as it likes.
	owner := f.human(f.owner, nhiOwnerSID)
	require.NoError(t, f.svc.DeactivateNonHumanIdentity(f.ctx, owner, f.identity.ID, "maintenance"))
	require.NoError(t, f.svc.ReactivateNonHumanIdentity(f.ctx, owner, f.identity.ID))

	// The stranger can no longer add the owner's identity to their tenant:
	// that takes authority over the identity as well as over the tenant.
	_, err := l.tenants.svc.AddNonHumanIdentityTenantMember(f.ctx, HumanCaller(f.stranger.ID, SessionSignIn{}, "", ""), l.tenant, f.identity.ID)
	require.ErrorIs(t, err, ErrPermissionDenied, "a tenant admin with no authority over the identity adds it")

	// A role placed so before the rule held (or by any other path outside
	// it) is what the reach rule must not honour: the identity an admin of
	// the stranger's tenant, granted by the stranger.
	_, err = l.tenants.memberships.UpsertMembership(f.ctx, &TenantMembership{
		ProjectID: nhiTestProject, TenantID: l.tenant, UserID: f.identity.ID,
		Source: MembershipSourceAdded, Role: RoleAdmin, RoleGrantedBy: f.stranger.ID, Status: MembershipStatusActive,
	})
	require.NoError(t, err)
	return l
}

func TestRedteamMerge_AStrangersTenantRoleLocksOutTheOwnerAndProjectAdmins(t *testing.T) {
	l := newReachLockout(t)
	f := l.nhiFixture
	owner, admin := f.human(f.owner, nhiOwnerSID), f.human(f.admin, nhiAdminSID)
	newKey := func() NonHumanIdentityKeyRequest {
		return NonHumanIdentityKeyRequest{IdentityID: f.identity.ID, Name: "k", Algorithm: NonHumanIdentityKeyEdDSA, PublicKey: newNHIKey(t, true).der}
	}

	// The owner may still stop its identity, and can never start it again; nor
	// can a project admin.
	require.NoError(t, f.svc.DeactivateNonHumanIdentity(f.ctx, owner, f.identity.ID, "maintenance"))
	assert.NoError(t, f.svc.ReactivateNonHumanIdentity(f.ctx, owner, f.identity.ID),
		"the owner must still be able to reactivate its own identity")
	require.NoError(t, f.svc.DeactivateNonHumanIdentity(f.ctx, owner, f.identity.ID, "maintenance"))
	assert.NoError(t, f.svc.ReactivateNonHumanIdentity(f.ctx, admin, f.identity.ID),
		"a project admin must still be able to reactivate an identity of the project")

	_, err := f.svc.AddNonHumanIdentityKey(f.ctx, owner, newKey())
	assert.NoError(t, err, "the owner must still be able to enroll a key for its own identity")
	_, err = f.svc.AddNonHumanIdentityKey(f.ctx, admin, newKey())
	assert.NoError(t, err, "a project admin must still be able to enroll a key")
	_, err = f.svc.TransferNonHumanIdentity(f.ctx, admin, f.identity.ID, f.admin.ID)
	assert.NoError(t, err, "a project admin must still be able to hand the identity on")
}

// Neither the owner nor a project admin can take the identity out of the
// stranger's tenant or lower its role there, and a project admin no longer
// runs another tenant's kill switch. None of that is needed: whatever the
// stranger does with the membership (suspend it, restore it, admin role and
// all), the role they placed never holds back the owner or a project admin.
func TestRedteamMerge_TheTenantRoleLockoutOutlastsAProjectAdminsRemedy(t *testing.T) {
	l := newReachLockout(t)
	f := l.nhiFixture
	owner, admin := f.human(f.owner, nhiOwnerSID), f.human(f.admin, nhiAdminSID)

	for name, callerID := range map[string]string{"owner": f.owner.ID, "project admin": f.admin.ID} {
		assert.ErrorIs(t, l.tenants.svc.RemoveTenantMember(f.ctx, callerID, SessionSignIn{}, l.tenant, f.identity.ID, "", ""),
			ErrPermissionDenied, "%s: removing the identity from the stranger's tenant", name)
		_, err := l.tenants.svc.SetTenantMemberRole(f.ctx, callerID, SessionSignIn{}, l.tenant, f.identity.ID, RoleMember, "", "")
		assert.ErrorIs(t, err, ErrPermissionDenied, "%s: lowering its role in the stranger's tenant", name)
	}
	_, err := l.tenants.svc.SuspendNonHumanIdentityMemberships(f.ctx, admin, l.tenant, "undo the lockout")
	require.ErrorIs(t, err, ErrPermissionDenied, "a project admin runs another tenant's kill switch")

	ids, err := l.tenants.svc.SuspendNonHumanIdentityMemberships(f.ctx, HumanCaller(f.stranger.ID, SessionSignIn{}, "", ""), l.tenant, "")
	require.NoError(t, err)
	require.Equal(t, []string{f.identity.ID}, ids)
	require.NoError(t, f.svc.DeactivateNonHumanIdentity(f.ctx, owner, f.identity.ID, "maintenance"))
	require.NoError(t, f.svc.ReactivateNonHumanIdentity(f.ctx, owner, f.identity.ID))

	_, err = l.tenants.svc.RestoreTenantMember(f.ctx, f.stranger.ID, SessionSignIn{}, l.tenant, f.identity.ID, "", "")
	require.NoError(t, err, "the stranger restores the membership, admin role and all")

	require.NoError(t, f.svc.DeactivateNonHumanIdentity(f.ctx, owner, f.identity.ID, "maintenance"))
	assert.NoError(t, f.svc.ReactivateNonHumanIdentity(f.ctx, owner, f.identity.ID),
		"the owner must not be locked out again by the stranger's word")
	require.NoError(t, f.svc.DeactivateNonHumanIdentity(f.ctx, owner, f.identity.ID, "maintenance"))
	assert.NoError(t, f.svc.ReactivateNonHumanIdentity(f.ctx, admin, f.identity.ID),
		"nor a project admin")
}
