package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/audit"
)

const nhiManagingTenant = "tenant-acme"

// tenantRoleReader answers UserTenantReader from the roles it is given, by
// tenant and user.
type tenantRoleReader map[[2]string]string

func (r tenantRoleReader) ListActiveTenantsForUser(context.Context, string, string, string) ([]*UserTenant, error) {
	return nil, nil
}

func (r tenantRoleReader) ListTenantRolesForUser(context.Context, string, string) ([]*TenantRole, error) {
	return nil, nil
}

func (r tenantRoleReader) GetActiveTenantForUser(_ context.Context, _, tenantID, userID, _ string) (*UserTenant, error) {
	role, ok := r[[2]string{tenantID, userID}]
	if !ok {
		return nil, nil
	}
	return &UserTenant{TenantID: tenantID, Role: role}, nil
}

// An owner's suspension, removal or reset by the tenant that manages it ends
// the owner's sessions and leaves the identities it owns, and their sessions,
// as they were (ADR-0025, D9).
func TestManagedOwnerStanding_LeavesItsNonHumanIdentitiesRunning(t *testing.T) {
	f := newNHIFixture(t)
	m := newManagedFixture(t)
	const ownerSID, identitySID = "managed-owner-session", "managed-identity-session"
	identity := seedNonHumanIdentity(f.repo, managedMemberID)
	f.session(t, ownerSID, managedMemberID, true)
	f.session(t, identitySID, identity.ID, true)

	// The store ends the account's own sessions, as the Postgres store does.
	endOwnerSessions := func() []string {
		require.NoError(t, f.repo.RevokeSessionsForUser(context.Background(), managedMemberID, f.now.UnixMilli()))
		return []string{ownerSID}
	}
	change := func(status string) *ManagedMemberChange {
		c := managedChange(status)
		c.RevokedSessionIDs = endOwnerSessions()
		return c
	}
	m.managed.suspend = func(_, _, _, _ string) (*ManagedMemberChange, error) {
		return change(MembershipStatusSuspended), nil
	}
	m.managed.remove = func(_, _, _, _ string) (*ManagedMemberChange, error) {
		return change(MembershipStatusActive), nil
	}
	m.managed.reset = func(r ManagedReset) (*ManagedResetDone, error) {
		done := &ManagedResetDone{
			User: &User{ID: managedMemberID, Email: managedAddress, Status: StatusInvited, ManagedByTenantID: ownTenant},
			Invitation: &TenantInvitation{
				ID: "inv-1", ProjectID: ssProject, TenantID: ownTenant, Email: managedAddress, InvitedBy: r.By,
				Role: RoleMember, Status: InvitationStatusPending, TokenOnlyInEmail: true, UserID: managedMemberID,
				DeliveryEmail: r.DeliveryEmail,
			},
			NoticeEmails: []string{managedAddress},
		}
		done.RevokedSessionIDs = endOwnerSessions()
		return done, nil
	}

	assertIdentityRunning := func(step string) {
		t.Helper()
		stored, err := f.repo.GetUser(context.Background(), identity.ID)
		require.NoError(t, err)
		assert.Equal(t, StatusActive, stored.Status, "%s: the identity stays active", step)
		assert.False(t, sessionRevoked(t, f.repo, identitySID), "%s: the identity's session stays live", step)
		assert.True(t, sessionRevoked(t, f.repo, ownerSID), "%s: the owner's own session ends", step)
	}
	ctx := managedProject(true, false)

	_, err := m.svc.SuspendTenantMember(ctx, ssOwnerID, SessionSignIn{}, ownTenant, managedMemberID, "", "")
	require.NoError(t, err)
	assertIdentityRunning("suspend")

	f.session(t, ownerSID+"-2", managedMemberID, true)
	_, err = m.svc.ResetManagedAccount(ctx, ssOwnerID, freshSignIn(), ownTenant, managedMemberID, managedDelivery, "", "")
	require.NoError(t, err)
	assert.False(t, sessionRevoked(t, f.repo, identitySID), "reset: the identity's session stays live")

	require.NoError(t, m.svc.RemoveTenantMember(ctx, ssOwnerID, SessionSignIn{}, ownTenant, managedMemberID, "", ""))
	assertIdentityRunning("remove")

	for _, event := range []audit.EventType{audit.EventTenantMemberSuspended, audit.EventTenantMemberRemoved, audit.EventManagedAccountReset} {
		for _, details := range m.audit.detailsOf(string(event)) {
			assert.NotContains(t, details, "non_human_identities_deactivated", string(event))
		}
	}
}

// The tenant that manages an owner's account may run the owner-scoped kill
// switch for the identities that owner owns, since suspending the owner no
// longer stops them. A stranger, a plain member of the tenant and an admin of
// another tenant may not, and nobody governs an owner no tenant manages.
func TestSuspendNonHumanIdentities_ManagingTenantGovernorsMayStopAManagedOwnersIdentities(t *testing.T) {
	f := newNHIFixture(t)
	tenantAdmin := seedHuman(f.repo, "tenant-admin@example.com")
	tenantOwner := seedHuman(f.repo, "tenant-owner@example.com")
	tenantMember := seedHuman(f.repo, "tenant-member@example.com")
	otherTenantAdmin := seedHuman(f.repo, "other-admin@example.com")
	f.repo.mu.Lock()
	f.owner.ManagedByTenantID = nhiManagingTenant
	f.repo.mu.Unlock()
	f.svc.WithTenantSelection(tenantRoleReader{
		{nhiManagingTenant, tenantAdmin.ID}:   RoleAdmin,
		{nhiManagingTenant, tenantOwner.ID}:   RoleOwner,
		{nhiManagingTenant, tenantMember.ID}:  RoleMember,
		{"tenant-other", otherTenantAdmin.ID}: RoleAdmin,
	})
	k := newNHIKey(t, false)
	f.enroll(t, k)
	token := f.signIn(t, k)

	for name, caller := range map[string]*User{"stranger": f.stranger, "tenant member": tenantMember, "other tenant's admin": otherTenantAdmin} {
		_, err := f.svc.SuspendNonHumanIdentities(f.ctx, f.human(caller, ""), f.owner.ID, "drill")
		assert.ErrorIs(t, err, ErrPermissionDenied, name)
	}
	assert.False(t, sessionRevoked(t, f.repo, token.Session.SID), "a refused switch stops nothing")
	assert.Zero(t, f.writer.countByEventType(string(audit.EventNonHumanIdentityKillSwitch)))

	ids, err := f.svc.SuspendNonHumanIdentities(f.ctx, f.human(tenantAdmin, ""), f.owner.ID, "drill")
	require.NoError(t, err)
	assert.Equal(t, []string{f.identity.ID}, ids)
	assert.True(t, sessionRevoked(t, f.repo, token.Session.SID))
	assert.Equal(t, 1, f.writer.countByEventTypeActorTarget(string(audit.EventNonHumanIdentitiesSuspended), tenantAdmin.ID, f.identity.ID),
		"each identity is recorded with the tenant admin as actor")
	details := f.writer.detailsOf(string(audit.EventNonHumanIdentityKillSwitch))
	require.Len(t, details, 1)
	assert.EqualValues(t, 1, details[0]["suspended"])
	assert.Equal(t, f.owner.ID, details[0]["owner_user_id"])

	_, err = f.svc.SuspendNonHumanIdentities(f.ctx, f.human(tenantOwner, ""), f.owner.ID, "drill")
	require.NoError(t, err, "an owner of the tenant may too")
	assert.Equal(t, 2, f.writer.countByEventType(string(audit.EventNonHumanIdentityKillSwitch)))

	_, err = f.svc.SuspendNonHumanIdentities(f.ctx, f.human(tenantAdmin, ""), "", "drill")
	assert.ErrorIs(t, err, ErrPermissionDenied, "the project's switch stays an admin's")

	f.repo.mu.Lock()
	f.owner.ManagedByTenantID = ""
	f.repo.mu.Unlock()
	_, err = f.svc.SuspendNonHumanIdentities(f.ctx, f.human(tenantAdmin, ""), f.owner.ID, "drill")
	assert.ErrorIs(t, err, ErrPermissionDenied, "an owner no tenant manages has no tenant governor")
}
