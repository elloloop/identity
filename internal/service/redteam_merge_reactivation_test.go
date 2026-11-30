package service

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt"
)

// Red-team reproductions for reactivation (ADR-0025 §8, §9, G9). Each test
// states the rule it holds the code to and FAILS while the defect is present.

// A kill switch is the project's stop on its identities (G9). A project admin
// runs it for the whole project; the owner of a suspended identity, a plain
// member, must not be able to bring it back on their own word.
//
// Defect: the kill switch stores nothing but StatusDeactivated, the same
// status an owner's own DeactivateNonHumanIdentity writes, so
// ReactivateNonHumanIdentity cannot tell who stopped the identity and lets its
// owner undo the admin's switch at once. The identity then signs in again
// with the key it had.
func TestRedteamMerge_OwnerUndoesTheProjectKillSwitch(t *testing.T) {
	f := newNHIFixture(t)
	k := newNHIKey(t, false)
	f.enroll(t, k)
	before := f.signIn(t, k)

	ids, err := f.svc.SuspendNonHumanIdentities(f.ctx, f.human(f.admin, nhiAdminSID), "", "incident: stop every identity")
	require.NoError(t, err)
	require.Equal(t, []string{f.identity.ID}, ids)
	require.True(t, sessionRevoked(t, f.repo, before.Session.SID), "the switch ended the identity's session")

	// The owner is a member, not an admin, and was not asked.
	require.Equal(t, RoleMember, f.owner.Role)
	err = f.svc.ReactivateNonHumanIdentity(f.ctx, f.human(f.owner, nhiOwnerSID), f.identity.ID)
	assert.Error(t, err, "an owner must not undo a project admin's kill switch")

	stored, getErr := f.repo.GetUser(f.ctx, f.identity.ID)
	require.NoError(t, getErr)
	assert.Equal(t, StatusDeactivated, stored.Status, "the identity the admin stopped must stay stopped")

	_, err = f.svc.SignInNonHumanIdentity(f.ctx, f.assertion(t, k, jwt.NonHumanIdentityAssertionType, nil), "203.0.113.5", "runtime/1")
	assert.ErrorIs(t, err, ErrNonHumanIdentityAssertionRefused, "the stopped identity must not sign in again")
}

// The operator's kill switch is undone the same way.
func TestRedteamMerge_OwnerUndoesTheOperatorsKillSwitch(t *testing.T) {
	f := newNHIFixture(t)
	_, err := f.svc.SuspendNonHumanIdentities(f.ctx, f.operator(), "", "incident")
	require.NoError(t, err)

	err = f.svc.ReactivateNonHumanIdentity(f.ctx, f.human(f.owner, nhiOwnerSID), f.identity.ID)
	assert.Error(t, err, "an owner must not undo the operator's kill switch")
}

// ADR-0025 §9: a tenant that manages an owner's account may run the
// owner-scoped kill switch for that owner's identities, because suspending the
// owner no longer stops them. The managed owner, still signed in, must not be
// able to switch them back on against the tenant that governs the account.
func TestRedteamMerge_ManagedOwnerUndoesItsTenantsKillSwitch(t *testing.T) {
	f := newNHIFixture(t)
	governor := seedHuman(f.repo, "tenant-admin@example.com")
	f.repo.mu.Lock()
	f.owner.ManagedByTenantID = nhiManagingTenant
	f.repo.mu.Unlock()
	f.svc.WithTenantSelection(tenantRoleReader{{nhiManagingTenant, governor.ID}: RoleAdmin})

	ids, err := f.svc.SuspendNonHumanIdentities(f.ctx, f.human(governor, ""), f.owner.ID, "the tenant stops this account's identities")
	require.NoError(t, err)
	require.Equal(t, []string{f.identity.ID}, ids)

	err = f.svc.ReactivateNonHumanIdentity(f.ctx, f.human(f.owner, nhiOwnerSID), f.identity.ID)
	assert.Error(t, err, "a managed owner must not undo its tenant's kill switch")
	assert.Zero(t, f.writer.countOutcomeByEventTypeActorTarget(string(audit.EventNonHumanIdentityReactivated), f.owner.ID, f.identity.ID, true))
	assert.Equal(t, 1, f.writer.countOutcomeByEventTypeActorTarget(string(audit.EventNonHumanIdentityReactivated), f.owner.ID, f.identity.ID, false), "the refusal is audited")
}

// A project admin's own DeactivateNonHumanIdentity of one identity is undone
// by its owner too: nothing records that someone above the owner stopped it.
func TestRedteamMerge_OwnerUndoesAnAdminsDeactivation(t *testing.T) {
	f := newNHIFixture(t)
	require.NoError(t, f.svc.DeactivateNonHumanIdentity(f.ctx, f.human(f.admin, nhiAdminSID), f.identity.ID, "compromised runtime"))

	err := f.svc.ReactivateNonHumanIdentity(f.ctx, f.human(f.owner, nhiOwnerSID), f.identity.ID)
	assert.Error(t, err, "an owner must not undo a project admin's deactivation")
}
