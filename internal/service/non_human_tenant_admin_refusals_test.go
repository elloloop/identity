package service

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/audit"
)

// A non-human identity that is a tenant's admin acts on the tenant's human
// members as a human admin does, except that it never gives a role above
// member and never issues a credential: whoever runs it would otherwise hold
// a human's sign-in, outside every rule that holds a non-human identity.

const (
	refusalBotID   = "user-tenant-admin-bot"
	refusalHumanID = "user-tenant-member"
)

// nonHumanAdminScope is a request in project that lets a non-human identity
// hold an admin role, with access as given.
func nonHumanAdminScope(project string, access ProjectAccessConfig) context.Context {
	if access.Mode == "" {
		access.Mode = AccessModeOpen
	}
	return WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{
		EmailDelivery: testHostMail,
		ProjectID:     project, Access: access,
		NonHumanIdentities: ProjectNonHumanIdentitiesConfig{AllowAdminRoles: true},
	}))
}

func nonHumanTenantAdmin(ownerID string) *User {
	return &User{ID: refusalBotID, Kind: UserKindNonHuman, OwnerUserID: ownerID, Role: RoleAdmin, Status: StatusActive}
}

// The managed account's set-up link, created or sent again to a new
// delivery address (both CreateManagedSetupInvitation), is a human's
// credential: a non-human admin issues none, and the refusal is audited.
func TestCreateManagedSetupInvitation_NonHumanAdminIssuesNoSetUpLink(t *testing.T) {
	f, w := managedMembershipFixture(&managedSetupsMock{create: func(ManagedSetup) (*ManagedSetupIssued, error) {
		t.Fatal("a non-human admin's set-up reached the store")
		return nil, nil
	}})
	f.seedMember(mTestProject, mTestTenant, refusalBotID, RoleAdmin)
	f.users.set(mTestProject, nonHumanTenantAdmin(mAdminID))

	_, err := f.svc.CreateManagedSetupInvitation(nonHumanAdminScope(mTestProject, admitted()), refusalBotID, SessionSignIn{}, annRequest(), "203.0.113.1", "ua")
	require.ErrorIs(t, err, ErrPermissionDenied)
	assert.Equal(t, 1, w.countByEventTypeAndDetail(string(audit.EventTenantAdminRefused), "reason", "non_human_credential"))
	assert.Zero(t, f.mailer.count(), "no link was sent")
}

// A managed account's reset sends a new set-up link to the address its
// caller names: a non-human admin resets nothing.
func TestResetManagedAccount_NonHumanAdminResetsNothing(t *testing.T) {
	f := newManagedFixture(t)
	f.users.set(ssProject, nonHumanTenantAdmin(ssOwnerID))
	_, err := f.members.UpsertMembership(context.Background(), &TenantMembership{
		ProjectID: ssProject, TenantID: ownTenant, UserID: refusalBotID, Source: MembershipSourceInvited, Role: RoleAdmin, Status: MembershipStatusActive,
	})
	require.NoError(t, err)

	fresh := SessionSignIn{AuthTimeSec: time.Now().Unix(), SessionID: "sid-bot"}
	ctx := nonHumanAdminScope(ssProject, ProjectAccessConfig{AdmitManagedAccounts: true})
	_, err = f.svc.ResetManagedAccount(ctx, refusalBotID, fresh, ownTenant, managedMemberID, managedDelivery, "203.0.113.7", "ua")
	require.ErrorIs(t, err, ErrPermissionDenied)
	assert.Equal(t, 1, f.audit.countByEventTypeAndDetail(string(audit.EventTenantAdminRefused), "reason", "non_human_credential"))
	assert.Empty(t, f.mailer.sent, "no link was sent")
}

// SetTenantMemberRole gives the role it sets: a non-human admin may make an
// admin a member, but makes nobody an admin, and a human admin still may.
func TestSetTenantMemberRole_NonHumanAdminGivesNoRoleAboveMember(t *testing.T) {
	f := newInvitationRoleFixture(t)
	f.seedMember(mTestProject, mTestTenant, refusalHumanID, RoleMember)
	f.users.set(mTestProject, &User{ID: refusalHumanID, Email: "member@acme.com", EmailVerified: true, Status: StatusActive})

	_, err := f.svc.SetTenantMemberRole(f.ctx, invBotID, SessionSignIn{}, mTestTenant, refusalHumanID, RoleAdmin, "", "")
	require.ErrorIs(t, err, ErrPermissionDenied, "a non-human admin promoting a human")
	assert.Equal(t, 1, f.audit.countByEventTypeAndDetail(string(audit.EventTenantAdminRefused), "reason", "non_human_grant"))

	m, err := f.svc.SetTenantMemberRole(f.ctx, invBotID, SessionSignIn{}, mTestTenant, mAdminID, RoleMember, "", "")
	require.NoError(t, err, "a non-human admin may still make an admin a member")
	assert.Equal(t, RoleMember, m.Role)

	m, err = f.svc.SetTenantMemberRole(f.ctx, invOwnerID, SessionSignIn{}, mTestTenant, refusalHumanID, RoleAdmin, "", "")
	require.NoError(t, err, "a human owner promotes a member")
	assert.Equal(t, RoleAdmin, m.Role)
}

// Every project role an account is given passes assignableRole: a non-human
// identity gives none above member, whatever role it holds, and a human gives
// none above their own.
func TestAssignableRole_NonHumanGivesNoRoleAboveMember(t *testing.T) {
	bot := accountActor{id: "bot", nonHuman: true, role: RoleAdmin}
	_, err := bot.assignableRole(RoleAdmin)
	require.ErrorIs(t, err, ErrPermissionDenied)
	for _, role := range []string{"", RoleMember, roleGuest} {
		_, err = bot.assignableRole(role)
		require.NoError(t, err, "a non-human admin giving %q", role)
	}

	human := accountActor{id: "admin", role: RoleAdmin}
	got, err := human.assignableRole(RoleAdmin)
	require.NoError(t, err)
	assert.Equal(t, RoleAdmin, got)
	member := accountActor{id: "member", role: RoleMember}
	_, err = member.assignableRole(RoleAdmin)
	require.ErrorIs(t, err, ErrPermissionDenied, "a human gives no role above their own")
}
