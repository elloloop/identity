package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/audit"
)

// withNonHumanBot adds "bot", a non-human identity of "proj" owned by "aide",
// to the operator fixture.
func (f *tenantOperatorFixture) withNonHumanBot(status string) *tenantOperatorFixture {
	f.users.set("proj", &User{ID: "bot", Name: "Builder", Status: status, Kind: UserKindNonHuman, OwnerUserID: "aide"})
	return f
}

// readsPolicy gives the service the reader of each project's policy, with
// "proj" allowing an admin role to a non-human identity or not.
func (f *tenantOperatorFixture) readsPolicy(allowAdminRoles bool) *tenantOperatorFixture {
	f.svc = f.svc.WithNonHumanIdentities(nil, nil, &fakeConsoleProjects{byID: map[string]*ResolvedProject{
		"proj": {ID: "proj", NonHumanIdentities: ProjectNonHumanIdentitiesConfig{AllowAdminRoles: allowAdminRoles}},
	}})
	return f
}

func (f *tenantOperatorFixture) addAdmin(userID, role string) (*TenantMembership, error) {
	return f.svc.AdminAddTenantAdmin(context.Background(), asAdmin(testAdminSecret), "proj", "t-2", userID, role, testOperatorIP, testOperatorUA)
}

func (f *tenantOperatorFixture) requireNoMembership(t *testing.T, userID, why string) {
	t.Helper()
	m, err := f.members.GetMembership(context.Background(), "proj", "t-2", userID)
	require.NoError(t, err)
	assert.Nil(t, m, why)
}

// A non-human identity is a tenant's admin only while the project it belongs
// to lets it hold an admin role: with allow_admin_roles off the operator's
// grant is refused, and nothing is written.
func TestAdminAddTenantAdmin_RefusesANonHumanIdentityWhileAdminRolesAreOff(t *testing.T) {
	t.Parallel()
	f := newTenantOperatorFixture(t, testAdminSecret).withNonHumanBot(StatusActive).readsPolicy(false)

	for role, refusal := range map[string]error{RoleAdmin: ErrIneligibleTenantAdmin, RoleOwner: ErrIneligibleTenantOwner} {
		_, err := f.addAdmin("bot", role)
		require.ErrorIs(t, err, refusal, role)
		f.requireNoMembership(t, "bot", role)
	}
	assert.Empty(t, f.records.byEvent(string(audit.EventTenantAdminAdded)))

	m, err := f.addAdmin("aide", RoleAdmin)
	require.NoError(t, err, "a human is not held to the setting")
	assert.Equal(t, RoleAdmin, m.Role)
}

// With the setting on a non-human identity may be an admin, but never the
// owner, which only an active human with a verified email may be.
func TestAdminAddTenantAdmin_AdmitsANonHumanIdentityAsAdminWhenAdminRolesAreOn(t *testing.T) {
	t.Parallel()
	f := newTenantOperatorFixture(t, testAdminSecret).withNonHumanBot(StatusActive).readsPolicy(true)

	_, err := f.addAdmin("bot", RoleOwner)
	require.ErrorIs(t, err, ErrIneligibleTenantOwner)
	f.requireNoMembership(t, "bot", "owner")

	m, err := f.addAdmin("bot", RoleAdmin)
	require.NoError(t, err)
	assert.Equal(t, RoleAdmin, m.Role)
}

// An identity that is not active is refused whatever the setting says.
func TestAdminAddTenantAdmin_RefusesAnInactiveNonHumanIdentity(t *testing.T) {
	t.Parallel()
	f := newTenantOperatorFixture(t, testAdminSecret).withNonHumanBot(StatusDeactivated).readsPolicy(true)

	_, err := f.addAdmin("bot", RoleAdmin)
	require.ErrorIs(t, err, ErrIneligibleTenantAdmin)
	f.requireNoMembership(t, "bot", "inactive")
}

// The setting read is the named project's own. A service that does not wire
// the policy reader, or whose reader does not know the project, refuses
// rather than guess.
func TestAdminAddTenantAdmin_NonHumanIdentityNeedsTheProjectPolicy(t *testing.T) {
	t.Parallel()
	unwired := newTenantOperatorFixture(t, testAdminSecret).withNonHumanBot(StatusActive)
	_, err := unwired.addAdmin("bot", RoleAdmin)
	require.ErrorIs(t, err, ErrIneligibleTenantAdmin)
	unwired.requireNoMembership(t, "bot", "no policy reader")

	unknown := newTenantOperatorFixture(t, testAdminSecret).withNonHumanBot(StatusActive)
	unknown.svc = unknown.svc.WithNonHumanIdentities(nil, nil, &fakeConsoleProjects{byID: map[string]*ResolvedProject{}})
	_, err = unknown.addAdmin("bot", RoleAdmin)
	require.ErrorIs(t, err, ErrNotFound)
	unknown.requireNoMembership(t, "bot", "project that does not resolve")
}
