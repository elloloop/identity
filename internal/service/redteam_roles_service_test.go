package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
)

// Reproductions of the role defects found in the v6.0.0 review that show at
// the service layer. Each FAILS while its defect is present.

// assignableRole is "the one rule for the project role an account is given":
// nobody gives a role above the one they act with. It ranks the role as the
// caller wrote it and only then trims and lowers it, and roleRank ranks a
// name it does not know as a member. So a role written with a space passes
// the rank check as a member's and is stored as admin. Every actor that
// reaches the rule today acts as an admin or above, so nothing exploits it
// yet; the rule itself does not hold.
func TestRedTeamRoles_AssignableRoleRanksTheRoleBeforeNormalizingIt(t *testing.T) {
	member := accountActor{id: "u-member", role: RoleMember}
	_, err := member.assignableRole(RoleAdmin)
	require.ErrorIs(t, err, ErrPermissionDenied, "the rule holds for the canonical spelling")

	for _, role := range []string{" admin", "admin ", "\tAdmin\n"} {
		got, err := member.assignableRole(role)
		assert.ErrorIs(t, err, ErrPermissionDenied, "a member gave %q, stored as %q", role, got)
	}
}

// "It never moves the tenant's ownership" and "the service refuses the
// human-only calls to an identity as well, should one ever be reached"
// (ADR-0025 §7, §8). VerifyDomain is off the identity's allowlist, so the
// gate refuses it on the wire; the domain service itself admits a non-human
// tenant admin and VerifyDomain then makes it the tenant's owner.
func TestRedTeamRoles_DomainServiceMakesANonHumanTenantAdminAnOwner(t *testing.T) {
	const bot = "user-bot"
	domains, tenants, members := newFakeDomainStore(), newFakeTenantStore(), newFakeMembershipStore()
	resolver := &fakeDNSResolver{records: map[string][]string{}}
	repo := newFakeRepo()
	repo.users[bot] = &User{ID: bot, Kind: UserKindNonHuman, OwnerUserID: "user-owner", Role: RoleMember, Status: StatusActive}
	svc := NewDomainService(domains, tenants, members, resolver, &config.Config{}, nil).WithAccounts(repo)
	ctx := WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{
		EmailDelivery:      testHostMail,
		ProjectID:          testProject,
		NonHumanIdentities: ProjectNonHumanIdentitiesConfig{AllowAdminRoles: true},
	}))

	tenants.put(&Tenant{ID: testTenant, ProjectID: testProject, Status: TenantStatusClaimed})
	for user, role := range map[string]string{"user-owner": RoleOwner, bot: RoleAdmin} {
		_, err := members.UpsertMembership(ctx, &TenantMembership{
			ProjectID: testProject, TenantID: testTenant, UserID: user,
			Source: MembershipSourceAdded, Role: role, Status: MembershipStatusActive,
		})
		require.NoError(t, err)
	}

	created, err := svc.CreateDomain(ctx, bot, SessionSignIn{}, testTenant, testDomain, DomainVerificationDNSTXT)
	if err == nil {
		resolver.records[created.TXTName] = []string{created.TXTValue}
		_, err = svc.VerifyDomain(ctx, bot, SessionSignIn{}, created.Domain.ID)
	}
	assert.ErrorIs(t, err, ErrPermissionDenied, "the domain service served a non-human identity")
	m, err := members.GetMembership(ctx, testProject, testTenant, bot)
	require.NoError(t, err)
	assert.Equal(t, RoleAdmin, m.Role, "a non-human identity became the tenant's owner")
}
