package service

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/audit"
)

const (
	reachTenant      = "tenant-acme"
	reachOtherTenant = "tenant-beta"
)

// reachTenants answers the reach rule's reads: held is every role a user
// holds in a tenant whatever its status (ListTenantRolesForUser), and active
// the roles that may act now, by tenant and user (GetActiveTenantForUser).
type reachTenants struct {
	held   map[string][]*TenantRole
	active map[[2]string]string
	err    error
}

func (r *reachTenants) hold(userID, tenantID, role, grantedBy string) {
	if r.held == nil {
		r.held = map[string][]*TenantRole{}
	}
	r.held[userID] = append(r.held[userID], &TenantRole{TenantID: tenantID, Role: role, RoleGrantedBy: grantedBy})
}

func (r *reachTenants) act(userID, tenantID, role string) {
	if r.active == nil {
		r.active = map[[2]string]string{}
	}
	r.active[[2]string{tenantID, userID}] = role
}

func (r *reachTenants) ListActiveTenantsForUser(context.Context, string, string, string) ([]*UserTenant, error) {
	return nil, errors.New("the reach rule does not read the active tenants of the identity")
}

func (r *reachTenants) ListTenantRolesForUser(_ context.Context, _, userID string) ([]*TenantRole, error) {
	return r.held[userID], r.err
}

func (r *reachTenants) GetActiveTenantForUser(_ context.Context, _, tenantID, userID, _ string) (*UserTenant, error) {
	role, ok := r.active[[2]string{tenantID, userID}]
	if !ok {
		return nil, nil
	}
	return &UserTenant{TenantID: tenantID, Role: role}, nil
}

// reachAs asks whether caller may widen the fixture's identity, as the add to
// a tenant does.
func (f *nhiFixture) reachAs(caller NonHumanIdentityCaller) error {
	_, err := f.svc.AuthorizeTenantMemberAdd(f.ctx, caller, f.identity.ID)
	return err
}

func (f *nhiFixture) setIdentityRole(role string) {
	f.repo.mu.Lock()
	defer f.repo.mu.Unlock()
	f.identity.Role = role
}

func (f *nhiFixture) allowAdminRoles(on bool) {
	f.scope.NonHumanIdentities = ProjectNonHumanIdentitiesConfig{AllowAdminRoles: on}
}

// The project's allow_admin_roles decides what an admin role lets an identity
// do, never who may widen it: an identity that holds the project's admin role
// is above a member who owns it whether the setting is on or off, so a key
// added while the setting is off does not outlive the setting being turned on.
func TestMayExtendReach_ComparesTheStoredProjectRole(t *testing.T) {
	for _, allowed := range []bool{false, true} {
		f := newNHIFixture(t)
		f.allowAdminRoles(allowed)
		f.setIdentityRole(RoleAdmin)

		err := f.reachAs(f.human(f.owner, nhiOwnerSID))
		assert.ErrorIs(t, err, errReachAboveCaller, "a member who owns an admin identity, allow_admin_roles=%v", allowed)
		assert.NoError(t, f.reachAs(f.human(f.admin, nhiAdminSID)), "a project admin, allow_admin_roles=%v", allowed)
		assert.NoError(t, f.reachAs(f.operator()), "the operator, allow_admin_roles=%v", allowed)
	}
}

// The identity's tenant roles are judged whether or not the project lets it
// use an admin role, and whatever the status of the membership that holds
// them: the owner must hold an active role at least as high in each tenant.
func TestMayExtendReach_JudgesEveryTenantRoleTheIdentityHolds(t *testing.T) {
	for _, allowed := range []bool{false, true} {
		f := newNHIFixture(t)
		f.allowAdminRoles(allowed)
		tenants := &reachTenants{}
		f.svc.WithTenantReach(tenants)
		tenants.hold(f.identity.ID, reachTenant, RoleAdmin, f.owner.ID)
		owner := f.human(f.owner, nhiOwnerSID)

		assert.ErrorIs(t, f.reachAs(owner), errReachAboveCaller, "an owner with no role in the tenant, allow_admin_roles=%v", allowed)
		tenants.act(f.owner.ID, reachTenant, RoleMember)
		assert.ErrorIs(t, f.reachAs(owner), errReachAboveCaller, "an owner who is only a member of it, allow_admin_roles=%v", allowed)
		tenants.act(f.owner.ID, reachTenant, RoleAdmin)
		assert.NoError(t, f.reachAs(owner), "an owner who is an admin of it, allow_admin_roles=%v", allowed)

		tenants.hold(f.identity.ID, reachOtherTenant, RoleOwner, f.owner.ID)
		assert.ErrorIs(t, f.reachAs(owner), errReachAboveCaller, "a second tenant, where the identity is an owner and the caller an admin, allow_admin_roles=%v", allowed)
		tenants.act(f.owner.ID, reachOtherTenant, RoleOwner)
		assert.NoError(t, f.reachAs(owner), "an owner of both, allow_admin_roles=%v", allowed)

		assert.NoError(t, f.reachAs(f.operator()), "the operator is held to none, allow_admin_roles=%v", allowed)
		assert.ErrorIs(t, f.reachAs(f.human(f.admin, nhiAdminSID)), errReachAboveCaller, "a project admin who is in neither tenant, allow_admin_roles=%v", allowed)
	}
}

// A role that is not above member never stands in a caller's way.
func TestMayExtendReach_IgnoresAMemberRole(t *testing.T) {
	f := newNHIFixture(t)
	tenants := &reachTenants{}
	f.svc.WithTenantReach(tenants)
	tenants.hold(f.identity.ID, reachTenant, RoleMember, f.admin.ID)

	assert.NoError(t, f.reachAs(f.human(f.owner, nhiOwnerSID)))
}

// A tenant admin the identity's owner has no standing with cannot take the
// identity out of the owner's reach by raising its role: a role counts against
// the owner only when the operator, the owner or a project admin granted it. A
// role with no recorded grantor, or one a stranger or a since demoted admin
// granted, does not; it still counts against every other caller.
func TestMayExtendReach_RoleProvenanceAgainstTheOwner(t *testing.T) {
	f := newNHIFixture(t)
	demoted := seedHuman(f.repo, "demoted@example.com")
	owner, projectAdmin := f.human(f.owner, nhiOwnerSID), f.human(f.admin, nhiAdminSID)

	for name, tc := range map[string]struct {
		grantedBy      string
		countsAgainstO bool
	}{
		"the operator":                     {OperatorActorID, true},
		"the owner":                        {f.owner.ID, true},
		"a project admin":                  {f.admin.ID, true},
		"a stranger":                       {f.stranger.ID, false},
		"an admin demoted since":           {demoted.ID, false},
		"an account that no longer exists": {"gone", false},
		"nobody on record":                 {"", false},
		"the identity itself":              {f.identity.ID, false},
	} {
		tenants := &reachTenants{}
		f.svc.WithTenantReach(tenants)
		tenants.hold(f.identity.ID, reachTenant, RoleAdmin, tc.grantedBy)

		err := f.reachAs(owner)
		if tc.countsAgainstO {
			assert.ErrorIs(t, err, errReachAboveCaller, "granted by "+name+" counts against an owner who is no admin of the tenant")
		} else {
			assert.NoError(t, err, "granted by "+name+" does not count against the owner")
		}
		assert.ErrorIs(t, f.reachAs(projectAdmin), errReachAboveCaller, "granted by "+name+" counts against a project admin who is no owner of the identity")
		assert.NoError(t, f.reachAs(f.operator()), name)
	}
}

// A grantor's standing is read when the rule is, not when the role was
// granted: a project admin demoted after granting a role no longer puts the
// identity beyond its owner.
func TestMayExtendReach_ReadsTheGrantorsStandingNow(t *testing.T) {
	f := newNHIFixture(t)
	tenants := &reachTenants{}
	f.svc.WithTenantReach(tenants)
	tenants.hold(f.identity.ID, reachTenant, RoleAdmin, f.admin.ID)
	owner := f.human(f.owner, nhiOwnerSID)

	assert.ErrorIs(t, f.reachAs(owner), errReachAboveCaller)
	f.repo.mu.Lock()
	f.admin.Role = RoleMember
	f.repo.mu.Unlock()
	assert.NoError(t, f.reachAs(owner), "the grantor is no admin now")
}

// A console member holds no account in the project, so an identity with an
// elevated tenant role, whatever the status of its membership or who granted
// it, is beyond the console's reach; only the operator widens it.
func TestMayExtendReach_ConsoleStopsAtAnyElevatedTenantRole(t *testing.T) {
	f := newNHIFixture(t)
	tenants := &reachTenants{}
	f.svc.WithTenantReach(tenants)
	console := consoleAccountCaller(consolePrincipal{accountID: "console-1", projectRole: ProjectRoleOwner, sessionLive: true, secondFactor: true}, SessionSignIn{}, "198.51.100.7", "test")

	_, err := f.svc.AuthorizeTenantMemberAdd(f.ctx, console, f.identity.ID)
	require.NoError(t, err, "no tenant role, no obstacle")
	tenants.hold(f.identity.ID, reachTenant, RoleAdmin, "")
	_, err = f.svc.AuthorizeTenantMemberAdd(f.ctx, console, f.identity.ID)
	assert.ErrorIs(t, err, errReachAboveCaller)
	assert.NoError(t, f.reachAs(f.operator()))
}

// With no reader of tenants, a build with no tenants, no identity holds a
// tenant role and the rule has none to judge; a reader that fails refuses.
func TestMayExtendReach_TenantReadsFailClosed(t *testing.T) {
	f := newNHIFixture(t)
	owner := f.human(f.owner, nhiOwnerSID)

	assert.NoError(t, f.reachAs(owner), "a build with no tenants")
	f.svc.WithTenantReach(&reachTenants{err: errors.New("store down")})
	assert.ErrorContains(t, f.reachAs(owner), "store down")
}

// A caller with no authority over the id is refused the same way, and the
// refusal audited the same, whether it names another's identity, a human or
// nothing; the operator, who may read every account, is told when there is
// none.
func TestAuthorizeTenantReach_RefusalIsNoOracle(t *testing.T) {
	f := newNHIFixture(t)
	stranger := f.human(f.stranger, "stranger-session")
	f.session(t, "stranger-session", f.stranger.ID, true)

	var errs []string
	for _, id := range []string{f.identity.ID, f.owner.ID, "no-such-account"} {
		_, err := f.svc.AuthorizeTenantMemberAdd(f.ctx, stranger, id)
		require.ErrorIs(t, err, ErrPermissionDenied, id)
		errs = append(errs, err.Error())
	}
	assert.Equal(t, []string{errs[0], errs[0], errs[0]}, errs)
	assert.Equal(t, 3, f.writer.countByEventTypeActorTarget(string(audit.EventTenantMemberAdded), f.stranger.ID, f.identity.ID)+
		f.writer.countByEventTypeActorTarget(string(audit.EventTenantMemberAdded), f.stranger.ID, f.owner.ID)+
		f.writer.countByEventTypeActorTarget(string(audit.EventTenantMemberAdded), f.stranger.ID, "no-such-account"),
		"each refusal is audited against what was asked")
	for _, d := range f.writer.detailsOf(string(audit.EventTenantMemberAdded)) {
		assert.Equal(t, "not_permitted", d["step"])
	}

	_, err := f.svc.AuthorizeTenantMemberAdd(f.ctx, f.operator(), "no-such-account")
	assert.ErrorIs(t, err, ErrNotFound)
}

// Raising a role is judged as adding is, and audited as a role change.
func TestAuthorizeTenantRoleRaise_RefusesAndAuditsAStranger(t *testing.T) {
	f := newNHIFixture(t)
	f.session(t, "stranger-session", f.stranger.ID, true)

	_, err := f.svc.AuthorizeTenantRoleRaise(f.ctx, f.human(f.stranger, "stranger-session"), f.identity.ID)
	require.ErrorIs(t, err, ErrPermissionDenied)
	assert.Equal(t, 1, f.writer.countByEventTypeActorTarget(string(audit.EventTenantMemberRoleChanged), f.stranger.ID, f.identity.ID))

	got, err := f.svc.AuthorizeTenantRoleRaise(f.ctx, f.human(f.owner, nhiOwnerSID), f.identity.ID)
	require.NoError(t, err)
	assert.Equal(t, f.identity.ID, got.ID)
}
