package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/audit"
)

const operatorSecret = "operator-secret-for-identities"

// operatorIdentityFixture is the operator's surface over the identities of
// testUsersProject: the project's own accounts and stores, and a tenant of
// another project the tenant calls reach through a membership service.
type operatorIdentityFixture struct {
	*nhiConsoleFixture
	admin   *ControlPlaneAdminService
	tenants *tenantIdentityFixture
}

func newOperatorIdentityFixture(t *testing.T) *operatorIdentityFixture {
	t.Helper()
	f := newNonHumanIdentityConsoleFixture(t)
	tenants := newTenantIdentityFixture(t)
	f.addProject(mTestProject, ProjectAccessConfig{Mode: AccessModeOpen})
	admin := NewControlPlaneAdminService(operatorSecret, false, nil, newFakeControlPlaneStore(), newFakeTenantStore(), newFakeMembershipStore(), nil, nil, nil, nil, nil, zap.NewNop()).
		WithNonHumanIdentities(f.auth, tenants.svc, f.projects)
	return &operatorIdentityFixture{nhiConsoleFixture: f, admin: admin, tenants: tenants}
}

func (f *operatorIdentityFixture) call() OperatorCall {
	return OperatorCall{
		Credentials: OperatorCredentials{AdminSecret: operatorSecret},
		ProjectID:   testUsersProject, IP: "203.0.113.50", UserAgent: "operator-cli",
	}
}

// The operator takes every action on a project's identities that the
// project's own owners take, in the project the call names, and each is
// recorded under the operator.
func TestAdminNonHumanIdentities_OperatorManagesAnIdentity(t *testing.T) {
	f := newOperatorIdentityFixture(t)
	ctx := context.Background()
	call := f.call()

	created, err := f.admin.AdminCreateNonHumanIdentity(ctx, call, "Builder", "", testIdentityOwner, "")
	require.NoError(t, err)
	assert.Equal(t, testIdentityOwner, created.OwnerUserID)
	assert.True(t, created.IsNonHumanIdentity())

	listed, err := f.admin.AdminListNonHumanIdentities(ctx, call, testIdentityOwner)
	require.NoError(t, err)
	ids := make([]string, 0, len(listed))
	for _, identity := range listed {
		ids = append(ids, identity.ID)
		assert.NotNil(t, identity.NonHumanIdentityState, "the listing carries each identity's state")
	}
	assert.ElementsMatch(t, []string{f.identity.ID, created.ID}, ids)

	got, err := f.admin.AdminGetNonHumanIdentity(ctx, call, created.ID)
	require.NoError(t, err)
	assert.Equal(t, created.ID, got.ID)
	assert.NotNil(t, got.NonHumanIdentityState)

	updated, err := f.admin.AdminUpdateNonHumanIdentity(ctx, call, created.ID, "Renamed", "")
	require.NoError(t, err)
	assert.Equal(t, "Renamed", updated.Name)

	withRole, err := f.admin.AdminSetNonHumanIdentityRole(ctx, call, created.ID, RoleMember)
	require.NoError(t, err)
	assert.Equal(t, RoleMember, withRole.Role)

	confined, err := f.admin.AdminSetNonHumanIdentityAllowedNetworks(ctx, call, created.ID, []string{"203.0.113.0/24"})
	require.NoError(t, err)
	require.NotNil(t, confined.NonHumanIdentityState)
	assert.Equal(t, []string{"203.0.113.0/24"}, confined.NonHumanIdentityState.AllowedNetworks)

	key, err := f.admin.AdminAddNonHumanIdentityKey(ctx, call, NonHumanIdentityKeyRequest{
		IdentityID: created.ID, Name: "ci", Algorithm: NonHumanIdentityKeyEdDSA, PublicKey: f.publicKeyUnchecked(),
	})
	require.NoError(t, err)
	keys, err := f.admin.AdminListNonHumanIdentityKeys(ctx, call, created.ID)
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.Equal(t, key.ID, keys[0].ID)
	revoked, err := f.admin.AdminRevokeNonHumanIdentityKey(ctx, call, created.ID, key.ID, NonHumanIdentityKeyCompromised)
	require.NoError(t, err)
	assert.NotZero(t, revoked.RevokedAtMs, "the key is revoked")
	assert.Equal(t, NonHumanIdentityKeyCompromised, revoked.RevocationReason)

	sessions, err := f.admin.AdminListNonHumanIdentitySessions(ctx, call, created.ID)
	require.NoError(t, err)
	assert.Empty(t, sessions)
	ended, err := f.admin.AdminRevokeNonHumanIdentitySessions(ctx, call, created.ID, "")
	require.NoError(t, err)
	assert.Zero(t, ended)

	require.NoError(t, f.admin.AdminDeactivateNonHumanIdentity(ctx, call, created.ID, "leaked"))
	assert.Equal(t, StatusDeactivated, f.storeStatus(created.ID))
	require.NoError(t, f.admin.AdminReactivateNonHumanIdentity(ctx, call, created.ID))
	assert.Equal(t, StatusActive, f.storeStatus(created.ID))

	offered, err := f.admin.AdminTransferNonHumanIdentity(ctx, call, created.ID, testIdentityPeer)
	require.NoError(t, err)
	assert.Equal(t, created.ID, offered.ID)

	suspended, err := f.admin.AdminSuspendNonHumanIdentities(ctx, call, NonHumanIdentitySuspension{Project: true, Reason: "incident"})
	require.NoError(t, err)
	assert.Contains(t, suspended, f.identity.ID)
	assert.Equal(t, StatusDeactivated, f.storeStatus(f.identity.ID))

	require.NoError(t, f.admin.AdminDeleteNonHumanIdentity(ctx, call, created.ID))
	_, err = f.admin.AdminGetNonHumanIdentity(ctx, call, created.ID)
	assert.ErrorIs(t, err, ErrNotFound)

	assert.Equal(t, 1, f.audit.countByEventType(string(audit.EventNonHumanIdentityKillSwitch)))
	require.NotEmpty(t, f.audit.actors)
	for i, actor := range f.audit.actors {
		assert.Equal(t, OperatorActorID, actor, "%s is recorded under the operator", f.audit.events[i])
	}
}

// The effective role an operator call reports is the one the identity acts
// with in the project the call names, whichever project the request itself
// resolved to.
func TestAdminNonHumanIdentities_EffectiveRoleIsTheNamedProjects(t *testing.T) {
	describers := map[string]func(f *operatorIdentityFixture, ctx context.Context) (*User, error){
		"get": func(f *operatorIdentityFixture, ctx context.Context) (*User, error) {
			return f.admin.AdminGetNonHumanIdentity(ctx, f.call(), f.identity.ID)
		},
		"list": func(f *operatorIdentityFixture, ctx context.Context) (*User, error) {
			listed, err := f.admin.AdminListNonHumanIdentities(ctx, f.call(), testIdentityOwner)
			if err != nil {
				return nil, err
			}
			if len(listed) != 1 {
				t.Fatalf("listed %d identities, want 1", len(listed))
			}
			return listed[0], nil
		},
		"update": func(f *operatorIdentityFixture, ctx context.Context) (*User, error) {
			return f.admin.AdminUpdateNonHumanIdentity(ctx, f.call(), f.identity.ID, "Renamed", "")
		},
		"transfer": func(f *operatorIdentityFixture, ctx context.Context) (*User, error) {
			return f.admin.AdminTransferNonHumanIdentity(ctx, f.call(), f.identity.ID, testIdentityPeer)
		},
		"set allowed networks": func(f *operatorIdentityFixture, ctx context.Context) (*User, error) {
			return f.admin.AdminSetNonHumanIdentityAllowedNetworks(ctx, f.call(), f.identity.ID, []string{"203.0.113.0/24"})
		},
	}
	allowing := ProjectNonHumanIdentitiesConfig{AllowAdminRoles: true}
	cases := []struct {
		name          string
		named, others ProjectNonHumanIdentitiesConfig
		want          string
	}{
		{"named project forbids admin roles, the request's allows", ProjectNonHumanIdentitiesConfig{}, allowing, RoleMember},
		{"named project allows admin roles, the request's forbids", allowing, ProjectNonHumanIdentitiesConfig{}, RoleAdmin},
	}
	for op, describe := range describers {
		for _, tc := range cases {
			t.Run(op+"/"+tc.name, func(t *testing.T) {
				f := newOperatorIdentityFixture(t)
				f.target.mu.Lock()
				f.target.users[f.identity.ID].Role = RoleAdmin
				f.target.mu.Unlock()
				f.projects.byID[testUsersProject].NonHumanIdentities = tc.named
				requestCtx := WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{EmailDelivery: testHostMail, ProjectID: testOtherProject, NonHumanIdentities: tc.others}))

				got, err := describe(f, requestCtx)

				require.NoError(t, err)
				assert.Equal(t, RoleAdmin, got.Role, "the stored role is untouched")
				assert.Equal(t, tc.want, got.EffectiveRole)
			})
		}
	}
}

// An admin role given by the operator is reported as the named project acts on
// it, even when the project the request resolved to forbids admin roles.
func TestAdminNonHumanIdentities_SetRoleReportsTheNamedProjectsEffectiveRole(t *testing.T) {
	f := newOperatorIdentityFixture(t)
	f.projects.byID[testUsersProject].NonHumanIdentities = ProjectNonHumanIdentitiesConfig{AllowAdminRoles: true}
	requestCtx := WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{EmailDelivery: testHostMail, ProjectID: testOtherProject}))

	got, err := f.admin.AdminSetNonHumanIdentityRole(requestCtx, f.call(), f.identity.ID, RoleAdmin)

	require.NoError(t, err)
	assert.Equal(t, RoleAdmin, got.EffectiveRole)
}

// A call is refused before it reaches a project when it is not the operator's,
// and the project it names must exist.
func TestAdminNonHumanIdentities_Admission(t *testing.T) {
	f := newOperatorIdentityFixture(t)
	ctx := context.Background()

	wrongSecret := f.call()
	wrongSecret.Credentials.AdminSecret = "not-the-secret"
	_, err := f.admin.AdminListNonHumanIdentities(ctx, wrongSecret, testIdentityOwner)
	assert.ErrorIs(t, err, ErrPermissionDenied)

	noProject := f.call()
	noProject.ProjectID = "  "
	_, err = f.admin.AdminListNonHumanIdentities(ctx, noProject, testIdentityOwner)
	assert.ErrorIs(t, err, ErrInvalidArgument)

	unknown := f.call()
	unknown.ProjectID = "no-such-project"
	_, err = f.admin.AdminListNonHumanIdentities(ctx, unknown, testIdentityOwner)
	assert.ErrorIs(t, err, ErrNotFound)

	unwired := NewControlPlaneAdminService(operatorSecret, false, nil, newFakeControlPlaneStore(), newFakeTenantStore(), newFakeMembershipStore(), nil, nil, nil, nil, nil, zap.NewNop())
	_, err = unwired.AdminListNonHumanIdentities(ctx, f.call(), testIdentityOwner)
	assert.ErrorIs(t, err, ErrUnimplemented, "without the identity services the surface is not offered")

	disabled := NewControlPlaneAdminService("", false, nil, newFakeControlPlaneStore(), newFakeTenantStore(), newFakeMembershipStore(), nil, nil, nil, nil, nil, zap.NewNop())
	_, err = disabled.AdminListNonHumanIdentities(ctx, f.call(), testIdentityOwner)
	assert.ErrorIs(t, err, ErrUnimplemented, "without an admin secret there is no operator")
}

// A kill switch names exactly one scope; an owner's suspends only that
// owner's identities, a tenant's reaches the tenant's memberships.
func TestSuspendNonHumanIdentitiesIn_Scopes(t *testing.T) {
	assert.False(t, NonHumanIdentitySuspension{}.valid(), "no scope")
	assert.False(t, NonHumanIdentitySuspension{Project: true, TenantID: "t"}.valid(), "two scopes")
	assert.False(t, NonHumanIdentitySuspension{OwnerUserID: "u", TenantID: "t"}.valid(), "two scopes")
	assert.False(t, NonHumanIdentitySuspension{OwnerUserID: "  "}.valid(), "a blank scope is not set")
	assert.True(t, NonHumanIdentitySuspension{Project: true}.valid())
	assert.True(t, NonHumanIdentitySuspension{OwnerUserID: "u"}.valid())
	assert.True(t, NonHumanIdentitySuspension{TenantID: "t"}.valid())

	f := newOperatorIdentityFixture(t)
	ctx := context.Background()
	call := f.call()

	for name, scope := range map[string]NonHumanIdentitySuspension{
		"none":                {},
		"project and a owner": {Project: true, OwnerUserID: testIdentityOwner},
	} {
		_, err := f.admin.AdminSuspendNonHumanIdentities(ctx, call, scope)
		assert.ErrorIs(t, err, ErrInvalidArgument, name)
	}
	assert.Equal(t, StatusActive, f.storeStatus(f.identity.ID), "an invalid scope suspended nothing")

	other, err := f.admin.AdminCreateNonHumanIdentity(ctx, call, "Other", "", testIdentityPeer, "")
	require.NoError(t, err)
	suspended, err := f.admin.AdminSuspendNonHumanIdentities(ctx, call, NonHumanIdentitySuspension{OwnerUserID: testIdentityOwner})
	require.NoError(t, err)
	assert.Equal(t, []string{f.identity.ID}, suspended)
	assert.Equal(t, StatusDeactivated, f.storeStatus(f.identity.ID))
	assert.Equal(t, StatusActive, f.storeStatus(other.ID), "another owner's identity is untouched")

	_, err = SuspendNonHumanIdentitiesIn(ctx, f.auth, nil, NonHumanIdentityCaller{}, NonHumanIdentitySuspension{TenantID: mTestTenant})
	assert.ErrorIs(t, err, ErrUnimplemented, "a tenant's kill switch needs the membership service")
}

// The operator adds an identity to a tenant of the project the call names and
// throws a tenant's kill switch, as the operator.
func TestAdminNonHumanIdentities_Tenants(t *testing.T) {
	f := newOperatorIdentityFixture(t)
	ctx := context.Background()
	call := f.call()
	call.ProjectID = mTestProject

	m, err := f.admin.AdminAddNonHumanIdentityTenantMember(ctx, call, mTestTenant, tnBotID)
	require.NoError(t, err)
	assert.Equal(t, tnBotID, m.UserID)
	assert.Equal(t, 1, f.tenants.audit.countByEventTypeActorTarget(string(audit.EventTenantMemberAdded), OperatorActorID, tnBotID))

	suspended, err := f.admin.AdminSuspendNonHumanIdentities(ctx, call, NonHumanIdentitySuspension{TenantID: mTestTenant, Reason: "incident"})
	require.NoError(t, err)
	assert.Equal(t, []string{tnBotID}, suspended)
	assert.Equal(t, MembershipStatusSuspended, f.tenants.membershipOf(tnBotID).Status)

	unwired := NewControlPlaneAdminService(operatorSecret, false, nil, newFakeControlPlaneStore(), newFakeTenantStore(), newFakeMembershipStore(), nil, nil, nil, nil, nil, zap.NewNop()).
		WithNonHumanIdentities(f.auth, nil, f.projects)
	_, err = unwired.AdminAddNonHumanIdentityTenantMember(ctx, call, mTestTenant, tnBotID)
	assert.ErrorIs(t, err, ErrUnimplemented)
}
