//go:build integration && realpostgres

package integration

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
)

// Red-team reproductions against the reach rule (ADR-0025 §8, "Nobody widens
// the reach of an identity above them"). Each test asserts the secure
// behaviour, so it fails while the defect it describes is present.

// A project admin who is no member of a tenant may not add a key to an
// identity that is an admin of that tenant. The rule reads only memberships
// that are active at the moment of the call: the same admin runs the tenant's
// kill switch (which a project admin may), the membership is suspended with
// its role kept, the key is then accepted, and when the tenant restores its
// identity the outsider signs in as the tenant's admin.
func TestRedTeam_Reach_KeyAddedWhileTheTenantAdminMembershipIsSuspended(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	ctx := context.Background()
	s.settings(t, map[string]any{"allow_admin_roles": true})

	tenantOwner := s.human(t, "tenant-owner", "member", true)
	tenant := tenantOf(t, tenantOwner, "acme-tenant")
	identity := s.identity(t, tenantOwner)
	addToTenant(t, tenantOwner, tenant, identity)
	_, err := tenantOwner.client.SetTenantMemberRole(ctx, connect.NewRequest(&identitypb.SetTenantMemberRoleRequest{TenantId: tenant, UserId: identity, Role: "admin"}))
	require.NoError(t, err)

	// The outsider: a project admin, with a second factor, in no tenant.
	outsider := s.human(t, "project-admin", "admin", true)
	requireRefusedAs(t, "baseline: the reach rule stops a project admin at a tenant-admin identity",
		addKey(outsider, addKeyRequest(identity, newKey(t))), connect.CodePermissionDenied)

	// The outsider narrows it: the tenant's kill switch suspends the
	// membership and keeps its role.
	_, err = outsider.client.SuspendNonHumanIdentities(ctx, connect.NewRequest(&identitypb.SuspendNonHumanIdentitiesRequest{
		Scope: &identitypb.SuspendNonHumanIdentitiesRequest_TenantId{TenantId: tenant}, Reason: "incident",
	}))
	require.NoError(t, err, "a project admin runs a tenant's kill switch")

	// The suspended membership keeps its admin role: the reach rule must
	// still stop the outsider. Were the key accepted, it would sign in to the
	// tenant as its admin once the tenant restores the identity.
	requireRefusedAs(t, "a key added while the tenant-admin membership is suspended",
		addKey(outsider, addKeyRequest(identity, newKey(t))), connect.CodePermissionDenied)
}

// An owner who is an ordinary member may not add a key to their identity
// once an admin has made it a project admin. The rule reads the role the
// identity acts with, which is member whenever allow_admin_roles is off: a
// key enrolled while it is off stays when the setting, and the admin role
// with it, comes back.
func TestRedTeam_Reach_KeyAddedWhileAdminRolesAreOffOutlivesTheSetting(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	s.settings(t, map[string]any{"allow_admin_roles": true})
	owner := s.human(t, "owner", "member", true)
	admin := s.human(t, "admin", "admin", true)
	identity := s.identity(t, owner)
	require.NoError(t, setRole(admin, identity, "admin"))
	requireRefusedAs(t, "baseline: a member owner adding a key to an admin identity",
		addKey(owner, addKeyRequest(identity, newKey(t))), connect.CodePermissionDenied)

	// Switching admin roles off makes the identity act as a member, but its
	// stored role comes back with the setting: the owner must still not
	// widen it, or a key added now signs in as a project admin later.
	s.settings(t, map[string]any{"allow_admin_roles": false})
	requireRefusedAs(t, "a member owner adding a key while admin roles are off",
		addKey(owner, addKeyRequest(identity, newKey(t))), connect.CodePermissionDenied)
}
