//go:build integration && realpostgres

package integration

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
)

// An operator call names its project in the request, and the request itself
// resolves to whatever project its host or key selects. The operator handler
// computes effective_role in the project the request resolved to, not the
// one it names. The operator must be told the role the identity acts with in
// the project it named.
func TestRedTeam_Operator_EffectiveRoleIsReadFromTheWrongProject(t *testing.T) {
	s := startOperatorStack(t)
	ctx := context.Background()
	s.settings(t, map[string]any{"allow_admin_roles": true})
	owner := s.human(t, "owner", "member", false)
	admin := s.human(t, "admin", "admin", true)
	identity := s.identity(t, owner)

	set, err := s.adminClient(harnessAdminSecret).AdminSetNonHumanIdentityRole(ctx, connect.NewRequest(&identitypb.AdminSetNonHumanIdentityRoleRequest{
		ProjectId: s.ProjectID, Request: &identitypb.SetNonHumanIdentityRoleRequest{NonHumanIdentityId: identity, Role: "admin"},
	}))
	require.NoError(t, err)
	got, err := s.adminClient(harnessAdminSecret).AdminGetNonHumanIdentity(ctx, connect.NewRequest(&identitypb.AdminGetNonHumanIdentityRequest{
		ProjectId: s.ProjectID, NonHumanIdentityId: identity,
	}))
	require.NoError(t, err)

	listed, err := admin.client.ListNonHumanIdentities(ctx, connect.NewRequest(&identitypb.ListNonHumanIdentitiesRequest{OwnerUserId: owner.id}))
	require.NoError(t, err)
	require.Len(t, listed.Msg.GetNonHumanIdentities(), 1)
	own := listed.Msg.GetNonHumanIdentities()[0]
	key := s.enroll(t, identity, newKey(t))
	acts := tokenClaims(t, s.mustSignIn(t, identity, key).GetAccessToken())["role"]

	t.Logf("token role=%v own surface effective_role=%q operator set effective_role=%q operator get effective_role=%q",
		acts, own.GetEffectiveRole(),
		set.Msg.GetNonHumanIdentity().GetEffectiveRole(), got.Msg.GetNonHumanIdentity().GetEffectiveRole())

	require.Equal(t, "admin", acts, "the identity acts as an admin in its project")
	require.Equal(t, "admin", own.GetEffectiveRole())
	require.Equal(t, "admin", set.Msg.GetNonHumanIdentity().GetEffectiveRole(), "AdminSetNonHumanIdentityRole reports another project's effective role")
	require.Equal(t, "admin", got.Msg.GetNonHumanIdentity().GetEffectiveRole(), "AdminGetNonHumanIdentity reports another project's effective role")
}
