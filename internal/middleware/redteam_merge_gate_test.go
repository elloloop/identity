package middleware

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/service"
)

// Red-team check that HOLDS (it passes today and asserts the secure
// behaviour): a non-human identity's own access token reaches neither merge
// call, whatever role it holds, nor the calls that reactivate or act on a
// non-human identity. A merge hands the survivor a human's password and
// sign-ins.
func TestRedteamMerge_AnIdentitysTokenReachesNoMergeOrIdentityControl(t *testing.T) {
	for _, procedure := range []string{
		identityv1connect.IdentityServiceMergeAccountsProcedure,
		identityv1connect.IdentityServiceMergeUsersProcedure,
		identityv1connect.IdentityServiceReactivateNonHumanIdentityProcedure,
		identityv1connect.IdentityServiceDeactivateNonHumanIdentityProcedure,
		identityv1connect.IdentityServiceSuspendNonHumanIdentitiesProcedure,
		identityv1connect.IdentityServiceTransferNonHumanIdentityProcedure,
		identityv1connect.IdentityServiceAcceptNonHumanIdentityTransferProcedure,
		identityv1connect.IdentityServiceCreateNonHumanIdentityProcedure,
	} {
		for _, role := range []string{service.RoleMember, service.RoleAdmin, service.RoleOwner} {
			assert.False(t, CallerMayCall(service.UserKindNonHuman, role, procedure), "%s as %s", procedure, role)
		}
	}
}
