package postgres

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// A set-up link that would grant ownership, to an account that holds no
// membership yet, is refused whoever issued it, an owner included. A
// managed owner's reset link grants nothing, since the account keeps its
// own membership, and is honoured. A link whose issuer is no longer an
// owner or admin is refused whatever its role.
func TestIssuerStillMayIssue_NoLinkGivesOwnership(t *testing.T) {
	const account = "ann"
	governors := map[string]*service.TenantMembership{
		"owner": {UserID: "owner", Role: service.RoleOwner, Status: service.MembershipStatusActive},
		"admin": {UserID: "admin", Role: service.RoleAdmin, Status: service.MembershipStatusActive},
	}
	link := func(by, role string) *service.TenantInvitation {
		return &service.TenantInvitation{InvitedBy: by, Role: role}
	}
	for _, by := range []string{"owner", "admin"} {
		require.ErrorIs(t, issuerStillMayIssue(governors, link(by, service.RoleOwner), account), service.ErrPermissionDenied, "an owner link issued by %s", by)
		require.NoError(t, issuerStillMayIssue(governors, link(by, service.RoleAdmin), account), "an admin link issued by %s", by)
	}

	withMembership := map[string]*service.TenantMembership{account: {UserID: account, Role: service.RoleOwner, Status: service.MembershipStatusActive}}
	for id, m := range governors {
		withMembership[id] = m
	}
	require.NoError(t, issuerStillMayIssue(withMembership, link("owner", service.RoleOwner), account), "a managed owner's reset link")

	require.ErrorIs(t, issuerStillMayIssue(governors, link("gone", service.RoleMember), account), service.ErrPermissionDenied, "an issuer no longer a governor")
}
