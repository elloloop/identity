package connect

import (
	"context"
	"testing"

	"github.com/elloloop/identity/internal/service"
)

// effective_role is the role an account acts with: a human's role always,
// and a non-human identity's admin role only while its project allows one.
func TestUserToProtoIn_EffectiveRole(t *testing.T) {
	scope := &service.ProjectScope{ProjectID: "acme"}
	ctx := service.WithProjectScope(context.Background(), scope)
	identity := &service.User{ID: "nhi-1", Kind: service.UserKindNonHuman, Role: service.RoleAdmin}
	human := &service.User{ID: "u-1", Kind: service.UserKindHuman, Role: service.RoleAdmin}

	if got := userToProtoIn(ctx, identity); got.GetRole() != service.RoleAdmin || got.GetEffectiveRole() != service.RoleMember {
		t.Fatalf("admin roles off: role %q effective %q, want admin and member", got.GetRole(), got.GetEffectiveRole())
	}
	scope.NonHumanIdentities.AllowAdminRoles = true
	if got := userToProtoIn(ctx, identity); got.GetEffectiveRole() != service.RoleAdmin {
		t.Fatalf("admin roles on: effective %q, want admin", got.GetEffectiveRole())
	}
	if got := userToProto(human); got.GetEffectiveRole() != service.RoleAdmin {
		t.Fatalf("a human's effective role is its role, described or not: %q", got.GetEffectiveRole())
	}
}
