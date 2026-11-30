package service

import (
	"context"
	"fmt"
)

// requireGrantableTenantAdmin refuses a non-human identity as the account an
// operator makes a tenant's owner or admin, unless the project it belongs to
// lets it hold an admin role. The policy read is the named project's own
// (allow_admin_roles), not that of the project the request resolved to: an
// operator's call reaches any project. Nothing about a human is judged here.
//
// A tenant never has a non-human identity as its owner (requireEligibleTenantOwner),
// whatever the project allows. A project whose policy cannot be read refuses
// the grant, as a policy that says no.
func (s *ControlPlaneAdminService) requireGrantableTenantAdmin(ctx context.Context, projectID string, user *User, role string) error {
	if !user.IsNonHumanIdentity() {
		return nil
	}
	if role == RoleOwner {
		return requireEligibleTenantOwner(user)
	}
	scopes := s.nonHumanIdentities.scopes
	if scopes == nil {
		return fmt.Errorf("%w: the project's policy on a non-human identity's admin role cannot be read", ErrIneligibleTenantAdmin)
	}
	resolved, err := scopes.ResolveByID(ctx, projectID)
	if err != nil {
		return err
	}
	if resolved == nil {
		return fmt.Errorf("%w: project", ErrNotFound)
	}
	return eligibleTenantAdmin(WithProjectScope(ctx, resolved.Scope()), user)
}
