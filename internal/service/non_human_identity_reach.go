package service

import (
	"context"

	"github.com/elloloop/identity/pkg/audit"
)

// NonHumanIdentityReach is the authority over a non-human identity that a
// tenant write needs besides the tenant's own: the tenant's owner or admin
// may add an identity to the tenant or raise its role there only when the
// caller also has the authority over the identity that widening its reach
// asks for (ADR-0025, section 8). Without it a tenant admin who is no one to
// the identity could put it where its owner cannot follow. AuthService
// implements it; MembershipService, which has no AuthService, is given one
// (WithNonHumanIdentityReach).
type NonHumanIdentityReach interface {
	// AuthorizeTenantMemberAdd admits the caller to add the identity to a
	// tenant, and returns the identity.
	AuthorizeTenantMemberAdd(ctx context.Context, c NonHumanIdentityCaller, identityID string) (*User, error)
	// AuthorizeTenantRoleRaise admits the caller to raise the identity's
	// role in a tenant above member, and returns the identity.
	AuthorizeTenantRoleRaise(ctx context.Context, c NonHumanIdentityCaller, identityID string) (*User, error)
}

// WithNonHumanIdentityReach wires the authority a tenant write over a
// non-human identity also needs. Without one, every such write is refused
// with ErrServiceUnavailable: the rule it enforces is not one to skip.
func (s *MembershipService) WithNonHumanIdentityReach(r NonHumanIdentityReach) *MembershipService {
	s.reach = r
	return s
}

// roleGrantor is who a tenant role the caller gives is recorded as granted
// by (TenantMembership.RoleGrantedBy): the caller's account, or OperatorActorID
// for the operator, whatever platform admin or credential it acts as.
func (c NonHumanIdentityCaller) roleGrantor() string {
	if c.isOperator() {
		return OperatorActorID
	}
	return c.UserID
}

var (
	nonHumanIdentityOpTenantAdd       = nonHumanIdentityOperation{event: audit.EventTenantMemberAdded}
	nonHumanIdentityOpTenantRoleRaise = nonHumanIdentityOperation{event: audit.EventTenantMemberRoleChanged}
)

// AuthorizeTenantMemberAdd is NonHumanIdentityReach.
func (s *AuthService) AuthorizeTenantMemberAdd(ctx context.Context, c NonHumanIdentityCaller, identityID string) (*User, error) {
	return s.authorizeTenantReach(ctx, nonHumanIdentityOpTenantAdd, c, identityID)
}

// AuthorizeTenantRoleRaise is NonHumanIdentityReach.
func (s *AuthService) AuthorizeTenantRoleRaise(ctx context.Context, c NonHumanIdentityCaller, identityID string) (*User, error) {
	return s.authorizeTenantReach(ctx, nonHumanIdentityOpTenantRoleRaise, c, identityID)
}

// authorizeTenantReach is the chokepoint's authority over the identity, then
// the reach rule. A caller with no authority over it is refused the same way
// whether the id names an identity, a human or nothing, and the refusal is
// audited as op.
func (s *AuthService) authorizeTenantReach(ctx context.Context, op nonHumanIdentityOperation, c NonHumanIdentityCaller, identityID string) (*User, error) {
	authority, identity, err := s.authorizeNonHumanIdentity(ctx, op, c, identityID)
	if err != nil {
		return nil, err
	}
	if err := s.requireReach(ctx, op, authority, identity); err != nil {
		return nil, err
	}
	return identity, nil
}
