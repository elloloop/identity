package member

import (
	"context"
	"fmt"
	"slices"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// stillOver asks once more what was asked before the call was let in: that the caller decides about the people of the
// company, and stands over whoever the call is about. offered is the role an invitation gives, for a call about one,
// and empty for any other.
//
// The first time nothing was locked, so two admins who take each other out in one moment were both let in. Now the
// company is locked, so every place in it stays as it is read here, and the second of the two is refused.
//
// A credential and the product's staff have no place to lose.
func (s *Service) stillOver(ctx context.Context, tenantID, offered string, userIDs ...string) error {
	caller := identity.CallerOf(ctx)
	if caller.Staff || caller.Credential != "" {
		return nil
	}
	own, err := s.Place(ctx, tenantID, caller.UserID)
	if err != nil {
		return fmt.Errorf("reading the caller's place: %w", err)
	}
	if own == nil || !governs(*own, s.now()) {
		return identity.Refuse(connect.CodePermissionDenied, refusal.CallerTenantRole,
			"You no longer decide about the people of this organization.")
	}
	roles := []identity.TenantMembership{{Role: offered}}
	for _, userID := range userIDs {
		place, err := s.Place(ctx, tenantID, userID)
		if err != nil {
			return fmt.Errorf("reading the place of whom a call is about: %w", err)
		}
		if place != nil {
			roles = append(roles, *place)
		}
	}
	if slices.ContainsFunc(roles, func(other identity.TenantMembership) bool {
		return !s.d.StandsOver(own.Role, own.Duties, other.Role, other.Duties)
	}) {
		return identity.Refuse(connect.CodePermissionDenied, refusal.NamedAboveCaller,
			"Only an owner may act on an owner, and on an admin only somebody with every duty that admin has.")
	}
	return nil
}

// governs says whether a place lets its holder decide about the people of its company now.
func governs(place identity.TenantMembership, nowMs int64) bool {
	if place.Status != identity.PlaceActive || pastEnd(place, nowMs) {
		return false
	}
	switch place.Role {
	case identity.RoleOwner:
		return true
	case identity.RoleAdmin:
		return len(place.Duties) == 0 || slices.Contains(place.Duties, identity.DutyPeople)
	default:
		return false
	}
}
