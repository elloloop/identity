package service

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/events"
)

// nonHumanIdentitySuspendReasonMaxRunes bounds the reason recorded with a
// kill switch.
const nonHumanIdentitySuspendReasonMaxRunes = 256

// Where a suspension came from, as each record of it says.
const (
	NonHumanIdentitySuspendedByProject = "project"
	NonHumanIdentitySuspendedByOwner   = "owner"
	nonHumanIdentitySuspendedDormant   = "dormant"
	nonHumanIdentitySuspendedOrphaned  = "orphaned"
)

// withNonHumanIdentityState reads the state the store keeps beside each
// non-human identity among users onto it, so a response shows its allowed
// networks, when it lost its owner and when it was last active.
func (s *AuthService) withNonHumanIdentityState(ctx context.Context, users ...*User) error {
	var ids []string
	for _, u := range users {
		if u.IsNonHumanIdentity() {
			ids = append(ids, u.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	store := s.repo(ctx)
	states, err := store.GetNonHumanIdentityStates(ctx, ids)
	if err != nil {
		return fmt.Errorf("read identity state: %w", err)
	}
	for _, u := range users {
		if u.IsNonHumanIdentity() {
			u.NonHumanIdentityState = states[u.ID]
		}
	}
	return nil
}

// ListNonHumanIdentitySessions returns an identity's live sessions, newest
// first.
func (s *AuthService) ListNonHumanIdentitySessions(ctx context.Context, c NonHumanIdentityCaller, identityID string) ([]*NonHumanIdentitySession, error) {
	op := nonHumanIdentityOperation{event: audit.EventNonHumanIdentitySessionsListed, read: true}
	authority, identity, err := s.authorizeNonHumanIdentity(ctx, op, c, identityID)
	if err != nil {
		return nil, err
	}
	store := s.repo(ctx)
	sessions, err := store.ListNonHumanIdentitySessions(ctx, identity.ID)
	if err != nil {
		return nil, fmt.Errorf("list sessions: %w", err)
	}
	if !authority.owns(identity) {
		s.auditNonHumanIdentityAction(ctx, op, c, identity.ID, true, nil)
	}
	return sessions, nil
}

// RevokeNonHumanIdentitySessions ends one of an identity's sessions, or all
// of them when sid is empty, and returns how many it ended.
func (s *AuthService) RevokeNonHumanIdentitySessions(ctx context.Context, c NonHumanIdentityCaller, identityID, sid string) (int, error) {
	op := nonHumanIdentityOperation{event: audit.EventNonHumanIdentitySessionsRevoked}
	_, identity, err := s.authorizeNonHumanIdentity(ctx, op, c, identityID)
	if err != nil {
		return 0, err
	}
	store := s.repo(ctx)
	ended, err := store.RevokeNonHumanIdentitySessions(ctx, identity.ID, strings.TrimSpace(sid))
	if err != nil {
		return 0, fmt.Errorf("revoke sessions: %w", err)
	}
	s.auditNonHumanIdentityAction(ctx, op, c, identity.ID, true, map[string]any{"session_ids": ended})
	return len(ended), nil
}

// SetNonHumanIdentityRole sets an identity's project role, RoleMember or
// RoleAdmin. Nobody gives a role above their own: admin takes a project
// admin or the operator, and the project's allow_admin_roles (ADR-0025, G6).
func (s *AuthService) SetNonHumanIdentityRole(ctx context.Context, c NonHumanIdentityCaller, identityID, role string) (*User, error) {
	op := nonHumanIdentityOperation{event: audit.EventNonHumanIdentityRoleSet}
	role = strings.ToLower(strings.TrimSpace(role))
	if role != RoleMember && role != RoleAdmin {
		return nil, fmt.Errorf("%w: role must be %q or %q", ErrInvalidArgument, RoleMember, RoleAdmin)
	}
	authority, identity, err := s.authorizeNonHumanIdentity(ctx, op, c, identityID)
	if err != nil {
		return nil, err
	}
	if roleRank(role) > roleRank(effectiveRole(ctx, identity)) {
		if err := s.requireReach(ctx, op, authority, identity); err != nil {
			return nil, err
		}
	}
	if role == RoleAdmin {
		if !adminRolesAllowed(ctx) {
			s.auditNonHumanIdentityAction(ctx, op, c, identity.ID, false, map[string]any{"step": "admin_roles_off", "role": role})
			return nil, fmt.Errorf("%w: the project does not let a non-human identity be an admin", ErrPermissionDenied)
		}
		if !authority.admin {
			s.auditNonHumanIdentityAction(ctx, op, c, identity.ID, false, map[string]any{"step": "role_above_caller", "role": role})
			return nil, fmt.Errorf("%w: only an admin may make an admin", ErrPermissionDenied)
		}
	}
	previous := identity.Role
	if !strings.EqualFold(previous, role) {
		now := s.nowMs()
		if err := s.repo(ctx).UpdateUser(ctx, identity.ID, map[string]any{"role": role, "updated_at": now}); err != nil {
			return nil, fmt.Errorf("set role: %w", err)
		}
		identity.Role, identity.UpdatedAt = role, time.UnixMilli(now)
		s.emitNonHumanIdentityEvent(ctx, events.EventUserUpdated, identity)
	}
	s.auditNonHumanIdentityAction(ctx, op, c, identity.ID, true, map[string]any{"role": role, "previous_role": previous})
	return identity, s.withNonHumanIdentityState(ctx, identity)
}

// canonicalNetworks validates the networks an identity may be confined to:
// at most MaxNonHumanIdentityAllowedNetworks CIDRs, each in its canonical
// form (the prefix's own address, as netip prints it), none repeated.
func canonicalNetworks(networks []string) ([]string, error) {
	if len(networks) > MaxNonHumanIdentityAllowedNetworks {
		return nil, fmt.Errorf("%w: at most %d allowed networks", ErrInvalidArgument, MaxNonHumanIdentityAllowedNetworks)
	}
	out := make([]string, 0, len(networks))
	for _, network := range networks {
		prefix, err := netip.ParsePrefix(network)
		if err != nil || prefix.Masked() != prefix || prefix.String() != network {
			return nil, fmt.Errorf("%w: %q is not a canonical CIDR", ErrInvalidArgument, network)
		}
		if slices.Contains(out, network) {
			return nil, fmt.Errorf("%w: %q is listed twice", ErrInvalidArgument, network)
		}
		out = append(out, network)
	}
	return out, nil
}

// SetNonHumanIdentityAllowedNetworks confines the networks an identity may
// sign in, renew and rotate from; none lets it call from anywhere.
func (s *AuthService) SetNonHumanIdentityAllowedNetworks(ctx context.Context, c NonHumanIdentityCaller, identityID string, networks []string) (*User, error) {
	op := nonHumanIdentityOperation{event: audit.EventNonHumanIdentityAllowedNetworksSet}
	networks, err := canonicalNetworks(networks)
	if err != nil {
		return nil, err
	}
	authority, identity, err := s.authorizeNonHumanIdentity(ctx, op, c, identityID)
	if err != nil {
		return nil, err
	}
	store := s.repo(ctx)
	states, err := store.GetNonHumanIdentityStates(ctx, []string{identity.ID})
	if err != nil {
		return nil, fmt.Errorf("read identity state: %w", err)
	}
	if networksWiden(states[identity.ID].AllowedNetworks, networks) {
		if err := s.requireReach(ctx, op, authority, identity); err != nil {
			return nil, err
		}
	}
	if err := store.SetNonHumanIdentityAllowedNetworks(ctx, identity.ID, networks); err != nil {
		return nil, fmt.Errorf("set allowed networks: %w", err)
	}
	s.auditNonHumanIdentityAction(ctx, op, c, identity.ID, true, map[string]any{"allowed_networks": networks})
	return identity, s.withNonHumanIdentityState(ctx, identity)
}

// SuspendNonHumanIdentities is the kill switch over a project's non-human
// identities (G9): every one of the project's when ownerUserID is empty,
// which takes a project admin or the operator, or every one ownerUserID
// owns, which that human may also do, and so may an owner or admin of the
// tenant that manages that owner's account. It deactivates each and ends its
// sessions, and returns their ids. Each is reactivated one by one, and only by
// a caller whose authority is at least that of the one who suspended it: the
// switch records the caller's, and also raises the recorded authority of an
// identity somebody lower had already suspended, so that its owner cannot
// undo it.
func (s *AuthService) SuspendNonHumanIdentities(ctx context.Context, c NonHumanIdentityCaller, ownerUserID, reason string) ([]string, error) {
	op := nonHumanIdentityOperation{event: audit.EventNonHumanIdentitiesSuspended}
	reason = strings.TrimSpace(reason)
	if utf8.RuneCountInString(reason) > nonHumanIdentitySuspendReasonMaxRunes {
		return nil, fmt.Errorf("%w: reason is longer than %d characters", ErrInvalidArgument, nonHumanIdentitySuspendReasonMaxRunes)
	}
	ownerUserID = strings.TrimSpace(ownerUserID)
	authority, err := s.admitNonHumanIdentityCaller(ctx, op, c, ownerUserID)
	if err != nil {
		return nil, err
	}
	if !authority.admin && ownerUserID == "" {
		s.auditNonHumanIdentityAction(ctx, op, c, ownerUserID, false, map[string]any{"step": "not_permitted"})
		return nil, errNonHumanIdentityRefused
	}
	by := authority.standing()
	if !authority.admin && authority.account.ID != ownerUserID {
		governs, err := s.governsManagedOwner(ctx, authority.account, ownerUserID)
		if err != nil {
			return nil, err
		}
		if !governs {
			s.auditNonHumanIdentityAction(ctx, op, c, ownerUserID, false, map[string]any{"step": "not_permitted"})
			return nil, errNonHumanIdentityRefused
		}
		by = NonHumanIdentityAuthorityTenantAdmin
	}
	store := s.repo(ctx)
	suspended, err := store.SuspendNonHumanIdentities(ctx, ownerUserID, by)
	if err != nil {
		return nil, fmt.Errorf("suspend non-human identities: %w", err)
	}
	scope := NonHumanIdentitySuspendedByProject
	if ownerUserID != "" {
		scope = NonHumanIdentitySuspendedByOwner
	}
	for _, id := range suspended {
		s.auditNonHumanIdentityAction(ctx, op, c, id, true, map[string]any{"scope": scope, "owner_user_id": ownerUserID, "reason": reason, "authority": by.String()})
	}
	s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOperation{event: audit.EventNonHumanIdentityKillSwitch}, c, ownerUserID, true,
		map[string]any{"scope": scope, "owner_user_id": ownerUserID, "suspended": len(suspended), "reason": reason, "authority": by.String()})
	return suspended, nil
}

// nonHumanIdentitySweepLimit is how many rows of each kind one sweep of a
// project touches.
const nonHumanIdentitySweepLimit = 1000

// SweepNonHumanIdentities runs one sweep of the request's project
// (NonHumanIdentityRepository.SweepNonHumanIdentities) under its policy,
// and records each identity it suspended. The sweeper calls it per project.
func (s *AuthService) SweepNonHumanIdentities(ctx context.Context) (NonHumanIdentitySweep, error) {
	store := s.repo(ctx)
	swept, err := store.SweepNonHumanIdentities(ctx, nonHumanIdentitiesConfig(ProjectScopeFromContext(ctx)).sweepPolicy(), nonHumanIdentitySweepLimit)
	if err != nil {
		return NonHumanIdentitySweep{}, err
	}
	for scope, ids := range map[string][]string{nonHumanIdentitySuspendedDormant: swept.Dormant, nonHumanIdentitySuspendedOrphaned: swept.Orphaned} {
		for _, id := range ids {
			s.audit.Log(ctx, audit.EventNonHumanIdentitiesSuspended,
				audit.WithActor(id), audit.WithTarget(id), audit.WithSuccess(true),
				audit.WithDetails(map[string]any{"scope": scope}))
		}
	}
	return swept, nil
}

// networksWiden reports whether confining an identity to next lets it call
// from an address current does not: next allows any address while current
// does not, or names a network no network of current contains.
func networksWiden(current, next []string) bool {
	if len(current) == 0 {
		return false
	}
	if len(next) == 0 {
		return true
	}
	for _, n := range next {
		inner, err := netip.ParsePrefix(n)
		if err != nil {
			return true
		}
		contained := false
		for _, c := range current {
			outer, err := netip.ParsePrefix(c)
			if err == nil && outer.Bits() <= inner.Bits() && outer.Contains(inner.Addr()) {
				contained = true
				break
			}
		}
		if !contained {
			return true
		}
	}
	return false
}
