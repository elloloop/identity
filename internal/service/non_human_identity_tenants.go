package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/elloloop/identity/pkg/audit"
)

// NonHumanIdentitySuspendedByTenant is the scope a tenant's kill switch
// records.
const NonHumanIdentitySuspendedByTenant = "tenant"

// errNotATenantNonHumanIdentity refuses a target that is not an active
// non-human identity of the project.
var errNotATenantNonHumanIdentity = fmt.Errorf("%w: the account is not an active non-human identity of the project", ErrIneligibleTenantMember)

// authorizeTenantNonHumanIdentities admits a caller to act on the non-human
// identities in tenantID: the operator, or an active owner or admin of the
// tenant who is a human (a non-human identity has authority over no other),
// from a session no recovery hold binds. A project admin who is no governor of
// the tenant is not admitted: the tenant's members are the tenant's to cut or
// to take in, as a human's are, and the project's own kill switch is the
// project admin's. The tenant must be one that may be governed.
func (s *MembershipService) authorizeTenantNonHumanIdentities(ctx context.Context, c NonHumanIdentityCaller, projectID, tenantID string) error {
	if !s.cfg.NonHumanIdentitiesEnabled {
		return ErrNonHumanIdentitiesDisabled
	}
	if c.isOperator() {
		return requireGovernableTenant(ctx, s.tenants, projectID, tenantID)
	}
	if c.UserID == "" {
		return ErrUnauthenticated
	}
	refuse := func(reason string, err error) error {
		if s.audit != nil {
			s.audit.Log(ctx, audit.EventTenantAdminRefused,
				audit.WithActor(c.actorID()), audit.WithIP(c.IP), audit.WithUserAgent(c.UserAgent), audit.WithSuccess(false),
				audit.WithDetails(map[string]any{"reason": reason, "tenant_id": tenantID}))
		}
		return err
	}
	caller, err := s.users.GetUserInProject(ctx, projectID, c.UserID)
	if err != nil {
		return err
	}
	if !isActiveHuman(caller) {
		return refuse("caller_kind", errNonHumanIdentityRefused)
	}
	if err := s.refuseHeldSession(ctx, projectID, c.UserID, c.SignIn); err != nil {
		return refuse("recovery_hold", err)
	}
	if _, err = s.requireTenantAdmin(ctx, projectID, tenantID, c.UserID, c.SignIn); err != nil {
		return refuse("not_tenant_admin", err)
	}
	return nil
}

// tenantRef trims and requires a tenant id and the request's project.
func (s *MembershipService) tenantRef(ctx context.Context, tenantID string) (string, string, error) {
	projectID, err := s.requireProject(ctx)
	if err != nil {
		return "", "", err
	}
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return "", "", fmt.Errorf("%w: missing tenant_id", ErrInvalidArgument)
	}
	return projectID, tenantID, nil
}

// AddNonHumanIdentityTenantMember makes a non-human identity of the project
// an active member of a tenant, by its id, with the member role. There is no
// invitation: it has no mailbox to accept one from. An identity the tenant
// suspended or removed is ErrMemberRefusedByTenant, as for a human; one that
// is already an active member keeps its membership.
//
// It takes both sides: an active owner or admin of the tenant
// (authorizeTenantNonHumanIdentities), who is also someone with authority over
// the identity that widening its reach asks for (NonHumanIdentityReach), the
// operator excepted. A caller with the first and not the second, an admin of
// a tenant who is no one to the identity, is refused: the tenant's governors
// do not by that take an identity out of its owner's reach. The authority is
// read after the tenant's, and refuses alike an id that names an identity, a
// human or nothing.
func (s *MembershipService) AddNonHumanIdentityTenantMember(ctx context.Context, c NonHumanIdentityCaller, tenantID, identityID string) (*TenantMembership, error) {
	projectID, tenantID, err := s.tenantRef(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	identityID = strings.TrimSpace(identityID)
	if identityID == "" {
		return nil, fmt.Errorf("%w: missing non_human_identity_id", ErrInvalidArgument)
	}
	if err := s.authorizeTenantNonHumanIdentities(ctx, c, projectID, tenantID); err != nil {
		return nil, err
	}
	if s.reach == nil {
		return nil, ErrServiceUnavailable
	}
	identity, err := s.reach.AuthorizeTenantMemberAdd(ctx, c, identityID)
	if err != nil {
		return nil, err
	}
	if !isActiveStatus(identity.Status) {
		if s.audit != nil {
			s.audit.Log(ctx, audit.EventTenantMemberAdded,
				audit.WithActor(c.actorID()), audit.WithTarget(identityID), audit.WithSuccess(false),
				audit.WithDetails(map[string]any{"step": "not_an_active_non_human_identity", "tenant_id": tenantID}))
		}
		return nil, errNotATenantNonHumanIdentity
	}
	m, added, err := s.memberships.AddMember(ctx, projectID, tenantID, identity.ID, c.roleGrantor())
	switch {
	case errors.Is(err, ErrMemberSuspended), errors.Is(err, ErrRemovedFromTenant):
		return nil, ErrMemberRefusedByTenant
	case err != nil:
		return nil, err
	}
	if added && s.audit != nil {
		s.audit.Log(ctx, audit.EventTenantMemberAdded,
			audit.WithActor(c.actorID()), audit.WithTarget(identity.ID),
			audit.WithIP(c.IP), audit.WithUserAgent(c.UserAgent), audit.WithSuccess(true),
			audit.WithDetails(memberChangeDetails(m)))
	}
	return m, nil
}

// SuspendNonHumanIdentityMemberships is a tenant's kill switch (G9): it
// suspends the membership of every non-human identity in the tenant, which
// keeps its role and can be restored member by member as a human's can. The
// identities themselves stay active in the project. It returns the ids of
// those it suspended.
func (s *MembershipService) SuspendNonHumanIdentityMemberships(ctx context.Context, c NonHumanIdentityCaller, tenantID, reason string) ([]string, error) {
	projectID, tenantID, err := s.tenantRef(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	reason = strings.TrimSpace(reason)
	if utf8.RuneCountInString(reason) > nonHumanIdentitySuspendReasonMaxRunes {
		return nil, fmt.Errorf("%w: reason is longer than %d characters", ErrInvalidArgument, nonHumanIdentitySuspendReasonMaxRunes)
	}
	if err := s.authorizeTenantNonHumanIdentities(ctx, c, projectID, tenantID); err != nil {
		return nil, err
	}
	members, err := s.memberships.ListMembershipsForTenant(ctx, projectID, tenantID)
	if err != nil {
		return nil, err
	}
	suspended := make([]string, 0)
	for _, m := range members {
		if m.Status != MembershipStatusActive {
			continue
		}
		member, err := s.users.GetUserInProject(ctx, projectID, m.UserID)
		if err != nil {
			return suspended, err
		}
		if !member.IsNonHumanIdentity() {
			continue
		}
		_, changed, err := s.memberships.SuspendMembership(ctx, projectID, tenantID, m.UserID)
		if err != nil {
			return suspended, err
		}
		if s.sessions != nil {
			s.sessions.InvalidateAll()
		}
		if !changed {
			continue
		}
		suspended = append(suspended, m.UserID)
		if s.audit != nil {
			s.audit.Log(ctx, audit.EventNonHumanIdentitiesSuspended,
				audit.WithActor(c.actorID()), audit.WithTarget(m.UserID),
				audit.WithIP(c.IP), audit.WithUserAgent(c.UserAgent), audit.WithSuccess(true),
				audit.WithDetails(map[string]any{"scope": NonHumanIdentitySuspendedByTenant, "tenant_id": tenantID, "reason": reason}))
		}
	}
	if s.audit != nil {
		s.audit.Log(ctx, audit.EventNonHumanIdentityKillSwitch,
			audit.WithActor(c.actorID()), audit.WithTarget(tenantID),
			audit.WithIP(c.IP), audit.WithUserAgent(c.UserAgent), audit.WithSuccess(true),
			audit.WithDetails(map[string]any{"scope": NonHumanIdentitySuspendedByTenant, "tenant_id": tenantID, "suspended": len(suspended), "reason": reason}))
	}
	return suspended, nil
}

// forgetNonHumanIdentityTenantSessions drops the session cache after a
// write that ended userID's tenant membership, when userID is a non-human
// identity: the store ended, in the same transaction, the sessions it signed
// in to the tenant with, and does not name them, so every cached entry goes.
// A human member's sessions are not tenant-bound, and the cache is left whole.
func (s *MembershipService) forgetNonHumanIdentityTenantSessions(ctx context.Context, projectID, userID string) error {
	if s.sessions == nil {
		return nil
	}
	member, err := s.users.GetUserInProject(ctx, projectID, userID)
	if err != nil {
		// The write has committed; a member who cannot be read may be an
		// identity whose sessions it ended, so the cache goes all the same.
		s.sessions.InvalidateAll()
		return err
	}
	if member.IsNonHumanIdentity() {
		s.sessions.InvalidateAll()
	}
	return nil
}

// eligibleTenantAdmin is requireEligibleTenantAdmin for u in the request's
// project: a non-human identity may be a tenant's admin only while the
// project's allow_admin_roles is on, and only while it is active.
func eligibleTenantAdmin(ctx context.Context, u *User) error {
	if !u.IsNonHumanIdentity() {
		return requireEligibleTenantAdmin(u)
	}
	if !nonHumanIdentitiesConfig(ProjectScopeFromContext(ctx)).AllowAdminRoles || !isActiveStatus(u.Status) {
		return fmt.Errorf("%w: the project does not let a non-human identity be an admin", ErrIneligibleTenantAdmin)
	}
	return nil
}
