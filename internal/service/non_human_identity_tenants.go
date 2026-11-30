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
// identities in tenantID: the operator, a project admin, or an owner or
// admin of the tenant who is a human (a non-human identity has authority
// over no other), each from a session no recovery hold binds. The tenant must
// be one that may be governed.
func (s *MembershipService) authorizeTenantNonHumanIdentities(ctx context.Context, c NonHumanIdentityCaller, projectID, tenantID string) error {
	if !s.cfg.AgentsEnabled {
		return ErrAgentsDisabled
	}
	if c.isOperator() {
		return requireGovernableTenant(ctx, s.tenants, projectID, tenantID)
	}
	if c.UserID == "" {
		return ErrUnauthenticated
	}
	caller, err := s.users.GetUserInProject(ctx, projectID, c.UserID)
	if err != nil {
		return err
	}
	if !isActivePerson(caller) {
		return errNonHumanIdentityRefused
	}
	if err := s.refuseHeldSession(ctx, projectID, c.UserID, c.SignIn); err != nil {
		return err
	}
	if strings.EqualFold(caller.Role, RoleAdmin) {
		return requireGovernableTenant(ctx, s.tenants, projectID, tenantID)
	}
	_, err = s.requireTenantAdmin(ctx, projectID, tenantID, c.UserID, c.SignIn)
	return err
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
	identity, err := s.users.GetUserInProject(ctx, projectID, identityID)
	if err != nil {
		return nil, err
	}
	if !identity.IsAgent() || !isActiveStatus(identity.Status) {
		return nil, errNotATenantNonHumanIdentity
	}
	m, added, err := s.memberships.AddMember(ctx, projectID, tenantID, identity.ID)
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
		if !member.IsAgent() {
			continue
		}
		_, changed, err := s.memberships.SuspendMembership(ctx, projectID, tenantID, m.UserID)
		if err != nil {
			return suspended, err
		}
		if err := s.endNonHumanIdentityTenantSessions(ctx, projectID, tenantID, m.UserID); err != nil {
			return suspended, err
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
	return suspended, nil
}

// endNonHumanIdentityTenantSessions ends the sessions userID, when it is a
// non-human identity, signed in to tenantID with: once its membership is
// suspended or removed, nothing it opened in the tenant may go on. A human
// member's sessions are not tenant-bound and are left alone. Without an
// account store nothing is ended here, and renewal still refuses a session
// whose tenant membership is gone.
func (s *MembershipService) endNonHumanIdentityTenantSessions(ctx context.Context, projectID, tenantID, userID string) error {
	if s.accounts == nil {
		return nil
	}
	member, err := s.users.GetUserInProject(ctx, projectID, userID)
	if err != nil || !member.IsAgent() {
		return err
	}
	repo := s.accounts.WithProject(projectID)
	sessions, err := repo.ListNonHumanIdentitySessions(ctx, userID)
	if err != nil {
		return err
	}
	for _, session := range sessions {
		if session.TenantID != tenantID {
			continue
		}
		if _, err := repo.RevokeNonHumanIdentitySessions(ctx, userID, session.SID); err != nil {
			return err
		}
	}
	return nil
}

// eligibleTenantAdmin is requireEligibleTenantAdmin for u in the request's
// project: a non-human identity may be a tenant's admin only while the
// project's allow_admin_roles is on, and only while it is active.
func eligibleTenantAdmin(ctx context.Context, u *User) error {
	if !u.IsAgent() {
		return requireEligibleTenantAdmin(u)
	}
	if !nonHumanIdentitiesConfig(ProjectScopeFromContext(ctx)).AllowAdminRoles || !isActiveStatus(u.Status) {
		return fmt.Errorf("%w: the project does not let a non-human identity be an admin", ErrIneligibleTenantAdmin)
	}
	return nil
}
