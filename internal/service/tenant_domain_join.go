package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
)

// Joining by domain: a tenant admin lets the people whose verified email is
// on one of the tenant's verified domains join it themselves (SetDomainJoin);
// such a human finds the tenant (ListJoinableTenants) and joins it
// (JoinTenantByDomain) without an invitation. It is off on every domain
// until an admin turns it on. A signup on a verified domain still joins as
// auto-formation always did (TenantAutoFormStore), except one an invite
// project admitted by the domain (access.admit_domain_join), which joins
// only through JoinTenantByDomain. Auto-formation runs only
// at signup, so this is for the people on the domain it left outside the
// tenant: those who signed up into the latent tenant auto-formation made
// for the domain before another tenant verified it, those whose email moved
// onto the domain after signup, and those whose domain membership ended
// when their email left the domain, since moving back does not rejoin.
//
// A human an owner or admin removed (RemoveTenantMember) is not one of
// them: the removal is recorded, and neither joining nor auto-formation
// brings them back until a membership from another source does, such as
// an invitation they accept.

// ErrRemovedFromTenant is JoinTenantByDomain's answer to a human an owner
// or admin removed from the tenant (RemoveTenantMember): their domain no
// longer lets them in, and an invitation they accept does. Mapped to
// CodePermissionDenied.
var ErrRemovedFromTenant = errors.New("you were removed from this tenant; an owner or admin must invite you back")

// JoinableTenant is a tenant the caller may join by their verified email's
// domain: only its id and name, which the caller needs to choose it.
type JoinableTenant struct {
	TenantID string
	Name     string
}

// WithAudit wires the audit trail SetDomainJoin records into. A nil logger
// (the default) records nothing.
func (s *DomainService) WithAudit(l *audit.Logger) *DomainService {
	s.audit = l
	return s
}

// WithDomains wires the domain store ListJoinableTenants and
// JoinTenantByDomain read the caller's verified domain from. Without it
// (nil, the default) both are ErrUnimplemented.
func (s *MembershipService) WithDomains(d DomainStore) *MembershipService {
	s.domains = d
	return s
}

// SetDomainJoin turns joining by a domain on or off: while it is on and the
// domain is verified, a human whose verified email is on it may join the
// domain's tenant with JoinTenantByDomain. callerID must be an owner or admin
// of the domain's tenant, and the tenant must not be suspended. The setting
// may be made on a domain that is not verified yet, and takes effect once it
// is. Turning it off ends no membership.
//
// A change is recorded as EventDomainJoinSet, with callerID as actor and the
// domain as target. Asking for the value the domain already has returns it
// unchanged and records nothing, so a retry is safe. A domain removed while
// the call runs is ErrNotFound.
func (s *DomainService) SetDomainJoin(ctx context.Context, callerID string, signIn SessionSignIn, domainID string, allowJoin bool, ip, userAgent string) (*Domain, error) {
	projectID, err := s.requireProject(ctx)
	if err != nil {
		return nil, err
	}
	if callerID == "" {
		return nil, ErrUnauthenticated
	}
	if err := s.refuseHeldSession(ctx, projectID, callerID, signIn); err != nil {
		return nil, err
	}
	domainID = strings.TrimSpace(domainID)
	if domainID == "" {
		return nil, fmt.Errorf("%w: missing domain_id", ErrInvalidArgument)
	}
	d, err := s.domains.GetDomain(ctx, projectID, domainID)
	if err != nil {
		return nil, err
	}
	if d == nil {
		return nil, fmt.Errorf("%w: domain", ErrNotFound)
	}
	if _, err := s.requireTenantAdmin(ctx, projectID, d.TenantID, callerID, signIn); err != nil {
		return nil, err
	}
	updated, changed, err := s.domains.SetDomainAllowJoin(ctx, projectID, d.ID, allowJoin)
	if err != nil {
		return nil, err
	}
	if updated == nil {
		return nil, fmt.Errorf("%w: domain", ErrNotFound)
	}
	if changed && s.audit != nil {
		s.audit.Log(ctx, audit.EventDomainJoinSet,
			audit.WithActor(callerID), audit.WithTarget(d.ID),
			audit.WithIP(ip), audit.WithUserAgent(userAgent),
			audit.WithSuccess(true), audit.WithDetails(map[string]any{
				"project_id": projectID,
				"tenant_id":  d.TenantID,
				"domain":     d.Domain,
				"allow_join": allowJoin,
			}),
		)
	}
	return updated, nil
}

// ListJoinableTenants returns the tenant callerID may join by their verified
// email's domain, if there is one they do not already belong to: the claimed
// tenant that has verified that domain and lets it join. A project holds a
// verified domain on one tenant at most, so the list has at most one entry
// today. An account that could not join (an unverified email, a public
// provider's domain, an anonymous, non-human identity or inactive account)
// gets an empty list, as does one already an active member, one removed from
// the tenant (ErrRemovedFromTenant) and one suspended in it
// (ErrMemberSuspended).
func (s *MembershipService) ListJoinableTenants(ctx context.Context, callerID string) ([]*JoinableTenant, error) {
	projectID, err := s.requireProject(ctx)
	if err != nil {
		return nil, err
	}
	if callerID == "" {
		return nil, ErrUnauthenticated
	}
	if s.domains == nil {
		return nil, ErrUnimplemented
	}
	caller, err := s.users.GetUserInProject(ctx, projectID, callerID)
	if err != nil {
		return nil, err
	}
	if caller == nil {
		return nil, fmt.Errorf("%w: caller", ErrNotFound)
	}
	if !isActiveHuman(caller) {
		return []*JoinableTenant{}, nil
	}
	t, _, err := s.joinableTenant(ctx, projectID, caller)
	if err != nil {
		return nil, err
	}
	if t == nil {
		return []*JoinableTenant{}, nil
	}
	m, err := s.memberships.GetMembership(ctx, projectID, t.ID, callerID)
	if err != nil {
		return nil, err
	}
	if m != nil && (m.Status == MembershipStatusActive || m.Status == MembershipStatusSuspended) {
		return []*JoinableTenant{}, nil
	}
	removed, err := s.memberships.IsRemoved(ctx, projectID, t.ID, callerID)
	if err != nil {
		return nil, err
	}
	if removed {
		return []*JoinableTenant{}, nil
	}
	return []*JoinableTenant{{TenantID: t.ID, Name: t.Name}}, nil
}

// JoinTenantByDomain makes callerID a member of tenantID through their
// verified email's domain: the membership is an active member one with
// source MembershipSourceDomain, so it ends when the email leaves the domain
// (migration 0047), as one auto-formation made would. tenantID must be the
// claimed tenant that has verified that domain and lets it join (see
// SetDomainJoin); every other tenant, an unknown one included, is
// ErrPermissionDenied, so the call reveals nothing about tenants the caller
// cannot join. The caller must be an active, signed-up human, and an
// unverified email is ErrEmailVerificationRequired. A human an owner or
// admin removed from the tenant is ErrRemovedFromTenant until a membership
// from another source, such as an accepted invitation, lets them back in,
// and one suspended in it is ErrMemberSuspended until an owner or admin
// restores them.
// The store decides whether the domain still lets them in where it writes
// (MembershipStore.JoinByDomain), so a domain turned off, unverified or
// moved, a suspension or a removal that lands meanwhile refuses the join.
//
// Joining a tenant the caller already belongs to, as ListMyTenants counts
// membership, returns their membership unchanged, whatever its role or
// source, and records nothing. That is checked before whether the domain
// lets them join, so it holds after joining is turned off too, and a retry
// gets the same answer. A join is recorded as EventTenantJoinedByDomain,
// once: of two joins racing for one account, one makes the membership and
// records it, and the other returns it.
func (s *MembershipService) JoinTenantByDomain(ctx context.Context, callerID string, signIn SessionSignIn, tenantID, ip, userAgent string) (*TenantMembership, error) {
	projectID, err := s.requireProject(ctx)
	if err != nil {
		return nil, err
	}
	if callerID == "" {
		return nil, ErrUnauthenticated
	}
	if err := s.refuseHeldSession(ctx, projectID, callerID, signIn); err != nil {
		return nil, err
	}
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return nil, fmt.Errorf("%w: missing tenant_id", ErrInvalidArgument)
	}
	if s.domains == nil {
		return nil, ErrUnimplemented
	}
	caller, err := s.users.GetUserInProject(ctx, projectID, callerID)
	if err != nil {
		return nil, err
	}
	if caller == nil {
		return nil, fmt.Errorf("%w: caller", ErrNotFound)
	}
	if err := refuseManagedAccountPath(ctx, s.logger, projectID, caller, "join_tenant_by_domain"); err != nil {
		return nil, err
	}
	if !isActiveHuman(caller) {
		return nil, fmt.Errorf("%w: only an active, signed-up human may join a tenant", ErrPermissionDenied)
	}
	held, err := s.heldMembership(ctx, projectID, tenantID, caller)
	if err != nil {
		return nil, err
	}
	if held != nil {
		return held, nil
	}
	if !caller.EmailVerified {
		return nil, fmt.Errorf("%w: verify your email before joining a tenant by its domain", ErrEmailVerificationRequired)
	}
	t, d, err := s.joinableTenant(ctx, projectID, caller)
	if err != nil {
		return nil, err
	}
	if t == nil || t.ID != tenantID {
		return nil, fmt.Errorf("%w: your email's domain does not let you join this tenant", ErrPermissionDenied)
	}

	m, changed, err := s.memberships.JoinByDomain(ctx, projectID, tenantID, callerID, d.ID)
	if err != nil {
		return nil, err
	}
	if m == nil {
		return nil, fmt.Errorf("%w: your email's domain does not let you join this tenant", ErrPermissionDenied)
	}
	if changed && s.audit != nil {
		s.audit.Log(ctx, audit.EventTenantJoinedByDomain,
			audit.WithActor(callerID), audit.WithTarget(callerID),
			audit.WithIP(ip), audit.WithUserAgent(userAgent),
			audit.WithSuccess(true), audit.WithDetails(map[string]any{
				"project_id": projectID,
				"tenant_id":  tenantID,
				"domain":     d.Domain,
			}),
		)
	}
	return m, nil
}

// heldMembership returns the membership user holds in tenantID when it is
// one ListMyTenants counts (an active membership of a claimed tenant, one
// from the email's domain only while that domain is verified on the
// tenant), and nil otherwise.
func (s *MembershipService) heldMembership(ctx context.Context, projectID, tenantID string, user *User) (*TenantMembership, error) {
	active, err := s.memberships.GetActiveTenantForUser(ctx, projectID, tenantID, user.ID, verifiedEmailDomain(user))
	if err != nil || active == nil {
		return nil, err
	}
	return s.memberships.GetMembership(ctx, projectID, tenantID, user.ID)
}

// joinableTenant returns the tenant user's verified email's domain lets
// them join, and that domain (joinableTenantForDomain); none while the email
// is unverified.
func (s *MembershipService) joinableTenant(ctx context.Context, projectID string, user *User) (*Tenant, *Domain, error) {
	t, d, _, err := joinableTenantForDomain(ctx, s.domains, s.tenants, s.config(), projectID, verifiedEmailDomain(user))
	return t, d, err
}

// The rules joinableTenantForDomain names when a domain lets nobody join.
const (
	domainJoinNoDomain         = "no_domain"
	domainJoinPublicMailDomain = "public_mail_domain"
	domainJoinNotVerified      = "domain_not_verified"
	domainJoinOff              = "joining_off"
	domainJoinTenantNotClaimed = "tenant_not_claimed"
)

// joinableTenantForDomain returns the tenant the people on domain may join
// by it, and that domain: the claimed tenant that has verified the domain,
// while the domain allows joining. When there is none it returns the rule
// that says so: domain is "" (domainJoinNoDomain) or a public provider's
// (domainJoinPublicMailDomain), no tenant has verified it
// (domainJoinNotVerified), it does not allow joining (domainJoinOff), or its
// tenant is latent or suspended (domainJoinTenantNotClaimed).
func joinableTenantForDomain(ctx context.Context, domains DomainStore, tenants TenantStore, cfg *config.Config, projectID, domain string) (t *Tenant, d *Domain, refusal string, err error) {
	switch {
	case domain == "":
		return nil, nil, domainJoinNoDomain, nil
	case cfg.IsPublicEmailDomain(domain):
		return nil, nil, domainJoinPublicMailDomain, nil
	}
	d, err = domains.GetVerifiedDomain(ctx, projectID, domain)
	switch {
	case err != nil:
		return nil, nil, "", err
	case d == nil:
		return nil, nil, domainJoinNotVerified, nil
	case !d.AllowJoin:
		return nil, nil, domainJoinOff, nil
	}
	t, err = tenants.GetTenant(ctx, projectID, d.TenantID)
	switch {
	case err != nil:
		return nil, nil, "", err
	case t == nil || t.Status != TenantStatusClaimed:
		return nil, nil, domainJoinTenantNotClaimed, nil
	}
	return t, d, "", nil
}
