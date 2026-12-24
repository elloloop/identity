package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/audit"
)

// Setting a tenant up before anybody governs it: an operator registers and
// verifies a claimed tenant's domains and creates its first managed accounts,
// as its owner would with CreateDomain, VerifyDomain and
// CreateTenantInvitation. Each write is refused once the tenant has an owner
// or admin who can sign in (governorsWhoCanSignIn), here before anything is
// counted or looked up, and again by the store in the transaction that
// writes, so a first owner who arrives during the call wins.

var (
	// ErrDomainRecordNotFound is returned by AdminVerifyTenantDomain when the
	// domain's DNS TXT record is not published, or DNS did not answer. Mapped
	// to CodeFailedPrecondition.
	ErrDomainRecordNotFound = errors.New("the domain's DNS TXT record was not found")
	// ErrDomainVerifiedElsewhere is an operator's registration or
	// verification of a domain another tenant of the project has verified.
	// It is ErrAlreadyExists.
	ErrDomainVerifiedElsewhere = fmt.Errorf("%w: another tenant of the project has verified this domain", ErrAlreadyExists)
)

// operatorInviterPrefix marks an invitation's inviter as an operator, not a
// user. User ids are generated, so none starts with it.
const operatorInviterPrefix = "operator:"

// operatorInviter is what the invitations op makes record as their inviter:
// its audit actor, or for the admin secret, which names nobody, its kind.
func operatorInviter(op operatorPrincipal) string {
	if op.actor == "" {
		return operatorInviterPrefix + op.kind
	}
	return operatorInviterPrefix + op.actor
}

// IsOperatorInviter reports whether an invitation's InvitedBy names an
// operator (AdminCreateTenantInvitation) rather than a user.
func IsOperatorInviter(invitedBy string) bool {
	return strings.HasPrefix(invitedBy, operatorInviterPrefix)
}

// WithTenantSetup wires the services whose rules AdminRegisterTenantDomain,
// AdminVerifyTenantDomain, AdminListTenantDomains and
// AdminCreateTenantInvitation apply, and what resolves the project they act
// in. Without them each is ErrUnimplemented.
func (s *ControlPlaneAdminService) WithTenantSetup(domains *DomainService, members *MembershipService, scopes ProjectScopeReader) *ControlPlaneAdminService {
	s.setupDomains = domains
	s.setupMembers = members
	s.setupScopes = scopes
	return s
}

// AdminRegisterTenantDomain registers domain on a claimed tenant nobody
// governs, to be proved by a DNS TXT record, and returns it with the record
// to publish. A domain the tenant already registered is returned as it
// stands, counting nothing; one another tenant has verified is
// ErrDomainVerifiedElsewhere. A registration counts against the tenant's
// domain-attempt cap and is audited as EventTenantDomainRegistered with the
// operator's actor, ip and ua. caller presents the admin secret or a
// tenant_operator credential of the project.
func (s *ControlPlaneAdminService) AdminRegisterTenantDomain(ctx context.Context, caller OperatorCredentials, projectID, tenantID, domain, ip, ua string) (*DomainChallenge, error) {
	op, err := s.authorizeTenantOperator(ctx, caller, projectID, operatorWrite)
	if err != nil {
		return nil, err
	}
	if s.setupDomains == nil {
		return nil, ErrUnimplemented
	}
	projectID, tenantID, err = requireTenantRef(projectID, tenantID)
	if err != nil {
		return nil, err
	}
	name, err := normalizeDomain(domain)
	if err != nil {
		return nil, err
	}
	if err := s.requireUngoverned(ctx, projectID, tenantID); err != nil {
		return nil, err
	}
	d, registered, err := s.setupDomains.registerUngoverned(ctx, projectID, tenantID, name)
	if err != nil {
		return nil, err
	}
	if registered {
		s.auditDomainSetup(ctx, op, audit.EventTenantDomainRegistered, d, ip, ua)
	}
	return challengeOf(d), nil
}

// AdminVerifyTenantDomain looks up the DNS TXT record of one of the domains
// of a claimed tenant nobody governs and marks the domain verified. It makes
// nobody a member. A domain already verified is returned as it stands,
// without a look-up. When the record is not found the domain is marked
// failed, which a later call may still verify, and the call is
// ErrDomainRecordNotFound; a domain another tenant has verified is
// ErrDomainVerifiedElsewhere, and one that is not the tenant's ErrNotFound.
// Each look-up counts against the tenant's domain-attempt cap, and a
// verification is audited as EventTenantDomainVerified with the operator's
// actor, ip and ua. caller is as for AdminRegisterTenantDomain.
func (s *ControlPlaneAdminService) AdminVerifyTenantDomain(ctx context.Context, caller OperatorCredentials, projectID, tenantID, domainID, ip, ua string) (*DomainChallenge, error) {
	op, err := s.authorizeTenantOperator(ctx, caller, projectID, operatorWrite)
	if err != nil {
		return nil, err
	}
	if s.setupDomains == nil {
		return nil, ErrUnimplemented
	}
	projectID, tenantID, err = requireTenantRef(projectID, tenantID)
	if err != nil {
		return nil, err
	}
	domainID = strings.TrimSpace(domainID)
	if domainID == "" {
		return nil, fmt.Errorf("%w: missing domain_id", ErrInvalidArgument)
	}
	if err := s.requireUngoverned(ctx, projectID, tenantID); err != nil {
		return nil, err
	}
	d, verified, err := s.setupDomains.verifyUngoverned(ctx, projectID, tenantID, domainID)
	if err != nil {
		return nil, err
	}
	if verified {
		s.auditDomainSetup(ctx, op, audit.EventTenantDomainVerified, d, ip, ua)
	}
	return challengeOf(d), nil
}

// AdminListTenantDomains returns a tenant's domains, newest first, each with
// its DNS TXT record, whatever the tenant's status and whoever governs it. A
// tenant the project does not hold is ErrNotFound. caller presents the admin
// secret or a tenant_operator credential of the project.
func (s *ControlPlaneAdminService) AdminListTenantDomains(ctx context.Context, caller OperatorCredentials, projectID, tenantID string) ([]*DomainChallenge, error) {
	if _, err := s.authorizeTenantOperator(ctx, caller, projectID, operatorRead); err != nil {
		return nil, err
	}
	if s.setupDomains == nil {
		return nil, ErrUnimplemented
	}
	projectID, tenantID, err := requireTenantRef(projectID, tenantID)
	if err != nil {
		return nil, err
	}
	if _, err := s.getTenant(ctx, projectID, tenantID); err != nil {
		return nil, err
	}
	domains, err := s.setupDomains.domains.ListDomainsByTenant(ctx, projectID, tenantID)
	if err != nil {
		return nil, err
	}
	out := make([]*DomainChallenge, 0, len(domains))
	for _, d := range domains {
		out = append(out, challengeOf(d))
	}
	return out, nil
}

// AdminCreateTenantInvitation creates a managed account of a claimed tenant
// nobody governs, or sends a new set-up link to one of its accounts never
// set up, as CreateManagedSetupInvitation does for an owner: the same rules,
// limits, email and audit records, under the operator's actor. Unlike an
// owner's or admin's, its link may also give ownership, since nobody is there
// to transfer it. The link does not depend on who issued it: it works until it
// expires, an owner or admin of the tenant revokes it, or a newer one
// replaces it. A project that does not exist or is suspended is ErrNotFound.
// caller is as for AdminRegisterTenantDomain.
func (s *ControlPlaneAdminService) AdminCreateTenantInvitation(ctx context.Context, caller OperatorCredentials, projectID string, req ManagedAccountRequest, ip, ua string) (*CreatedInvitation, error) {
	op, err := s.authorizeTenantOperator(ctx, caller, projectID, operatorWrite)
	if err != nil {
		return nil, err
	}
	if s.setupMembers == nil || s.setupMembers.managedSetups == nil || s.setupScopes == nil {
		return nil, ErrUnimplemented
	}
	projectID, tenantID, err := requireTenantRef(projectID, req.TenantID)
	if err != nil {
		return nil, err
	}
	resolved, err := s.setupScopes.ResolveByID(ctx, projectID)
	if err != nil {
		return nil, err
	}
	if resolved == nil {
		return nil, fmt.Errorf("%w: project", ErrNotFound)
	}
	return s.setupMembers.issueManagedSetup(WithProjectScope(ctx, resolved.Scope()), projectID, setupIssuer{
		inviter:       operatorInviter(op),
		actor:         op.actor,
		normalizeRole: normalizeOperatorInvitationRole,
		admit:         func(string) error { return s.requireUngoverned(ctx, projectID, tenantID) },
	}, req, ip, ua)
}

// normalizeOperatorInvitationRole is normalizeInvitationRole for the one
// link that may give ownership: a tenant nobody governs has no owner to
// transfer it (ADR-0018).
func normalizeOperatorInvitationRole(role string) (string, error) {
	if strings.EqualFold(strings.TrimSpace(role), RoleOwner) {
		return RoleOwner, nil
	}
	return normalizeInvitationRole(role)
}

// requireUngoverned refuses an operator's set-up of a tenant that is not the
// project's (ErrNotFound), is not claimed (ErrTenantStatusConflict), or has
// an owner or admin who can sign in (ErrTenantStillGoverned). The store asks
// again where it writes.
func (s *ControlPlaneAdminService) requireUngoverned(ctx context.Context, projectID, tenantID string) error {
	t, err := s.getTenant(ctx, projectID, tenantID)
	if err != nil {
		return err
	}
	if t.Status != TenantStatusClaimed {
		return fmt.Errorf("%w: the tenant is %s", ErrTenantStatusConflict, t.Status)
	}
	governors, err := s.governorsWhoCanSignIn(ctx, projectID, tenantID)
	if err != nil {
		return err
	}
	if len(governors) > 0 {
		return ErrTenantStillGoverned
	}
	return nil
}

// auditDomainSetup records event, op's change to d, one of a tenant's
// domains, in the project's trail.
func (s *ControlPlaneAdminService) auditDomainSetup(ctx context.Context, op operatorPrincipal, event audit.EventType, d *Domain, ip, ua string) {
	s.audit.Log(WithProjectScope(ctx, &ProjectScope{ProjectID: d.ProjectID}), event,
		audit.WithActor(op.actor), audit.WithIP(ip), audit.WithUserAgent(ua), audit.WithSuccess(true),
		audit.WithDetails(map[string]any{
			"project_id": d.ProjectID, "tenant_id": d.TenantID, "domain_id": d.ID, "domain": d.Domain,
		}))
}

// registerUngoverned registers name, a normalized domain, on tenantID while
// nobody governs it, and reports whether it did: a registration the tenant
// already has is returned as it stands.
func (s *DomainService) registerUngoverned(ctx context.Context, projectID, tenantID, name string) (d *Domain, registered bool, err error) {
	if d, err = s.ownDomain(ctx, projectID, tenantID, name); err != nil || d != nil {
		return d, false, err
	}
	if err := s.recordAttempt(ctx, projectID, tenantID); err != nil {
		return nil, false, err
	}
	d = &Domain{
		ProjectID: projectID, TenantID: tenantID, Domain: name,
		VerificationMethod: DomainVerificationDNSTXT, Status: DomainStatusPending,
	}
	_, err = s.domains.CreateDomainUngoverned(ctx, d)
	if errors.Is(err, ErrAlreadyExists) {
		// Registered by a call beside this one, or verified by another tenant.
		if d, err = s.ownDomain(ctx, projectID, tenantID, name); err == nil && d == nil {
			err = ErrDomainVerifiedElsewhere
		}
		return d, false, err
	}
	if err != nil {
		return nil, false, err
	}
	return d, true, nil
}

// ownDomain returns tenantID's registration of name, or nil.
func (s *DomainService) ownDomain(ctx context.Context, projectID, tenantID, name string) (*Domain, error) {
	domains, err := s.domains.ListDomainsByTenant(ctx, projectID, tenantID)
	if err != nil {
		return nil, err
	}
	for _, d := range domains {
		if strings.EqualFold(d.Domain, name) {
			return d, nil
		}
	}
	return nil, nil //nolint:nilnil // no such registration is an answer, not an error
}

// verifyUngoverned verifies tenantID's domain domainID by its DNS TXT record
// while nobody governs the tenant, and reports whether this call did: a
// domain another call has verified is returned as it stands.
func (s *DomainService) verifyUngoverned(ctx context.Context, projectID, tenantID, domainID string) (d *Domain, verified bool, err error) {
	d, err = s.domains.GetDomain(ctx, projectID, domainID)
	if err != nil {
		return nil, false, err
	}
	if d == nil || d.TenantID != tenantID {
		return nil, false, fmt.Errorf("%w: domain", ErrNotFound)
	}
	if d.Status == DomainStatusVerified {
		return d, false, nil
	}
	if err := requireDNSMethod(d); err != nil {
		return nil, false, err
	}
	if err := s.recordAttempt(ctx, projectID, tenantID); err != nil {
		return nil, false, err
	}
	status := DomainStatusVerified
	if !s.challengePublished(ctx, projectID, d) {
		status = DomainStatusFailed
	}
	d, changed, err := s.domains.SetDomainStatusUngoverned(ctx, projectID, tenantID, d.ID, status)
	if err != nil {
		if errors.Is(err, ErrAlreadyExists) {
			err = ErrDomainVerifiedElsewhere
		}
		return nil, false, err
	}
	if d.Status != DomainStatusVerified {
		s.logger.Info("tenant_domain_record_not_found",
			zap.String("project_id", projectID), zap.String("tenant_id", tenantID), zap.String("domain_id", d.ID))
		return nil, false, ErrDomainRecordNotFound
	}
	return d, changed, nil
}
