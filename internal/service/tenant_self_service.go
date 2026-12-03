package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
)

// Self-service tenants: a signed-in person creates a tenant they own
// (CreateTenant) and lists the tenants they may act in (ListMyTenants).
// Choosing one of those for an access token is RefreshToken's tenant_id
// (AuthService.WithTenantSelection).

// tenantNameMaxRunes bounds a self-service tenant's name.
const tenantNameMaxRunes = 100

var (
	// ErrSelfServiceTenantsDisabled is returned by CreateTenant when the
	// caller's project has not turned self-service tenants on
	// (tenants.self_service, or GATEWAY_SELF_SERVICE_TENANTS_ENABLED for the
	// default project). Mapped to CodeFailedPrecondition.
	ErrSelfServiceTenantsDisabled = errors.New("this project does not let users create tenants")
	// ErrTenantSelectionDisabled is returned by RefreshToken when it names a
	// tenant and the server does not select tenants
	// (GATEWAY_TENANT_SELECTION_ENABLED off, or a driver without tenants).
	// Mapped to CodeFailedPrecondition.
	ErrTenantSelectionDisabled = errors.New("tenant selection is not enabled on this server")
	// ErrTenantCreationLimited is returned when the caller has already created
	// the configured number of tenants in the current window
	// (GATEWAY_SELF_SERVICE_TENANTS_MAX_PER_USER per
	// GATEWAY_SELF_SERVICE_TENANTS_WINDOW_SECONDS). Mapped to
	// CodeResourceExhausted.
	ErrTenantCreationLimited = errors.New("too many tenants created recently; try again later")
)

// TenantSelectionRefusal says why RefreshToken refused the tenant it named.
type TenantSelectionRefusal int

const (
	// TenantSelectionNotEnabled: the server does not select tenants
	// (ErrTenantSelectionDisabled).
	TenantSelectionNotEnabled TenantSelectionRefusal = iota + 1
	// TenantSelectionNotAMember: the user may not act in the tenant
	// (ErrPermissionDenied).
	TenantSelectionNotAMember
	// TenantSelectionUnavailable: the membership or the tenant's login
	// policy could not be read (ErrUnavailable).
	TenantSelectionUnavailable
	// TenantSelectionLoginPolicy: the tenant's login policy does not admit
	// the session (ErrPermissionDenied).
	TenantSelectionLoginPolicy
	// TenantSelectionPhoneRequired: the tenant's login policy requires a
	// verified phone number the account does not have
	// (ErrPhoneVerificationRequired).
	TenantSelectionPhoneRequired
)

// TenantSelectionRefusedError is RefreshToken's refusal of the tenant it was
// asked to select. It is made before the refresh token is consumed, so the
// same token still rotates, which is what lets a client retry with it; no
// other RefreshToken error says so. Err is the refusal, whose sentinel sets
// the code.
type TenantSelectionRefusedError struct {
	Reason TenantSelectionRefusal
	Err    error
	// PhoneCallingCodes, on a TenantSelectionPhoneRequired refusal, are the
	// country calling codes the tenant accepts a verified phone of, in the
	// policy's order; empty when it accepts any country.
	PhoneCallingCodes []string
}

func (e *TenantSelectionRefusedError) Error() string { return e.Err.Error() }

func (e *TenantSelectionRefusedError) Unwrap() error { return e.Err }

// auditReasonCreationLimit is the `reason` detail of a creation refused by
// the per-user limit.
const auditReasonCreationLimit = "creation_limit"

// WithAudit wires the audit trail CreateTenant, TransferTenantOwnership and
// JoinTenantByDomain record into. A nil logger (the default) records
// nothing.
func (s *MembershipService) WithAudit(l *audit.Logger) *MembershipService {
	s.audit = l
	return s
}

// CreatedTenant is the result of CreateTenant: the new tenant and the
// caller's owner membership in it.
type CreatedTenant struct {
	Tenant     *Tenant
	Membership *TenantMembership
}

// CreateTenant creates a claimed tenant named name with callerID as its active
// owner. The project must allow it (ProjectTenantsConfig.SelfService) and the
// caller must be an active, permanent human with a verified email: an
// anonymous account is swept by retention and a non-human identity cannot hold
// what it would own, so either would leave an ownerless tenant behind.
//
// There is no idempotency key, as for the other governance creates: a client
// that retries after a lost response may create a second tenant, bounded by
// the per-user limit, and reconciles with ListMyTenants.
func (s *MembershipService) CreateTenant(ctx context.Context, callerID, name, ip, userAgent string) (*CreatedTenant, error) {
	projectID, err := s.requireProject(ctx)
	if err != nil {
		return nil, err
	}
	if callerID == "" {
		return nil, ErrUnauthenticated
	}
	if !ProjectScopeFromContext(ctx).Tenants.SelfService {
		return nil, ErrSelfServiceTenantsDisabled
	}
	name, err = normalizeText("name", name, tenantNameMaxRunes)
	if err != nil {
		return nil, err
	}

	caller, err := s.users.GetUserInProject(ctx, projectID, callerID)
	if err != nil {
		return nil, err
	}
	if caller == nil {
		return nil, fmt.Errorf("%w: caller", ErrNotFound)
	}
	if err := refuseManagedAccountPath(ctx, s.logger, projectID, caller, "create_tenant"); err != nil {
		return nil, err
	}
	// The caller becomes the owner, so they are held to the owner's rule. A
	// tenant's owner sends its invitations, so an address nobody has proven
	// may not make one: throwaway accounts would multiply that mail.
	switch judgeTenantOwner(caller) {
	case notAnActiveHuman:
		return nil, fmt.Errorf("%w: only an active, signed-up human may create a tenant", ErrPermissionDenied)
	case ownerEmailUnverified:
		return nil, fmt.Errorf("%w: verify your email before creating a tenant", ErrEmailVerificationRequired)
	}

	perUser, window := NewHostBounds(s.config()).TenantCreationLimitFor(ProjectScopeFromContext(ctx))
	now := s.nowFunc()
	tenant, membership, err := s.tenants.CreateOwnedTenant(ctx, OwnedTenantRequest{
		ProjectID:     projectID,
		Name:          name,
		OwnerID:       callerID,
		MaxPerWindow:  perUser,
		WindowStartMs: now.Add(-window).UnixMilli(),
		NowMs:         now.UnixMilli(),
	})
	if errors.Is(err, ErrTenantCreationLimited) {
		s.auditTenantCreated(ctx, callerID, false, ip, userAgent, map[string]any{
			"project_id": projectID, "reason": auditReasonCreationLimit,
		})
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	s.auditTenantCreated(ctx, callerID, true, ip, userAgent, map[string]any{
		"project_id": projectID, "tenant_id": tenant.ID,
	})
	return &CreatedTenant{Tenant: tenant, Membership: membership}, nil
}

// ListMyTenants returns the tenants callerID may act in within the caller's
// project: every claimed tenant they hold an active membership in, however
// the membership began — except one they belong to only through their
// email's domain while that email is unverified or no longer on a domain the
// tenant has verified. Suspended tenants and memberships that are not active
// are left out too, and for a session a recovery email opened every
// membership the email's domain gave, so the list is exactly the set
// RefreshToken may select from. A session no one vouched for how it was
// opened (AMRUnvouched) is treated as one a recovery email opened in a
// project whose recovery emails sign in (recovery_emails.sign_in), and is
// listed its explicit memberships only there
// (SessionSignIn.treatedAsRecoverySession).
func (s *MembershipService) ListMyTenants(ctx context.Context, callerID string, signIn SessionSignIn) ([]*UserTenant, error) {
	projectID, err := s.requireProject(ctx)
	if err != nil {
		return nil, err
	}
	if callerID == "" {
		return nil, ErrUnauthenticated
	}
	caller, err := s.users.GetUserInProject(ctx, projectID, callerID)
	if err != nil {
		return nil, err
	}
	if caller == nil {
		return nil, fmt.Errorf("%w: caller", ErrNotFound)
	}
	domain := memberDomain(caller, signIn.treatedAsRecoverySession(recoveryEmailsConfig(ProjectScopeFromContext(ctx))))
	tenants, err := s.memberships.ListActiveTenantsForUser(ctx, projectID, callerID, domain)
	if err != nil {
		return nil, err
	}
	out := tenants[:0]
	for _, t := range tenants {
		if actsInTenant(t, domain) {
			out = append(out, t)
		}
	}
	return out, nil
}

// actsInTenant reports whether a session may act in t, a tenant a
// UserTenantReader returned for its account when asked with domain
// (memberDomain). A membership derived from the email's domain proves
// nothing until the email is: with GATEWAY_AUTH_REQUIRE_VERIFIED_EMAIL off,
// anyone may sign up with an address on a company's domain, and must not be
// able to act as that company's member. The reader applies the whole rule,
// since only it holds the tenant's verified domains; this checks again the
// part the service can, so a reader that ignores emailDomain still never
// admits a session the domain may not.
func actsInTenant(t *UserTenant, domain string) bool {
	return t.Source != MembershipSourceDomain || domain != ""
}

// memberDomain is the domain a session's account may be a tenant's member
// through: verifiedEmailDomain, or "" for a session a recovery email opened.
// That session proved a mailbox other than the account's email, so a tenant
// that admits by the email's domain does not admit it. Explicit memberships
// (an invitation, an operator's add) still apply.
func memberDomain(user *User, byRecoveryEmail bool) string {
	if byRecoveryEmail {
		return ""
	}
	return verifiedEmailDomain(user)
}

// verifiedEmailDomain is the domain user's email may make them a member
// through: the part after the address's last '@' under FoldEmail, as
// users.email_domain holds it, once the email is verified, and "" while it
// is not. An account that changes its email to another verified address
// keeps no membership the old domain gave it: the reader matches the new
// domain against the tenant's, and the store ends the old domain's
// memberships with the change (migration 0047).
func verifiedEmailDomain(user *User) string {
	if !user.EmailVerified {
		return ""
	}
	return emailDomain(FoldEmail(user.Email))
}

// config is the service's configuration, or the defaults when none is wired.
func (s *MembershipService) config() *config.Config {
	return configOrDefaults(s.cfg)
}

// configOrDefaults is cfg, or the zero Config — whose getters answer the
// defaults — when cfg is nil.
func configOrDefaults(cfg *config.Config) *config.Config {
	if cfg == nil {
		return &config.Config{}
	}
	return cfg
}

// auditTenantCreated records one CreateTenant outcome; actor and target are
// both the creator.
func (s *MembershipService) auditTenantCreated(ctx context.Context, callerID string, ok bool, ip, userAgent string, details map[string]any) {
	if s.audit == nil {
		return
	}
	s.audit.Log(ctx, audit.EventTenantCreated,
		audit.WithActor(callerID), audit.WithTarget(callerID),
		audit.WithIP(ip), audit.WithUserAgent(userAgent),
		audit.WithSuccess(ok), audit.WithDetails(details),
	)
}
