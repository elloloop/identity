package service

import (
	"context"
	"fmt"

	"github.com/elloloop/identity/internal/observability"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"

	"go.uber.org/zap"
)

// enforceProjectAccessSignup gates a SELF-SIGNUP (account-creation) attempt
// against the resolved project's access policy. In invite mode self-signup is
// DENIED (its distinguishing behavior); open permits, closed/unset deny, and
// allowlist permits only a listed email — and whatever the mode admits, the
// project's deny layer then subtracts from (ProjectAccessConfig.denies), so
// "open" is not by itself a guarantee of admission.
func (s *AuthService) enforceProjectAccessSignup(ctx context.Context, email canonicalEmail) error {
	return s.enforceProjectAccess(ctx, email, true)
}

// signupAdmission is what lets an invite project create the account of an
// address its owner has just proven: an open tenant invitation, or a domain
// that lets its people join a tenant. Exactly one is set.
type signupAdmission struct {
	invitation *TenantInvitation
	joinDomain *Domain
}

// enforceProjectAccessProvenSignup gates an account creation for an address
// whose owner has just proven they hold it (a provider that verified it, or a
// redeemed emailed code or link). On an invite project, an address
// provenSignupAdmission admits and the deny layer does not refuse is let in,
// and the admission is returned for the caller to record once the account
// exists. Every other address gets enforceProjectAccessSignup's answer. method
// and provider name the sign-in that proved the address, for the log line a
// domain's refusal writes (signup_not_admitted_by_domain_join).
func (s *AuthService) enforceProjectAccessProvenSignup(ctx context.Context, email canonicalEmail, method, provider string) (*signupAdmission, error) {
	scope := ProjectScopeFromContext(ctx)
	if scope != nil && scope.Access.mode() == AccessModeInvite && !scope.Access.denies(s.cfg, email) {
		admission, domainRefusal := s.provenSignupAdmission(ctx, scope, email)
		if admission != nil {
			return admission, nil
		}
		if domainRefusal != "" {
			observability.LoggerFor(ctx, s.logger).Info("signup_not_admitted_by_domain_join", append(s.domainJoinLogFields(ctx, email),
				zap.String("method", method), zap.String("provider", provider), zap.String("reason", domainRefusal))...)
		}
	}
	return nil, s.enforceProjectAccessSignup(ctx, email)
}

// provenSignupAdmission is what lets an invite project create email's account
// once its owner proves the address, or nil: an open invitation
// (openInvitationFor), else a domain that lets its people join
// (joinableDomainFor), whose refusal it returns when neither admits. Sending
// a code and redeeming it ask this one question, so a code goes only where
// redeeming it creates the account. Both lookups run for every address, so
// the time the decision takes does not tell which, if either, admits it.
func (s *AuthService) provenSignupAdmission(ctx context.Context, scope *ProjectScope, email canonicalEmail) (*signupAdmission, string) {
	inv := s.openInvitationFor(ctx, scope, email)
	joinDomain, domainRefusal := s.joinableDomainFor(ctx, scope, email)
	switch {
	case inv != nil:
		return &signupAdmission{invitation: inv}, ""
	case joinDomain != nil:
		return &signupAdmission{joinDomain: joinDomain}, ""
	default:
		return nil, domainRefusal
	}
}

// logDomainJoinCodeDecision logs whether a domain open to joining lets a
// sign-in code go to email, which has no account, on a project with
// access.admit_domain_join: signup_code_allowed_by_domain_join, or
// signup_code_withheld_by_domain_join with the rule that refused. An address
// an invitation admits is that path's, and logs nothing here.
func (s *AuthService) logDomainJoinCodeDecision(ctx context.Context, scope *ProjectScope, email canonicalEmail, admission *signupAdmission, refusal string) {
	switch {
	case !scope.Access.AdmitDomainJoin || (admission != nil && admission.invitation != nil):
		return
	case admission != nil:
		observability.LoggerFor(ctx, s.logger).Info("signup_code_allowed_by_domain_join", append(s.domainJoinLogFields(ctx, email),
			zap.String("tenant_id", admission.joinDomain.TenantID), zap.String("domain_id", admission.joinDomain.ID))...)
	default:
		observability.LoggerFor(ctx, s.logger).Info("signup_code_withheld_by_domain_join", append(s.domainJoinLogFields(ctx, email),
			zap.String("reason", refusal))...)
	}
}

// domainJoinLogFields are the fields every domain-join decision logs: the
// project and the address's domain, never the address.
func (s *AuthService) domainJoinLogFields(ctx context.Context, email canonicalEmail) []zap.Field {
	return []zap.Field{
		zap.String("project_id", s.projectID(ctx)),
		zap.String("email_domain", emailDomain(FoldEmail(string(email)))),
	}
}

// recordInvitedSignup logs and audits an account an invitation admitted, once
// it exists.
func (s *AuthService) recordInvitedSignup(ctx context.Context, user *User, inv *TenantInvitation, ipAddr, userAgent string) {
	projectID := s.projectID(ctx)
	domain := emailDomain(user.Email)
	observability.LoggerFor(ctx, s.logger).Info("signup_admitted_by_tenant_invitation",
		zap.String("project_id", projectID),
		zap.String("user_id", user.ID),
		zap.String("invitation_id", inv.ID),
		zap.String("email_domain", domain))
	s.audit.Log(ctx, audit.EventSignupAdmittedByInvitation,
		audit.WithTarget(user.ID),
		audit.WithIP(ipAddr),
		audit.WithUserAgent(userAgent),
		audit.WithSuccess(true),
		audit.WithDetails(map[string]any{
			"project_id":    projectID,
			"invitation_id": inv.ID,
			"tenant_id":     inv.TenantID,
			"invited_by":    inv.InvitedBy,
			"email_domain":  domain,
		}))
}

// recordDomainJoinSignup logs and audits an account a domain open to joining
// admitted, once it exists. method and provider name the sign-in that proved
// the address.
func (s *AuthService) recordDomainJoinSignup(ctx context.Context, user *User, joinDomain *Domain, method, provider, ipAddr, userAgent string) {
	projectID := s.projectID(ctx)
	domain := emailDomain(user.Email)
	observability.LoggerFor(ctx, s.logger).Info("signup_admitted_by_domain_join",
		zap.String("project_id", projectID),
		zap.String("user_id", user.ID),
		zap.String("tenant_id", joinDomain.TenantID),
		zap.String("domain_id", joinDomain.ID),
		zap.String("email_domain", domain),
		zap.String("method", method),
		zap.String("provider", provider))
	s.audit.Log(ctx, audit.EventSignupAdmittedByDomainJoin,
		audit.WithTarget(user.ID),
		audit.WithIP(ipAddr),
		audit.WithUserAgent(userAgent),
		audit.WithSuccess(true),
		audit.WithDetails(map[string]any{
			"project_id":   projectID,
			"tenant_id":    joinDomain.TenantID,
			"domain_id":    joinDomain.ID,
			"email_domain": domain,
		}))
}

// openInvitationFor is the open tenant invitation that lets an invite project
// create email's account, or nil: the project opted in
// (access.admit_tenant_invitations), lets people create their own email
// accounts (accounts.email_signup self), and OpenInvitationReader finds one.
// A lookup error is "none", which fails closed.
func (s *AuthService) openInvitationFor(ctx context.Context, scope *ProjectScope, email canonicalEmail) *TenantInvitation {
	if s.openInvitations == nil || !scope.Access.AdmitTenantInvitations || scope.Accounts.emailSignup() != SignupSelf {
		return nil
	}
	projectID := s.projectID(ctx)
	inv, err := s.openInvitations.OpenInvitationForEmail(ctx, projectID, string(email), s.nowMs())
	if err != nil {
		observability.LoggerFor(ctx, s.logger).Warn("signup_invitation_lookup_failed",
			zap.String("project_id", projectID),
			zap.String("email_domain", emailDomain(string(email))),
			zap.Error(err))
		return nil
	}
	return inv
}

// The rules joinableDomainFor names, besides joinableTenantForDomain's, when
// a domain admits no account.
const (
	domainJoinUnavailable        = "unavailable"
	domainJoinEmailSignupNotSelf = "email_signup_not_self"
	domainJoinLookupFailed       = "lookup_failed"
	domainJoinSelfServiceTenant  = "self_service_tenant"
	domainJoinPasswordlessOff    = "passwordless_signup_off"
)

// joinableDomainFor is the domain that lets an invite project create email's
// account: the project opted in (access.admit_domain_join), lets people create
// their own email accounts (accounts.email_signup self), and the address's
// domain is one JoinTenantByDomain would let it join by
// (joinableTenantForDomain), of a tenant not made through self-service
// CreateTenant (its CreatedBy is empty). Anyone may make a self-service tenant
// and verify a domain they own, so such a tenant admits nobody, as for an
// invitation (OpenInvitationReader). When none does it returns the rule that
// refused, or "" for a project that did not opt in. A lookup error refuses.
func (s *AuthService) joinableDomainFor(ctx context.Context, scope *ProjectScope, email canonicalEmail) (*Domain, string) {
	switch {
	case !scope.Access.AdmitDomainJoin:
		return nil, ""
	case s.joinDomains == nil || s.joinTenants == nil:
		return nil, domainJoinUnavailable
	case scope.Accounts.emailSignup() != SignupSelf:
		return nil, domainJoinEmailSignupNotSelf
	}
	projectID := s.projectID(ctx)
	domain := emailDomain(FoldEmail(string(email)))
	t, joinDomain, refusal, err := joinableTenantForDomain(ctx, s.joinDomains, s.joinTenants, s.cfg, projectID, domain)
	switch {
	case err != nil:
		observability.LoggerFor(ctx, s.logger).Warn("signup_domain_join_lookup_failed",
			zap.String("project_id", projectID),
			zap.String("email_domain", domain),
			zap.Error(err))
		return nil, domainJoinLookupFailed
	case t == nil:
		return nil, refusal
	case t.CreatedBy != "":
		return nil, domainJoinSelfServiceTenant
	}
	return joinDomain, ""
}

// enforceProjectAccessLogin gates a LOGIN or invitation acceptance by an
// already-provisioned user against the resolved project's access policy. In
// invite mode it PERMITS (an existing/invited user gets in) — the only mode
// where it diverges from the signup guard; open permits, closed/unset deny, and
// allowlist permits only a listed email. The deny layer then subtracts from
// whatever the mode admitted, on login exactly as on signup.
func (s *AuthService) enforceProjectAccessLogin(ctx context.Context, email canonicalEmail) error {
	return s.enforceProjectAccess(ctx, email, false)
}

// enforceProjectAccess is the shared core. It reads the resolved project's
// access mode off the request scope and decides whether email may proceed in
// the given context (isSignup selects self-signup vs login/invite semantics).
//
// The mode matrix:
//
//	mode        self-signup          login / invitation-accept
//	open        permit               permit
//	allowlist   permit iff on list   permit iff on list
//	invite      DENY                 permit
//	closed      DENY                 DENY
//	unset/other DENY                 DENY   (default-DENY, fail-closed)
//
// The matrix is only the first half. Whatever it admits, the project's deny
// layer then subtracts from — see ProjectAccessConfig.denies — so a "permit"
// above means "not refused by the mode", not "admitted".
//
// Scope resolution and fail direction:
//   - No scope in context (a direct service call, or a deployment with neither
//     a control plane nor a default project) imposes NO gate — there is no
//     project to gate against. In a served deployment the project-resolution
//     middleware ALWAYS injects a scope (a resolved project, or the default
//     project pinned with its env-configured access mode), so this nil case is
//     not a production auth path.
//   - A scope WITH an unset/empty/unrecognized mode DENIES. This is the
//     default-DENY inversion: a project (or the env default project) that was
//     never explicitly opened cannot authenticate anyone. A malformed access
//     block never reaches here as "open" — ParseProjectConfig rejects it and the
//     resolver refuses the project.
//
// The email is a canonicalEmail — canonicalized exactly once by the caller (the
// type makes a raw string a compile error here), so every entry point compares
// like-against-like regardless of how far each path had normalized the address,
// with no redundant re-canonicalization on the auth hot path. Denials are
// generic and account-agnostic (anti-enumeration): they reveal neither account
// existence nor the allowlist's contents; a self-signup blocked by invite mode
// returns ErrSignupByInvitationOnly, every other denial returns
// ErrAccessNotAllowed.
func (s *AuthService) enforceProjectAccess(ctx context.Context, email canonicalEmail, isSignup bool) error {
	scope := ProjectScopeFromContext(ctx)
	if scope == nil {
		return nil
	}
	access := scope.Access
	if accessPermits(s.cfg, access, email, isSignup) {
		if isSignup {
			return s.enforceEmailSelfSignup(ctx, scope)
		}
		return nil
	}
	// Name WHICH half refused. With a deny layer configured, a refusal on an
	// open project logs mode=open beside a denial, which reads as a
	// contradiction and sends the operator to the wrong config field — the
	// allowlist-composition case is worse still, where the mode admitted the
	// address and only the deny layer refused it.
	observability.LoggerFor(ctx, s.logger).Info("project_access_denied",
		zap.String("project_id", s.projectID(ctx)),
		zap.String("mode", access.mode()),
		zap.Bool("deny_layer", access.denies(s.cfg, email)),
		zap.Bool("signup", isSignup),
		zap.String("email_domain", emailDomain(string(email))))
	if isSignup && access.mode() == AccessModeInvite {
		return ErrSignupByInvitationOnly
	}
	return ErrAccessNotAllowed
}

// enforceAccountAccessLogin is the login-time access rule for an EXISTING
// account, applied identically on every sign-in path and on refresh, so an
// account never signs in where it could not refresh or the reverse.
//
// An account with an email is judged by its email, as enforceProjectAccessLogin
// always has. A username account has no email for an allowlist or deny layer
// to match, so it is judged by the mode alone:
//
//	mode        username account     managed child
//	open        permit               permit
//	invite      permit               permit
//	allowlist   DENY                 permit
//	closed      DENY                 permit
//	unset       DENY                 permit
//
// open and invite admit an account that exists, whoever created it. allowlist
// and closed refuse it, so turning a project closed stops every username
// account a stranger could have signed up for while it was open. A managed
// child keeps signing in under every mode: whether it may exist was settled by
// its guardian's standing (CreateManagedChildAccount succeeds under
// invite/closed), and its guardian edge is what identifies it.
//
// A non-human identity is never admitted here: it signs in by its key, and
// the access mode, which judges humans by their address, does not apply to
// it (ADR-0025).
func (s *AuthService) enforceAccountAccessLogin(ctx context.Context, user *User) error {
	if user.IsNonHumanIdentity() {
		return ErrNonHumanIdentitySignIn
	}
	if user.Email != "" || user.Username == "" {
		return s.enforceProjectAccessLogin(ctx, canonicalize(user.Email))
	}
	scope := ProjectScopeFromContext(ctx)
	if scope == nil {
		return nil
	}
	if usernameAccountsAdmitted(scope.Access) {
		return nil
	}
	edges, err := s.repo(ctx).ListGuardiansOfChild(ctx, user.ID, 1, 0)
	if err != nil {
		return fmt.Errorf("checking guardianship: %w", err)
	}
	if len(edges) > 0 {
		return nil
	}
	observability.LoggerFor(ctx, s.logger).Info("project_access_denied",
		zap.String("project_id", s.projectID(ctx)),
		zap.String("mode", scope.Access.mode()),
		zap.Bool("username_account", true))
	return ErrAccessNotAllowed
}

// enforceEmailAdded refuses an account with no email (a username account)
// adding one where the project does not let people create their own email
// accounts: that would make it a self-created email account by another door.
// An account that already has an email is changing it, not adding one.
func (s *AuthService) enforceEmailAdded(ctx context.Context, user *User) error {
	scope := ProjectScopeFromContext(ctx)
	if scope == nil || user.Email != "" {
		return nil
	}
	return s.enforceEmailSelfSignup(ctx, scope)
}

// enforceEmailSelfSignup refuses a self-signup the access mode admitted when
// the project does not let people create their own email accounts
// (accounts.email_signup "admin" or "off"). Like the mode check it is DB-free
// and says nothing about whether the address has an account.
func (s *AuthService) enforceEmailSelfSignup(ctx context.Context, scope *ProjectScope) error {
	mode := scope.Accounts.emailSignup()
	err := selfSignupRefusal(mode)
	if err != nil {
		observability.LoggerFor(ctx, s.logger).Info("email_self_signup_refused", zap.String("project_id", s.projectID(ctx)), zap.String("email_signup", mode))
	}
	return err
}

// accessAllowsCodeSend reports whether a request-phase LOGIN credential email (a
// passwordless OTP or magic link) may be dispatched to email under the resolved
// project's access mode. It exists for the login endpoints that must stay
// enumeration-safe: a fail-fast denial there would leak account existence, so
// instead the send is silently skipped while the response is unchanged, and the
// authoritative deny happens at redemption. (Self-signup endpoints do not use
// this — they fail fast, since their access check is DB-free and leaks nothing.)
//
// It gates spam/SMTP-abuse — a closed or off-list allowlist project must not
// emit credential mail to arbitrary addresses. Invite mode sends to an
// already-provisioned user, and, while passwordless sign-up is on, to an
// address whose redemption would create the account (provenSignupAdmission); a
// code to anyone else would be undeliverable spam, since redemption refuses it.
//
// It fails CLOSED: no permit → no send, and a user-existence lookup error also
// suppresses the send.
func (s *AuthService) accessAllowsCodeSend(ctx context.Context, email canonicalEmail) bool {
	scope := ProjectScopeFromContext(ctx)
	if scope == nil {
		return true
	}
	// A denied address must not receive credential mail either — otherwise a
	// blocked domain still costs SMTP reputation and tells the recipient the
	// project knows them.
	if scope.Access.denies(s.cfg, email) {
		return false
	}
	switch scope.Access.mode() {
	case AccessModeOpen:
		return s.selfSignupOrExisting(ctx, scope, email)
	case AccessModeAllowlist:
		return scope.Access.permits(email) && s.selfSignupOrExisting(ctx, scope, email)
	case AccessModeInvite:
		// The existence check uses the same canonical key accounts are stored
		// under — otherwise a real user requesting with non-canonical casing/dots
		// would miss and have their OTP silently dropped. The caller canonicalized
		// once; the type carries that guarantee here. Mirrors the allowlist branch.
		// Every lookup runs for every address, so the time the decision takes
		// does not tell an account from an admission from neither.
		exists := s.userExists(ctx, email)
		var admission *signupAdmission
		refusal := domainJoinPasswordlessOff
		if s.authPolicy(ctx).PasswordlessSignupEnabled() {
			admission, refusal = s.provenSignupAdmission(ctx, scope, email)
		}
		if !exists {
			s.logDomainJoinCodeDecision(ctx, scope, email, admission, refusal)
		}
		return exists || admission != nil
	default:
		// AccessModeClosed and any unset/unrecognized mode: never send.
		return false
	}
}

// selfSignupOrExisting is the send rule for a project that lets people create
// their own email accounts: anyone the mode admits may get a code, since
// redeeming it can create the account. When only admins create them (or
// email accounts are off), a code to an address with no account is
// undeliverable spam, as in invite mode, so only an existing account gets one.
func (s *AuthService) selfSignupOrExisting(ctx context.Context, scope *ProjectScope, email canonicalEmail) bool {
	if scope.Accounts.emailSignup() == SignupSelf {
		return true
	}
	return s.userExists(ctx, email)
}

// userExists treats a lookup error as "does not exist" so the caller fails
// closed on the DB-error path rather than admitting a send as though an account
// were present.
func (s *AuthService) userExists(ctx context.Context, email canonicalEmail) bool {
	u, err := s.repo(ctx).FindUserByEmail(ctx, string(email))
	if err != nil {
		observability.LoggerFor(ctx, s.logger).Warn("access_send_user_lookup_failed", zap.Error(err))
		return false
	}
	return u != nil
}

// accessPermits applies the mode matrix and then the deny layer to a single
// (email, context) pair. It is
// a pure decision function (no I/O) so it is unit-testable in isolation. The
// email is already canonical (the type enforces it), so it never re-normalizes.
func accessPermits(cfg *config.Config, access ProjectAccessConfig, email canonicalEmail, isSignup bool) bool {
	if !modeAdmits(access, email, isSignup) {
		return false
	}
	// The deny layer subtracts from whatever the mode admitted, and runs on
	// BOTH signup and login. Gating only signup would leave the restriction
	// permanently half-applied: a project that switches to work-email-only
	// keeps authenticating every consumer address that registered before the
	// switch, with no path to convergence. This mirrors the allowlist, which
	// has always gated login as well as signup.
	return !access.denies(cfg, email)
}

// modeAdmits applies the mode matrix alone — the "who may enter" half, before
// the deny layer subtracts from it.
func modeAdmits(access ProjectAccessConfig, email canonicalEmail, isSignup bool) bool {
	switch access.mode() {
	case AccessModeOpen:
		return true
	case AccessModeAllowlist:
		return access.permits(email)
	case AccessModeInvite:
		// Self-signup is the one thing invite-only forbids; login and invitation
		// acceptance (isSignup=false) are how an invited user gets in.
		return !isSignup
	default:
		// AccessModeClosed and any unset/unrecognized mode: default-DENY.
		return false
	}
}

// usernameAccountsAdmitted reports whether the mode admits username accounts
// that are not managed children: open and invite do; allowlist, closed and an
// unset mode, which have no email to judge them by, do not.
func usernameAccountsAdmitted(access ProjectAccessConfig) bool {
	switch access.mode() {
	case AccessModeOpen, AccessModeInvite:
		return true
	}
	return false
}
