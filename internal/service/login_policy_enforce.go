package service

import (
	"context"
	"fmt"
	"strings"

	"github.com/elloloop/identity/internal/observability"

	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/passwords"
)

// enforceSessionTimeout invalidates a session whose refresh token has gone
// idle or exceeded its absolute lifetime under the owning tenant's
// LoginPolicy. nowMs is the current epoch ms; sessionStartedAtMs is the
// session-start anchor (propagated unchanged across rotations) the absolute
// timeout is measured against, and lastUsedAtMs (the latest refresh) is what
// the idle timeout is measured against — both come from the refresh-token row.
// It returns ErrSessionExpired when a configured timeout is breached and nil
// otherwise (including when no policy or no timeout is set — fail-safe to the
// global behavior). A zero anchor (legacy row) skips the absolute check.
func (s *AuthService) enforceSessionTimeout(ctx context.Context, email string, nowMs, sessionStartedAtMs, lastUsedAtMs int64) error {
	_, policy := s.resolveLoginPolicy(ctx, email)
	if policy == nil {
		return nil
	}
	switch breachedSessionTimeout(policy, nowMs, sessionStartedAtMs, lastUsedAtMs) {
	case absoluteTimeoutBreached:
		observability.LoggerFor(ctx, s.logger).Info("session_absolute_timeout_exceeded",
			zap.String("email_domain", emailDomain(email)))
		return fmt.Errorf("%w: session exceeded its maximum lifetime", ErrSessionExpired)
	case idleTimeoutBreached:
		observability.LoggerFor(ctx, s.logger).Info("session_idle_timeout_exceeded",
			zap.String("email_domain", emailDomain(email)))
		return fmt.Errorf("%w: session timed out due to inactivity", ErrSessionExpired)
	default:
		return nil
	}
}

// sessionTimeoutBreach says which of a policy's session timeouts a session
// has passed.
type sessionTimeoutBreach int

const (
	noTimeoutBreached sessionTimeoutBreach = iota
	absoluteTimeoutBreached
	idleTimeoutBreached
)

// breachedSessionTimeout measures a session against p's timeouts: the
// absolute one from sessionStartedAtMs, the idle one from lastUsedAtMs, all
// in epoch ms. An unset timeout, or a zero timestamp (a legacy row), passes.
func breachedSessionTimeout(p *LoginPolicy, nowMs, sessionStartedAtMs, lastUsedAtMs int64) sessionTimeoutBreach {
	if p.SessionAbsoluteTimeoutSeconds > 0 && sessionStartedAtMs > 0 &&
		nowMs-sessionStartedAtMs > p.SessionAbsoluteTimeoutSeconds*msPerSecond {
		return absoluteTimeoutBreached
	}
	if p.SessionIdleTimeoutSeconds > 0 && lastUsedAtMs > 0 &&
		nowMs-lastUsedAtMs > p.SessionIdleTimeoutSeconds*msPerSecond {
		return idleTimeoutBreached
	}
	return noTimeoutBreached
}

// checkSelectedTenantPolicy holds a session to the login policy of the tenant
// it selects, which is applied at sign-in only to the users on the tenant's
// verified domains. A session does not record how it signed in, so a policy
// that restricts sign-in (restrictsSignIn) admits only a session whose
// sign-in it governed: one whose account email is on a domain the tenant has
// verified. Any session is held to the policy's timeouts, measured from its
// own start and last use, and to its phone rule: a policy that requires a
// verified phone admits no account without one, of the policy's countries
// when it names any. Every refusal is a TenantSelectionRefusedError,
// made before the refresh token is spent. Without the governance plane no
// tenant has a policy, and a lookup that fails refuses as unavailable.
func (s *AuthService) checkSelectedTenantPolicy(ctx context.Context, projectID string, user *User, session *RefreshTokenRecord, tenantID string) error {
	if s.governance == nil {
		return nil
	}
	policy, err := s.governance.Policies.GetLoginPolicy(ctx, projectID, tenantID)
	if err != nil {
		return s.tenantSelectionUnavailable(projectID, tenantID, err)
	}
	if policy == nil {
		return nil
	}
	if restrictsSignIn(policy) {
		governing, _, err := s.governance.resolvePolicy(ctx, projectID, s.logger, user.Email)
		if err != nil {
			return s.tenantSelectionUnavailable(projectID, tenantID, err)
		}
		if governing == nil || governing.ID != tenantID {
			return s.loginPolicyRefusal(projectID, tenantID, "sign_in_not_governed",
				"the tenant's login policy did not govern this session's sign-in")
		}
	}
	if breachedSessionTimeout(policy, s.nowMs(), session.SessionStartedAt, session.LastUsedAt) != noTimeoutBreached {
		return s.loginPolicyRefusal(projectID, tenantID, "session_timeout",
			"the session is past the tenant's session timeout")
	}
	// Last, so a session the policy would refuse anyway is not sent to
	// verify a phone first. The account keeps its unselected session, which
	// is what it verifies the phone with before selecting again.
	if policy.RequireVerifiedPhone && !phoneSatisfies(user, policy) {
		s.logPhoneRuleRefusal(ctx, projectID, tenantID)
		return &TenantSelectionRefusedError{
			Reason: TenantSelectionPhoneRequired, Err: ErrPhoneVerificationRequired,
			PhoneCallingCodes: policy.PhoneCallingCodes,
		}
	}
	return nil
}

// logPhoneRuleRefusal logs a selection the tenant's phone rule refused, as a
// warning when the project cannot verify phones: then no account without a
// verified phone can ever meet the rule, which only the operator can fix.
func (s *AuthService) logPhoneRuleRefusal(ctx context.Context, projectID, tenantID string) {
	fields := []zap.Field{zap.String("project_id", projectID), zap.String("tenant_id", tenantID)}
	reason := s.phoneUnverifiableReason(s.phoneConfig(ctx))
	if reason == "" {
		observability.LoggerFor(ctx, s.logger).Info("tenant_selection_refused_phone_required", fields...)
		return
	}
	observability.LoggerFor(ctx, s.logger).Warn("tenant_selection_refused_phone_required", append(fields, zap.String("phone_unverifiable", reason))...)
}

// restrictsSignIn reports whether a policy limits how its users sign in, as
// against only how long their sessions last.
func restrictsSignIn(p *LoginPolicy) bool {
	return p.SSORequired || p.Require2FA || strings.TrimSpace(p.AllowedMethods) != ""
}

// loginPolicyRefusal refuses a selection the tenant's login policy does not
// admit, logging why for the operator.
func (s *AuthService) loginPolicyRefusal(projectID, tenantID, reason, msg string) error {
	s.logger.Info("tenant_selection_refused_by_login_policy",
		zap.String("project_id", projectID), zap.String("tenant_id", tenantID), zap.String("reason", reason))
	return &TenantSelectionRefusedError{
		Reason: TenantSelectionLoginPolicy,
		Err:    fmt.Errorf("%w: %s", ErrPermissionDenied, msg),
	}
}

// emailDomain returns the domain part of an email. It splits on the LAST '@'
// so it computes exactly the same domain as emailaddr.Canonicalize — a quoted local
// part may itself contain '@' (e.g. "a@b"@example.com), and splitting on the
// first '@' would yield a bogus domain that mis-resolves the tenant LoginPolicy
// and the access allowlist. Returns "" when the address has no '@'.
func emailDomain(email string) string {
	at := strings.LastIndex(email, "@")
	if at < 0 {
		return ""
	}
	return email[at+1:]
}

// msPerSecond converts the policy's second-granularity timeouts to the
// epoch-ms granularity the refresh-token timestamps use.
const msPerSecond = 1000

// LoginGovernance is the read-side bundle the login path consults to enforce
// the governing tenant's LoginPolicy. It is postgres-only governance state, set
// once via AuthService.WithLoginGovernance; drivers without a governance
// plane (memory) leave it nil and impose no restriction.
//
// It is deliberately read-only — enforcement never mutates governance state —
// and groups the three stores the lookup walks (domain → tenant → policy) so
// the dependency stays a single optional field on the already-wide service.
type LoginGovernance struct {
	Domains  DomainStore
	Tenants  TenantStore
	Policies LoginPolicyStore
}

// loginPolicyDecision is the outcome of consulting the governing tenant's
// LoginPolicy after a primary method has been verified. The zero value is
// "no governed restriction" — every fail-safe exit returns it — so a caller
// can always act on the decision without a nil check.
type loginPolicyDecision struct {
	// RequireSecondFactor is set when the tenant's policy mandates 2FA and
	// the verified method is a single-factor primary (password, email_otp,
	// oauth). The caller must complete a second-factor step before minting
	// full tokens rather than issuing them directly. Methods that are
	// already strong (passkey, sso) never set this — they satisfy 2FA on
	// their own.
	RequireSecondFactor bool
}

// isSecondFactorSatisfyingMethod reports whether a login method already
// constitutes strong (multi-factor) authentication and therefore satisfies a
// Require2FA policy on its own. A passkey assertion proves device possession
// plus user verification; SSO delegates the factor count to the IdP. The
// single-factor primaries (password, email_otp, oauth) do not qualify and
// must be followed by a second-factor step when 2FA is required.
func isSecondFactorSatisfyingMethod(method string) bool {
	switch method {
	case LoginMethodPasskey, LoginMethodSSO:
		return true
	default:
		return false
	}
}

// enforceLoginPolicy decides whether and how the chosen authentication method
// may complete for the caller's organization, BEFORE any token is issued.
//
// Policy governs HOW a user authenticates, never WHETHER their account
// exists — so this is consulted only after credentials have been verified and
// it returns at most ErrPermissionDenied / ErrSSORequired; it never reveals
// account existence.
//
// It fails SAFE at every step: no governance bundle, no resolved project, an
// unverified or unknown domain, a latent tenant, an absent policy, or any
// lookup error all impose NO restriction (returning the zero decision), so a
// misconfiguration or an infrastructure blip can never lock a tenant out of
// its own login.
//
// Three orthogonal controls are enforced, in order of severity:
//
//  1. SSORequired — the tenant has delegated authentication to an IdP, so
//     every non-SSO method is blocked with ErrSSORequired, steering the user
//     to the SSO connection.
//  2. AllowedMethods — a non-empty allow-list that omits `method` denies it
//     with ErrPermissionDenied.
//  3. Require2FA — a permitted single-factor primary still needs a second
//     factor, signalled via the returned decision (not an error).
//
// method is one of the LoginMethod* tokens (e.g. LoginMethodPassword,
// LoginMethodEmailOTP).
func (s *AuthService) enforceLoginPolicy(ctx context.Context, email, method string) (loginPolicyDecision, error) {
	var noop loginPolicyDecision
	if s.governance == nil {
		return noop, nil
	}
	projectID := s.projectID(ctx)
	if projectID == "" {
		return noop, nil
	}

	// The tenant LoginPolicy, when one applies, fully governs and overrides
	// the project-wide default; otherwise the project default (which may be
	// empty = no restriction) applies. This layering — tenant overrides
	// project overrides global — is what lets a tenant-less user (the common
	// case for a consumer pool) still be constrained project-wide.
	eff, tenantID := s.effectiveLoginPolicy(ctx, email)

	// 1. SSO required: authentication is exclusively through the IdP. Every
	// non-SSO method is blocked and the caller is steered to the SSO
	// connection. This outranks the allow-list — an SSO-required org has no
	// business letting any local method through, even one the allow-list
	// happens to name.
	if eff.SSORequired && method != LoginMethodSSO {
		observability.LoggerFor(ctx, s.logger).Info("login_method_blocked_sso_required",
			zap.String("project_id", projectID),
			zap.String("tenant_id", tenantID),
			zap.String("method", method))
		return noop, fmt.Errorf("%w: this organization requires single sign-on", ErrSSORequired)
	}

	// 2. AllowedMethods allow-list. Empty means "no restriction" — an empty
	// allow-list must never lock a user out of their own login.
	if strings.TrimSpace(eff.AllowedMethods) != "" &&
		!allowedMethodsContains(eff.AllowedMethods, method) {
		observability.LoggerFor(ctx, s.logger).Info("login_method_denied_by_policy",
			zap.String("project_id", projectID),
			zap.String("tenant_id", tenantID),
			zap.String("method", method))
		return noop, fmt.Errorf("%w: login method not allowed for your organization", ErrPermissionDenied)
	}

	// 3. Require 2FA. A permitted single-factor primary (password/email_otp/
	// oauth) must be followed by a second factor; a method that is already
	// strong (passkey/sso) satisfies the requirement on its own.
	if eff.Require2FA && !isSecondFactorSatisfyingMethod(method) {
		observability.LoggerFor(ctx, s.logger).Info("login_requires_second_factor_by_policy",
			zap.String("project_id", projectID),
			zap.String("tenant_id", tenantID),
			zap.String("method", method))
		return loginPolicyDecision{RequireSecondFactor: true}, nil
	}

	return noop, nil
}

// resolveLoginPolicy binds the request's project scope to the shared
// governance lookup for the tenant that governs email's domain.
func (s *AuthService) resolveLoginPolicy(ctx context.Context, email string) (*Tenant, *LoginPolicy) {
	tenant, policy, _ := s.governance.resolvePolicy(ctx, s.projectID(ctx), s.logger, email)
	return tenant, policy
}

// resolvePolicy walks the governance plane (domain → tenant → policy) for the
// tenant that owns email's verified domain and governs sign-in (see
// governsSignIn) and returns it with its LoginPolicy, or (nil, nil) when
// there is no governed policy to apply.
//
// Lookup errors remain distinguishable from an absent policy. Ordinary human
// login retains its documented project-default behavior; delegated admission
// fails closed when current governance cannot be read.
func (g *LoginGovernance) resolvePolicy(ctx context.Context, projectID string, logger *zap.Logger, email string) (*Tenant, *LoginPolicy, error) {
	if g == nil || projectID == "" {
		return nil, nil, nil
	}
	// Split on the LAST '@' (via emailDomain) so the tenant lookup key matches
	// emailaddr.Canonicalize's domain — a quoted local part containing '@' must not
	// resolve to a bogus domain and thereby skip the tenant's SSO/2FA policy.
	domainName := emailDomain(email)
	if domainName == "" {
		return nil, nil, nil
	}

	// Only a verified domain governs sign-in, so only the verified row is
	// read: a claim nobody has proven cannot apply a policy, and the read
	// costs one index probe however many claims the name has.
	domain, err := g.Domains.GetVerifiedDomain(ctx, projectID, domainName)
	if err != nil {
		observability.LoggerFor(ctx, logger).Warn("login_policy_domain_lookup_failed",
			zap.String("project_id", projectID), zap.Error(err))
		return nil, nil, err
	}
	if domain == nil || domain.Status != DomainStatusVerified {
		return nil, nil, nil
	}

	tenant, err := g.Tenants.GetTenant(ctx, projectID, domain.TenantID)
	if err != nil {
		observability.LoggerFor(ctx, logger).Warn("login_policy_tenant_lookup_failed",
			zap.String("project_id", projectID), zap.String("tenant_id", domain.TenantID), zap.Error(err))
		return nil, nil, err
	}
	if tenant == nil || !governsSignIn(tenant.Status) {
		return nil, nil, nil
	}

	policy, err := g.Policies.GetLoginPolicy(ctx, projectID, tenant.ID)
	if err != nil {
		observability.LoggerFor(ctx, logger).Warn("login_policy_lookup_failed",
			zap.String("project_id", projectID), zap.String("tenant_id", tenant.ID), zap.Error(err))
		return nil, nil, err
	}
	if policy == nil {
		return nil, nil, nil
	}
	return tenant, policy, nil
}

// passwordStrengthPolicy returns the password StrengthPolicy for the org that
// owns email's domain, inside a project whose own minimum length is
// projectMinLength. The project's minimum is the floor and a tenant only ever
// raises it, so the longer of the two governs. A nil g, or no governed
// policy, leaves the project's minimum alone.
func (g *LoginGovernance) passwordStrengthPolicy(ctx context.Context, projectID string, logger *zap.Logger, email string, projectMinLength int) passwords.StrengthPolicy {
	policy := passwords.StrengthPolicy{MinLength: projectMinLength}
	if g == nil {
		return policy
	}
	_, tenant, _ := g.resolvePolicy(ctx, projectID, logger, email)
	if tenant != nil {
		policy.MinLength = max(policy.MinLength, tenant.PasswordMinLength)
	}
	return policy
}

// validatePasswordStrength checks pw against the per-tenant password policy for
// the org that owns email's domain, falling back to the global rules when no
// governed policy applies. It is shared by every credential-setting path —
// signup, reset, passwordless, and the profile password change — so an org's
// tightened complexity rules are enforced for its members on all of them.
func (g *LoginGovernance) validatePasswordStrength(ctx context.Context, projectID string, logger *zap.Logger, email, pw string, projectMinLength int) error {
	policy := g.passwordStrengthPolicy(ctx, projectID, logger, email, projectMinLength)
	return passwordIssuesToErr(passwords.ValidateStrengthWithPolicy(pw, policy))
}

// effectiveLoginPolicy resolves the login-method controls that govern email's
// login, layering the tenant LoginPolicy OVER the project-wide default. It
// returns the effective controls and the governing tenant id ("" when only
// the project default applies).
//
// It fails SAFE: when resolveLoginPolicy finds no governed tenant policy
// (unverified/unknown domain, latent tenant, absent policy, or any lookup
// error) it falls back to the project default rather than locking a user out
// — so a misconfiguration or an infrastructure blip can never become a login
// lockout. A tenant policy, once found, fully replaces the project default (it
// does not merge field by field): a tenant that deliberately runs an open
// login must not inherit a project-wide restriction.
func (s *AuthService) effectiveLoginPolicy(ctx context.Context, email string) (loginControls, string) {
	project := projectLoginControls(ctx)

	tenant, policy := s.resolveLoginPolicy(ctx, email)
	if policy == nil {
		return project, ""
	}
	return loginControls{
		AllowedMethods: policy.AllowedMethods,
		SSORequired:    policy.SSORequired,
		Require2FA:     policy.Require2FA,
	}, tenant.ID
}

// loginControls is the resolved, source-agnostic set of login restrictions the
// enforcement applies. It is the common shape both a tenant LoginPolicy and a
// project-wide default reduce to, so the three checks run once over either.
type loginControls struct {
	AllowedMethods string
	SSORequired    bool
	Require2FA     bool
}

// projectLoginControls reads the project-wide login default off the request's
// resolved project scope. The zero value (no scope, or a project that
// configures none) imposes no restriction, so a deployment without a control
// plane or a project with empty config_json behaves exactly as before.
//
// A project-wide default has no SSO connection of its own, so it never sets
// SSORequired — forcing SSO without an IdP would lock the whole project out.
func projectLoginControls(ctx context.Context) loginControls {
	scope := ProjectScopeFromContext(ctx)
	if scope == nil {
		return loginControls{}
	}
	return loginControls{
		AllowedMethods: scope.LoginDefaults.AllowedMethods,
		Require2FA:     scope.LoginDefaults.Require2FA,
	}
}

// requireSecondFactor is the shared tail every single-factor primary login
// takes once its credential is proven but a second factor is still owed —
// either because the user enrolled TOTP (user.TotpRequired) or because the
// tenant's LoginPolicy mandates 2FA (policyForced).
//
// It issues a single-use login challenge so the caller returns
// TotpRequired=true with no tokens; the client then completes the login via
// VerifyTotp. When 2FA is forced by policy but the user has not yet enrolled
// a verified TOTP credential, there is no second factor to verify — minting
// tokens anyway would defeat the policy, so it returns ErrTotpRequired to
// steer the user into enrollment rather than handing them a challenge they
// cannot answer.
//
// The verified-email gate runs first: a sign-in that cannot yield a session
// is not asked for a second factor (which could spend a recovery code on it).
//
// recoveryEmailID is the RecoveryEmail.ID of the recovery email a sign-in by
// one was made with, kept on the challenge for VerifyTotp to open the session
// as that sign-in's; empty for every other sign-in.
func (s *AuthService) requireSecondFactor(ctx context.Context, user *User, policyForced bool, recoveryEmailID, ipAddr, userAgent string) (*LoginResult, error) {
	if err := s.enforceVerifiedEmail(ctx, user, ipAddr, userAgent, sessionGateSignIn); err != nil {
		return nil, err
	}
	if err := s.ensureSecondFactorEnrolled(ctx, user, policyForced); err != nil {
		return nil, err
	}

	challengeID, err := s.issueLoginChallenge(ctx, user.ID, recoveryEmailID)
	if err != nil {
		return nil, err
	}
	return &LoginResult{
		User:             user,
		TotpRequired:     true,
		LoginChallengeID: challengeID,
	}, nil
}

// allowedMethodsContains reports whether the comma-separated allow-list names
// method. Tokens are trimmed and matched case-insensitively so a policy
// written as "Password, Email_OTP" still matches the LoginMethod* constants.
func allowedMethodsContains(allowedMethods, method string) bool {
	method = strings.ToLower(strings.TrimSpace(method))
	for _, tok := range strings.Split(allowedMethods, ",") {
		if strings.ToLower(strings.TrimSpace(tok)) == method {
			return true
		}
	}
	return false
}

// ensureSecondFactorEnrolled refuses a sign-in the login policy requires a
// second factor for (policyForced) when the account has none enrolled to
// prove: the user must enroll one first.
func (s *AuthService) ensureSecondFactorEnrolled(ctx context.Context, user *User, policyForced bool) error {
	if !policyForced || user.TotpRequired {
		return nil
	}
	cred, err := s.repo(ctx).GetTotpCredential(ctx, user.ID)
	if err != nil {
		return err
	}
	if cred == nil || !cred.Verified {
		observability.LoggerFor(ctx, s.logger).Info("login_policy_2fa_required_no_factor_enrolled",
			zap.String("user_id", user.ID))
		return fmt.Errorf("%w: your organization requires two-factor authentication; enroll a second factor", ErrTotpRequired)
	}
	return nil
}
