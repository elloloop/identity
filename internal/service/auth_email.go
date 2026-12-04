package service

import (
	"context"
	"fmt"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/emailaddr"
	"github.com/elloloop/identity/pkg/passwords"
)

// emailTokenExpiry returns the configured expiry for password-reset
// and email-verification tokens, falling back to 24h if unset.
func (s *AuthService) emailTokenExpiry() time.Duration {
	secs := s.cfg.EmailTokenExpirySeconds
	if secs <= 0 {
		secs = 86400
	}
	return time.Duration(secs) * time.Second
}

// appBaseURL returns the public app base URL for the request's project,
// with any trailing slash trimmed, so callers can simply concatenate
// "/auth/foo". When the request resolved to a project with a primary
// auth-domain, links are built on that branded hostname
// (https://<primary-auth-domain>) so a user sees a URL on the product's
// own domain. Otherwise it falls back to the configured GATEWAY_APP_BASE_URL
// (or a localhost dev default). Every emailed link is built on it unless
// that kind of link has a page of its own: a reset or verification link that
// goes to a link base or to the console (see emailLinkURL), a tenant
// invitation when
// GATEWAY_TENANT_INVITATION_PAGE_URL is set (see tenantInvitationLink).
func appBaseURL(ctx context.Context, cfg *config.Config) string {
	if scope := ProjectScopeFromContext(ctx); scope != nil && scope.PrimaryAuthDomain != "" {
		return "https://" + scope.PrimaryAuthDomain
	}
	if cfg != nil {
		if u := strings.TrimRight(cfg.AppBaseURL, "/"); u != "" {
			return u
		}
	}
	return "http://localhost:9002"
}

// formatExpiresIn renders a human-friendly "X hours" / "X minutes"
// string for use inside email templates.
func formatExpiresIn(d time.Duration) string {
	if d >= time.Hour {
		hours := int(d / time.Hour)
		if hours == 1 {
			return "1 hour"
		}
		return fmt.Sprintf("%d hours", hours)
	}
	mins := int(d / time.Minute)
	if mins <= 1 {
		return "1 minute"
	}
	return fmt.Sprintf("%d minutes", mins)
}

// formatLinkLifetime is formatExpiresIn in whole days for a lifetime of a
// day or more that is a whole number of days ("7 days", not "168 hours").
func formatLinkLifetime(d time.Duration) string {
	const day = 24 * time.Hour
	if d < day || d%day != 0 {
		return formatExpiresIn(d)
	}
	if d == day {
		return "1 day"
	}
	return fmt.Sprintf("%d days", d/day)
}

// ── RequestPasswordReset ───────────────────────────────────────────────

// RequestPasswordReset creates a password-reset token for the user
// matching the supplied email and dispatches a reset email whose link
// carries the admitted params (see checkEmailLinkParams).
//
// Per OWASP guidance and the proto contract, every account-dependent
// outcome returns nil — an unknown email included — and the account is
// looked up and mailed through dispatchEmailSend, so neither the answer nor
// (with async dispatch, which app.New turns on unless SynchronousEmailSend
// is set) its timing is an email-enumeration oracle. Errors during token
// persistence or email dispatch are logged internally; the caller is told
// nothing. The one error it returns is ErrInvalidArgument for refused link
// params, which are checked first and from the request alone, so that
// answer is the same for every email. An account a tenant manages is mailed a
// reset only while it is active, and only at its own address
// and only while it stands in its tenant (managedPasswordResettable).
func (s *AuthService) RequestPasswordReset(ctx context.Context, emailAddr string, params EmailLinkParams) error {
	link, err := s.checkEmailLinkParams(ctx, params)
	if err != nil {
		return err
	}
	if !s.cfg.PasswordResetEnabled {
		s.logger.Info("password_reset_requested_while_disabled")
		return nil
	}
	// Canonicalize to the key accounts are stored under (gmail dot/+ stripping,
	// IDN punycode) so a reset request with non-canonical casing/dots finds the
	// account instead of silently reporting "unknown email".
	emailAddr, usable := emailaddr.Mailbox(emailAddr)
	if !usable {
		// Even the trivial "missing email" case is silent; the proto
		// guarantees no enumeration. We still log so operators can
		// notice obvious client bugs.
		s.logger.Info("password_reset_requested_unusable_email")
		return nil
	}
	// Everything that depends on the account runs off the request, so the
	// response takes the same time whether or not a reset is mailed.
	s.dispatchEmailSend(ctx, "password_reset", func(ctx context.Context) {
		s.sendPasswordResetNow(ctx, emailAddr, link)
	})
	return nil
}

// sendPasswordResetNow is the body of RequestPasswordReset's dispatch: it
// finds the account, mints its reset token and mails the link. Silent — every
// outcome is logged, never surfaced.
func (s *AuthService) sendPasswordResetNow(ctx context.Context, emailAddr string, link emailLink) {
	user, err := s.repo(ctx).FindUserByEmail(ctx, emailAddr)
	if err != nil {
		s.logger.Warn("password_reset_lookup_failed",
			zap.String("email", redactEmail(emailAddr)), zap.Error(err))
		return
	}
	// A reset mail to an address the project refuses is spam the project pays
	// for: the account it would restore cannot log in anyway, and the message
	// tells its recipient the project knows them. Evaluated here rather than
	// before the lookup so it reuses that result — accessAllowsCodeSend would
	// run its own existence query for invite mode, and this path has already
	// paid for one. Login context (isSignup=false), since the account exists.
	// Silent, like every other refusal on this path: a fail-fast would turn the
	// RPC into an enumeration oracle, which the proto guarantees it is not.
	if scope := ProjectScopeFromContext(ctx); scope != nil && user != nil &&
		!accessPermits(s.cfg, scope.Access, canonicalize(emailAddr), false) {
		s.logger.Info("password_reset_send_suppressed_by_access",
			zap.String("email", redactEmail(emailAddr)))
		return
	}

	if user == nil {
		s.logger.Info("password_reset_unknown_email", zap.String("email", redactEmail(emailAddr)))
		return
	}
	// A non-human identity holds no password (ADR-0025); a row that carries
	// an address anyway is answered as an unknown one.
	if user.IsNonHumanIdentity() {
		s.logger.Info("password_reset_refused_non_human_identity", zap.String("user_id", user.ID))
		return
	}
	if user.ManagedByTenantID != "" && user.Status == StatusInvited {
		_ = refuseManagedAccountPath(ctx, s.logger, s.projectID(ctx), user, "password_reset_send:invited")
		return
	}
	if !s.managedPasswordResettable(ctx, user) {
		s.logger.Info("password_reset_refused_managed_not_active", zap.String("user_id", user.ID))
		return
	}

	if !s.emailThrottle.allow(emailAddr, s.nowMs()) {
		s.logger.Info("password_reset_throttled", zap.String("email", redactEmail(emailAddr)))
		return
	}

	rawToken := randomToken(32)
	tokenHash := sha256Hex(rawToken)
	now := s.nowMs()
	expiry := s.emailTokenExpiry()

	if err := s.repo(ctx).CreatePasswordResetToken(ctx, &PasswordResetToken{
		TokenHash: tokenHash,
		UserID:    user.ID,
		Email:     user.Email,
		ExpiresAt: now + int64(expiry/time.Millisecond),
		CreatedAt: now,
	}); err != nil {
		s.logger.Warn("password_reset_token_create_failed",
			zap.String("user_id", user.ID), zap.Error(err))
		return
	}

	brand := resolveBranding(ctx, s.cfg, link.product)
	resetLink, err := s.emailLinkURL(ctx, brand, emailLinkPageResetPassword, rawToken, link)
	if err != nil {
		s.logger.Warn("password_reset_link_failed", zap.String("user_id", user.ID), zap.Error(err))
		return
	}
	html, text, err := email.Render(email.TemplatePasswordReset, brand.templateData(map[string]any{
		"UserName":  displayNameOrEmail(user),
		"Link":      resetLink,
		"ExpiresIn": formatExpiresIn(expiry),
	}))
	if err != nil {
		s.logger.Warn("password_reset_render_failed", zap.Error(err))
		return
	}
	msg := email.Message{
		To:      user.Email,
		From:    s.cfg.SMTPFrom,
		Subject: "Reset your password",
		HTML:    html,
		Text:    text,
	}
	brand.applyTo(&msg)
	if err := s.mailer.Send(ctx, msg); err != nil {
		s.logger.Warn("password_reset_email_send_failed",
			zap.String("user_id", user.ID), zap.Error(err))
	}

	s.audit.Log(
		ctx, audit.EventPasswordReset,
		audit.WithActor(user.ID),
		audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"step": "requested"}),
	)
}

// managedPasswordResettable reports whether user's password may be reset by
// email: always for a personal account, and for an account a tenant manages
// only while it stands in that tenant (refuseManagedAccount: active, set up,
// an active membership, a tenant that is not suspended; a standing that
// cannot be read refuses). A managed account waiting to be set up, suspended
// or removed comes back only through its tenant (a set-up link, a restore or
// a reset by an owner or admin), and the reset link goes only to the
// account's own address, never to a recovery email.
func (s *AuthService) managedPasswordResettable(ctx context.Context, user *User) bool {
	return user.ManagedByTenantID == "" || s.refuseManagedAccount(ctx, user, "password_reset") == nil
}

// resetTokenRefusal is the log event that refuses rec for user's password,
// or "" when it may set it.
func (s *AuthService) resetTokenRefusal(ctx context.Context, rec *PasswordResetToken, user *User) string {
	switch {
	case !resetTokenBindsAddress(rec.Email, user.Email):
		return "password_reset_address_changed"
	case !s.managedPasswordResettable(ctx, user):
		return "password_reset_refused_managed_not_active"
	}
	return ""
}

// resetTokenBindsAddress reports whether the account still holds the address
// a reset token was issued for. An account without an address (a username
// account an admin reset) is matched only by a token issued without one.
func resetTokenBindsAddress(issuedFor, current string) bool {
	if current == "" {
		return issuedFor == ""
	}
	return ProofCarriesTo(issuedFor, current)
}

// ── ConfirmPasswordReset ───────────────────────────────────────────────

// ConfirmPasswordReset consumes a password-reset token and sets the
// user's new password.
//
// Token must be unconsumed and unexpired, and the account must still hold
// the address the token was issued for: whoever keeps a mailbox the account
// has moved away from must not keep a way in. An account a tenant manages
// must also still stand in its tenant (managedPasswordResettable). Either refusal reads
// as an invalid token and spends it. On success, every refresh
// token belonging to the user is revoked — OAuth 2.1 §4.13 best
// practice for any credential change forces re-login on all devices.
func (s *AuthService) ConfirmPasswordReset(ctx context.Context, token, newPassword string) error {
	if token == "" {
		return fmt.Errorf("%w: token is required", ErrInvalidArgument)
	}
	if newPassword == "" {
		return fmt.Errorf("%w: new password is required", ErrInvalidArgument)
	}
	// Global baseline check up front (before any token lookup); the
	// tenant-specific tightening runs once the owning user is resolved.
	if err := validatePasswordStrength(newPassword); err != nil {
		return err
	}

	tokenHash := sha256Hex(token)
	rec, err := s.repo(ctx).FindPasswordResetTokenByHash(ctx, tokenHash)
	if err != nil {
		return fmt.Errorf("looking up reset token: %w", err)
	}
	if rec == nil {
		return fmt.Errorf("%w: invalid reset token", ErrUnauthenticated)
	}
	if rec.ConsumedAt > 0 {
		return fmt.Errorf("%w: reset token already used", ErrUnauthenticated)
	}
	if rec.ExpiresAt > 0 && rec.ExpiresAt < s.nowMs() {
		return fmt.Errorf("%w: reset token expired", ErrTokenExpired)
	}

	user, err := s.repo(ctx).GetUser(ctx, rec.UserID)
	if err != nil {
		return fmt.Errorf("fetching user: %w", err)
	}
	if user == nil {
		return fmt.Errorf("%w: user not found", ErrNotFound)
	}
	if user.IsNonHumanIdentity() {
		return ErrNonHumanIdentityCredential
	}
	if user.ManagedByTenantID != "" && user.Status == StatusInvited {
		return refuseManagedAccountPath(ctx, s.logger, s.projectID(ctx), user, "password_reset_confirm:invited")
	}
	if refusal := s.resetTokenRefusal(ctx, rec, user); refusal != "" {
		if err := s.repo(ctx).MarkPasswordResetTokenConsumed(ctx, rec.NodeID, s.nowMs()); err != nil {
			s.logger.Warn("password_reset_consume_failed",
				zap.String("user_id", user.ID), zap.Error(err))
		}
		s.logger.Info(refusal, zap.String("user_id", user.ID))
		return fmt.Errorf("%w: invalid reset token", ErrUnauthenticated)
	}

	// Enforce the user's tenant password policy now that the owning user
	// (and thus its email domain) is known.
	if err := s.validatePasswordStrengthForEmail(ctx, user.Email, newPassword); err != nil {
		return err
	}

	pwHash, err := passwords.Hash(newPassword)
	if err != nil {
		return fmt.Errorf("hashing password: %w", err)
	}

	now := s.nowMs()
	if err := s.repo(ctx).UpdateUser(ctx, user.ID, map[string]any{
		"password_hash":            pwHash,
		"password_change_required": false,
		"updated_at":               now,
		"failed_login_count":       0,
		"locked_until":             int64(0),
	}); err != nil {
		return fmt.Errorf("updating password: %w", err)
	}
	if err := s.repo(ctx).MarkPasswordResetTokenConsumed(ctx, rec.NodeID, now); err != nil {
		s.logger.Warn("password_reset_consume_failed",
			zap.String("user_id", user.ID), zap.Error(err))
	}
	// Revoke all active sessions — credential change must force
	// re-authentication everywhere. In mode=session we also revoke
	// the Session rows so the in-flight access tokens stop working
	// immediately.
	if err := s.repo(ctx).DeleteRefreshTokensForUser(ctx, user.ID); err != nil {
		s.logger.Warn("password_reset_session_revoke_failed",
			zap.String("user_id", user.ID), zap.Error(err))
	}
	s.revokeUserSessionsIfModeSession(ctx, user.ID, "password_reset")

	s.audit.Log(
		ctx, audit.EventPasswordReset,
		audit.WithActor(user.ID),
		audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"step": "confirmed"}),
	)
	return nil
}

// ── SendEmailVerification ──────────────────────────────────────────────

// SendEmailVerification creates a verification token for the user and
// dispatches a verification email whose link carries the admitted params
// (see checkEmailLinkParams; refused params are ErrInvalidArgument).
// Idempotent — calling it repeatedly just creates additional valid tokens
// (older tokens remain valid until their own expiry, on the principle that
// we should never invalidate a token a user might have already clicked).
func (s *AuthService) SendEmailVerification(ctx context.Context, userID string, params EmailLinkParams) error {
	if err := refuseNonHumanIdentity(ctx, s.repo(ctx), userID); err != nil {
		return err
	}
	link, err := s.checkEmailLinkParams(ctx, params)
	if err != nil {
		return err
	}
	return s.sendEmailVerification(ctx, userID, link)
}

// sendEmailVerification is SendEmailVerification for a link that has already
// been checked; a resend the server initiates itself passes the zero link.
func (s *AuthService) sendEmailVerification(ctx context.Context, userID string, link emailLink) error {
	if userID == "" {
		return fmt.Errorf("%w: user id is required", ErrInvalidArgument)
	}
	if err := s.requireEmailDelivery(ctx); err != nil {
		return err
	}
	user, err := s.repo(ctx).GetUser(ctx, userID)
	if err != nil {
		return fmt.Errorf("fetching user: %w", err)
	}
	if user == nil {
		return fmt.Errorf("%w: user not found", ErrNotFound)
	}

	if !s.emailThrottle.allow(strings.ToLower(user.Email), s.nowMs()) {
		s.logger.Info("email_verification_throttled", zap.String("user_id", user.ID))
		return nil
	}
	return s.mailEmailVerification(ctx, user, link)
}

// mailEmailVerification mints a verification token for user and mails its
// link; the caller has already charged the address's send throttle.
func (s *AuthService) mailEmailVerification(ctx context.Context, user *User, link emailLink) error {
	rawToken := randomToken(32)
	tokenHash := sha256Hex(rawToken)
	now := s.nowMs()
	expiry := s.emailTokenExpiry()

	if err := s.repo(ctx).CreateEmailVerificationToken(ctx, &EmailVerificationToken{
		TokenHash: tokenHash,
		UserID:    user.ID,
		Email:     user.Email,
		ExpiresAt: now + int64(expiry/time.Millisecond),
		CreatedAt: now,
	}); err != nil {
		return fmt.Errorf("creating verification token: %w", err)
	}

	brand := resolveBranding(ctx, s.cfg, link.product)
	verifyLink, err := s.emailLinkURL(ctx, brand, emailLinkPageVerifyEmail, rawToken, link)
	if err != nil {
		return err
	}
	html, text, err := email.Render(email.TemplateEmailVerification, brand.templateData(map[string]any{
		"UserName":  displayNameOrEmail(user),
		"Link":      verifyLink,
		"ExpiresIn": formatExpiresIn(expiry),
	}))
	if err != nil {
		s.logger.Warn("email_verification_render_failed", zap.Error(err))
		return nil // token is created; rendering failure shouldn't fail RPC
	}
	msg := email.Message{
		To:      user.Email,
		From:    s.cfg.SMTPFrom,
		Subject: "Verify your email",
		HTML:    html,
		Text:    text,
	}
	brand.applyTo(&msg)
	if err := s.mailer.Send(ctx, msg); err != nil {
		s.logger.Warn("email_verification_send_failed",
			zap.String("user_id", user.ID), zap.Error(err))
	}
	return nil
}

// ── VerifyEmail ────────────────────────────────────────────────────────

// VerifyEmail consumes a verification token and marks the user's email as
// verified, voiding what was added before it on an account a provider
// claimed (addressClaimedByProvider). Idempotent — re-verifying an
// already-verified user still consumes the supplied token but does not
// change state. The token proves only the address it was mailed to: once the
// account holds another address it is refused (and consumed). Returns the
// updated user.
func (s *AuthService) VerifyEmail(ctx context.Context, token string) (*User, error) {
	if token == "" {
		return nil, fmt.Errorf("%w: token is required", ErrInvalidArgument)
	}
	tokenHash := sha256Hex(token)

	rec, err := s.repo(ctx).FindEmailVerificationTokenByHash(ctx, tokenHash)
	if err != nil {
		return nil, fmt.Errorf("looking up verification token: %w", err)
	}
	if rec == nil {
		return nil, fmt.Errorf("%w: invalid verification token", ErrUnauthenticated)
	}
	if rec.ConsumedAt > 0 {
		return nil, fmt.Errorf("%w: verification token already used", ErrUnauthenticated)
	}
	if rec.ExpiresAt > 0 && rec.ExpiresAt < s.nowMs() {
		return nil, fmt.Errorf("%w: verification token expired", ErrTokenExpired)
	}

	user, err := s.repo(ctx).GetUser(ctx, rec.UserID)
	if err != nil {
		return nil, fmt.Errorf("fetching user: %w", err)
	}
	if user == nil {
		return nil, fmt.Errorf("%w: user not found", ErrNotFound)
	}

	now := s.nowMs()
	proven, err := s.verifyAddressByLink(ctx, user, rec.Email, now)
	if err != nil {
		return nil, err
	}
	if err := s.repo(ctx).MarkEmailVerificationTokenConsumed(ctx, rec.NodeID, now); err != nil {
		s.logger.Warn("email_verification_consume_failed",
			zap.String("user_id", user.ID), zap.Error(err))
	}
	if !proven {
		s.logger.Info("email_verification_address_changed", zap.String("user_id", user.ID))
		return nil, fmt.Errorf("%w: verification token was sent to another address", ErrUnauthenticated)
	}
	return user, nil
}

// verifyAddressByLink reports whether a verification link mailed to mailedTo
// proves the account's address, marking it verified on user and in the store
// when it was not yet. It is false once the account holds another address, or
// when a concurrent change of address wins the compare-and-set.
func (s *AuthService) verifyAddressByLink(ctx context.Context, user *User, mailedTo string, now int64) (bool, error) {
	if !ProofCarriesTo(mailedTo, user.Email) {
		return false, nil
	}
	if user.EmailVerified {
		return true, nil
	}
	proof := externalProof{address: mailedTo, method: "verification_link", keepsAssertingLinks: true}
	claimed, err := s.addressClaimedByProvider(ctx, user)
	if err != nil {
		return false, s.externalProofSweepFailed(user.ID, proof, "list_provider_links", err)
	}
	if claimed {
		if err := s.markEmailVerifiedViaExternalProof(ctx, user, proof, now); err != nil {
			return false, err
		}
		return user.EmailVerified, nil
	}
	set, _, err := s.repo(ctx).SetUserEmailVerified(ctx, user.ID, user.Email, now, false)
	if err != nil {
		return false, fmt.Errorf("setting email verified: %w", err)
	}
	if set {
		user.EmailVerified = true
		user.EmailVerifiedAt = now
	}
	return set, nil
}

// addressClaimedByProvider reports whether a provider link on the account
// asserted a spelling of its address that does not prove it: a +tag outside
// Gmail. Such an account is held unverified because its claim to the address
// came from that provider, so whoever holds it may not own the mailbox, and
// a verification link its owner redeems voids what was added before, as a
// sign-in proof does. Any other account keeps its credentials: the link
// completes the sign-up that set them.
func (s *AuthService) addressClaimedByProvider(ctx context.Context, user *User) (bool, error) {
	links, err := s.repo(ctx).ListOAuthIdentitiesForUser(ctx, user.ID)
	if err != nil {
		return false, err
	}
	for _, link := range links {
		asserted, _ := canonicalMailbox(link.EmailAtLinkTime)
		if string(asserted) == user.Email && !ProofCarriesTo(link.EmailAtLinkTime, user.Email) {
			return true, nil
		}
	}
	return false, nil
}

// displayNameOrEmail prefers the user's display name and falls back
// to the local-part of their email address. Used inside template data
// so emails always have a sensible greeting.
func displayNameOrEmail(u *User) string {
	if u == nil {
		return "there"
	}
	if n := strings.TrimSpace(u.Name); n != "" {
		return n
	}
	if i := strings.Index(u.Email, "@"); i > 0 {
		return u.Email[:i]
	}
	return "there"
}
