package service

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/elloloop/identity/internal/observability"

	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/email"
)

// Passwordless email login: prove control of an email with no password,
// via a 6-digit OTP code or a magic link. Both arms resolve-or-create the
// single account keyed by that email (resolveOrCreateUserByEmail), so a
// passwordless login for an address that already has a password / OAuth
// account links to the SAME user — never a duplicate. Accounts are created
// only on verify / redeem, gated by GATEWAY_PASSWORDLESS_SIGNUP_ENABLED.

const (
	emailLoginCodeDigits = 6
)

// generateEmailLoginCode returns a zero-padded, cryptographically random
// 6-digit decimal code. Uniform across [000000, 999999].
func generateEmailLoginCode() string {
	const max = 1_000_000
	n, err := rand.Int(rand.Reader, big.NewInt(max))
	if err != nil {
		panic(fmt.Sprintf("crypto/rand failed: %v", err))
	}
	return fmt.Sprintf("%0*d", emailLoginCodeDigits, n.Int64())
}

// ── RequestEmailLoginCode ──────────────────────────────────────────────

// RequestEmailLoginCode mints a 6-digit OTP for the email and dispatches
// it. Anti-enumeration: it always returns nil with no observable
// difference between a known and an unknown address. The account is NOT
// created here — only VerifyEmailLoginCode resolves or creates the user.
func (s *AuthService) RequestEmailLoginCode(ctx context.Context, emailAddr string) error {
	ctx, err := s.activeProjectPolicyContext(ctx)
	if err != nil {
		return err
	}
	// Canonicalize ONCE and use the canonical form for the access gate, the OTP
	// storage key, and the send. VerifyEmailLoginCode canonicalizes identically,
	// so a dotted/tagged variant keys and later looks up the SAME OTP record.
	cemail, ok := canonicalMailbox(emailAddr)
	if !ok {
		// Silent: the proto guarantees no enumeration even for malformed
		// input. Log so operators can spot obvious client bugs.
		observability.LoggerFor(ctx, s.logger).Info("email_login_code_requested_invalid_email")
		return nil
	}
	// A closed or off-list project must not emit an OTP to an arbitrary address.
	// The response is unchanged (nil) whether or not we send, preserving
	// anti-enumeration; the authoritative deny is at VerifyEmailLoginCode.
	if !s.loginCodeSendAllowed(ctx, cemail) {
		observability.LoggerFor(ctx, s.logger).Info("email_login_code_send_suppressed_by_access",
			zap.String("email", redactEmail(string(cemail))))
		return nil
	}
	s.sendEmailLoginCode(ctx, string(cemail))
	return nil
}

// sendEmailLoginCode mints, stores, and emails a fresh 6-digit OTP for the
// (already-normalized/canonical) address, honouring the per-email send
// cooldown. It is the single mint-and-dispatch primitive for the passwordless
// email-code arm and passkey-first signup: silent (throttled, render, and send
// failures are logged, never surfaced) and behaving the same whether or not the
// address has an account (the account, if any, is never looked up here).
//
// The whole body runs via dispatchEmailSend so the SMTP latency never times the
// RPC response. The mint→store→send ordering is preserved inside that unit, so
// any delivered email implies the code was already stored — no redemption race.
func (s *AuthService) sendEmailLoginCode(ctx context.Context, emailAddr string) {
	s.dispatchEmailSend(ctx, "email_login_code", func(ctx context.Context) {
		s.sendEmailLoginCodeNow(ctx, emailAddr)
	})
}

// sendEmailLoginCodeNow is the synchronous body of sendEmailLoginCode.
func (s *AuthService) sendEmailLoginCodeNow(ctx context.Context, emailAddr string) {
	if s.managedAccountWaiting(ctx, emailAddr) {
		return
	}
	// Per-email send cooldown — a single inbox can't be flooded. Reuses
	// the shared transactional-email throttle. A throttled request is
	// silent (same response as success) so the cooldown can't be probed.
	if !s.admitEmail(ctx, emailAddr) {
		observability.LoggerFor(ctx, s.logger).Info("email_login_code_throttled", zap.String("email", redactEmail(emailAddr)))
		return
	}

	code := generateEmailLoginCode()
	now := s.nowMs()
	ttl := s.authPolicy(ctx).EmailCodeTTL()
	if _, err := s.repo(ctx).UpsertEmailLoginCode(ctx, &EmailLoginCodeRecord{
		Email:       emailAddr,
		CodeHash:    sha256Hex(code),
		ExpiresAt:   now + ttl.Milliseconds(),
		CreatedAt:   now,
		MaxAttempts: s.authPolicy(ctx).MaxEmailCodeAttempts(),
	}); err != nil {
		observability.LoggerFor(ctx, s.logger).Warn("email_login_code_create_failed",
			zap.String("email", redactEmail(emailAddr)), zap.Error(err))
		return
	}

	brand := resolveBranding(ctx, s.cfg, "")
	html, text, err := email.Render(email.TemplateEmailLoginCode, brand.templateData(map[string]any{
		"Code":      code,
		"ExpiresIn": formatExpiresIn(ttl),
	}))
	if err != nil {
		observability.LoggerFor(ctx, s.logger).Warn("email_login_code_render_failed", zap.Error(err))
		return
	}
	msg := email.Message{
		To:      emailAddr,
		From:    s.cfg.SMTPFrom,
		Subject: "Your login code",
		HTML:    html,
		Text:    text,
	}
	brand.applyTo(&msg)
	if err := s.mailer.Send(ctx, msg); err != nil {
		observability.LoggerFor(ctx, s.logger).Warn("email_login_code_send_failed",
			zap.String("email", redactEmail(emailAddr)), zap.Error(err))
	}
	observability.LoggerFor(ctx, s.logger).Info("email_login_code_requested", zap.String("email", redactEmail(emailAddr)))
}

// ── VerifyEmailLoginCode ───────────────────────────────────────────────

// VerifyEmailLoginCode validates the OTP, resolves-or-creates the user
// keyed by email, and issues a token pair.
//
// Failure modes (missing/expired/consumed code, wrong code, exhausted
// attempts, and — when auto-create is disabled — an unknown email) all
// collapse to ErrEmailLoginCodeInvalid so the endpoint reveals nothing.
// Every guess counts against the cap captured at mint time, and the wrong
// guess that reaches it consumes (invalidates) the code to stop a
// brute-force walk of the 6-digit space.
func (s *AuthService) VerifyEmailLoginCode(ctx context.Context, emailAddr, code string, ipAddr, userAgent string) (*LoginResult, error) {
	ctx, err := s.activeProjectPolicyContext(ctx)
	if err != nil {
		return nil, err
	}
	// Canonicalize ONCE: the OTP was stored under the canonical key by
	// RequestEmailLoginCode, and the resolve/gate downstream require the canonical
	// form. Reused for both the lookup (string) and completion (canonicalEmail).
	cemail, ok := canonicalMailbox(emailAddr)
	if !ok || strings.TrimSpace(code) == "" {
		return nil, ErrEmailLoginCodeInvalid
	}

	if err := s.verifyAndConsumeEmailLoginCode(ctx, string(cemail), code, "email_code", ipAddr, userAgent); err != nil {
		return nil, err
	}

	return s.completePasswordlessLogin(ctx, cemail, "email_code", ipAddr, userAgent)
}

// verifyAndConsumeEmailLoginCode validates the OTP for the (already-normalized/
// canonical) address and, on success, consumes it single-use. It is the shared
// proof-of-inbox-control primitive: the passwordless email-code arm chains it
// into completePasswordlessLogin, and passkey-first signup chains it into
// verified account creation. It does NOT resolve or create a user, so it never
// reveals whether the address has an account.
//
// Every failure mode — missing/expired/consumed code, wrong code, exhausted
// attempts — collapses to ErrEmailLoginCodeInvalid, so the caller can surface
// one generic error with no existence oracle. Every guess is counted against
// the cap captured at mint time in the same write that reads the code, so
// concurrent guesses never pass it, and a wrong one that reaches the cap
// consumes (invalidates) the code to stop a brute-force walk of the 6-digit
// space (settleGuess). method tags the failure audit event ("email_code" or
// "passkey_signup").
func (s *AuthService) verifyAndConsumeEmailLoginCode(ctx context.Context, emailAddr, code, method, ipAddr, userAgent string) error {
	budgetKey := s.codeGuessEmailKey(ctx, emailAddr)
	if !s.reserveCodeGuess(ctx, budgetKey, method, audit.WithIP(ipAddr), audit.WithUserAgent(userAgent)) {
		return ErrEmailLoginCodeInvalid
	}
	rec, err := s.repo(ctx).CountEmailLoginCodeAttempt(ctx, emailAddr, s.nowMs())
	if err != nil {
		s.refundCodeGuess(ctx, budgetKey)
		return fmt.Errorf("looking up email login code: %w", err)
	}
	if rec == nil {
		s.refundCodeGuess(ctx, budgetKey)
		return ErrEmailLoginCodeInvalid
	}
	right, err := s.settleGuess(ctx, oneTimeCode{
		kind: "email_login_code", hash: rec.CodeHash, budgetKey: budgetKey,
		attempts: rec.AttemptCount, maxAttempts: rec.MaxAttempts,
		invalid: ErrEmailLoginCodeInvalid,
		consume: func(ctx context.Context) error {
			_, err := s.repo(ctx).ConsumeEmailLoginCode(ctx, emailAddr, s.nowMs())
			return err
		},
	}, code, zap.String("email", redactEmail(emailAddr)))
	if !right {
		s.audit.Log(ctx, audit.EventLoginFailure,
			audit.WithIP(ipAddr), audit.WithUserAgent(userAgent), audit.WithSuccess(false),
			audit.WithDetails(map[string]any{"method": method, "reason": "code_mismatch"}))
	}
	return err
}

// ── RequestMagicLink ───────────────────────────────────────────────────

// RequestMagicLink mints a single-use magic-link token bound to the email
// and the allowlist-validated return_to, then emails the link. Anti-
// enumeration: identical response regardless of account existence.
//
// return_to is validated against the project's return-URL allowlist
// (ReturnAllowlist, shared with hosted OAuth). A disallowed return_to is the
// one hard error the caller sees — it is a client misconfiguration, not an
// account probe, and failing closed here prevents an open redirect. An empty
// allowlist (the feature is unconfigured) rejects every return_to the same
// way.
func (s *AuthService) RequestMagicLink(ctx context.Context, emailAddr, returnTo string) error {
	ctx, err := s.activeProjectPolicyContext(ctx)
	if err != nil {
		return err
	}
	allow, err := s.ReturnAllowlist(ctx)
	if err != nil {
		return err
	}
	if !allow.Allows(returnTo) {
		observability.LoggerFor(ctx, s.logger).Info("magic_link_return_to_rejected")
		return fmt.Errorf("%w: return_to is not allowed", ErrInvalidArgument)
	}

	// Canonicalize ONCE and use the canonical form for the access gate and the
	// magic-link token's bound email, so RedeemMagicLink resolves the account
	// under the same canonical key.
	cemail, ok := canonicalMailbox(emailAddr)
	if !ok {
		observability.LoggerFor(ctx, s.logger).Info("magic_link_requested_invalid_email")
		return nil
	}

	// A closed or off-list project must not email a sign-in link to an arbitrary
	// address. Response is unchanged (nil) either way, preserving
	// anti-enumeration; the authoritative deny is at RedeemMagicLink.
	if !s.loginCodeSendAllowed(ctx, cemail) {
		observability.LoggerFor(ctx, s.logger).Info("magic_link_send_suppressed_by_access",
			zap.String("email", redactEmail(string(cemail))))
		return nil
	}

	// Mint + email the link off the request goroutine so SMTP latency never times
	// the RPC. The token is stored before the email inside this unit, so a
	// delivered link always has a redeemable token — no race with RedeemMagicLink.
	s.dispatchEmailSend(ctx, "magic_link", func(ctx context.Context) {
		s.sendMagicLinkNow(ctx, string(cemail), returnTo)
	})
	return nil
}

// sendMagicLinkNow is the synchronous body of RequestMagicLink's dispatch: it
// resolves where the link goes, honours the per-email cooldown, mints and
// stores the single-use token, then emails the link. Silent — failures are
// logged, never surfaced. The address comes first so a project with none
// neither spends the cooldown nor leaves a token no link carries.
func (s *AuthService) sendMagicLinkNow(ctx context.Context, emailAddr, returnTo string) {
	if s.managedAccountWaiting(ctx, emailAddr) {
		return
	}
	base, err := appBaseURL(ctx, s.cfg)
	if err != nil {
		observability.LoggerFor(ctx, s.logger).Warn("magic_link_link_base_unavailable", zap.Error(err))
		return
	}
	if !s.admitEmail(ctx, emailAddr) {
		observability.LoggerFor(ctx, s.logger).Info("magic_link_throttled", zap.String("email", redactEmail(emailAddr)))
		return
	}

	rawToken := randomToken(32)
	now := s.nowMs()
	ttl := s.authPolicy(ctx).MagicLinkTTL()
	if _, err := s.repo(ctx).CreateMagicLinkToken(ctx, &MagicLinkTokenRecord{
		TokenHash: sha256Hex(rawToken),
		Email:     emailAddr,
		ReturnTo:  strings.TrimSpace(returnTo),
		ExpiresAt: now + ttl.Milliseconds(),
		CreatedAt: now,
	}); err != nil {
		observability.LoggerFor(ctx, s.logger).Warn("magic_link_create_failed",
			zap.String("email", redactEmail(emailAddr)), zap.Error(err))
		return
	}

	link := fmt.Sprintf("%s/auth/magic-link?token=%s", base, rawToken)
	brand := resolveBranding(ctx, s.cfg, "")
	html, text, err := email.Render(email.TemplateMagicLink, brand.templateData(map[string]any{
		"Link":      link,
		"ExpiresIn": formatExpiresIn(ttl),
	}))
	if err != nil {
		observability.LoggerFor(ctx, s.logger).Warn("magic_link_render_failed", zap.Error(err))
		return
	}
	msg := email.Message{
		To:      emailAddr,
		From:    s.cfg.SMTPFrom,
		Subject: "Your sign-in link",
		HTML:    html,
		Text:    text,
	}
	brand.applyTo(&msg)
	if err := s.mailer.Send(ctx, msg); err != nil {
		observability.LoggerFor(ctx, s.logger).Warn("magic_link_send_failed",
			zap.String("email", redactEmail(emailAddr)), zap.Error(err))
	}
	observability.LoggerFor(ctx, s.logger).Info("magic_link_requested", zap.String("email", redactEmail(emailAddr)))
}

// ── RedeemMagicLink ────────────────────────────────────────────────────

// MagicLinkResult is a LoginResult plus the allowlist-validated app URL
// the SPA should navigate to after a successful redeem.
type MagicLinkResult struct {
	*LoginResult
	ReturnTo string
}

// RedeemMagicLink consumes the single-use token, resolves-or-creates the
// user keyed by the bound email, and issues a token pair. A replay, an
// expired token, or an unknown token all return ErrMagicLinkInvalid.
func (s *AuthService) RedeemMagicLink(ctx context.Context, token, ipAddr, userAgent string) (*MagicLinkResult, error) {
	ctx, err := s.activeProjectPolicyContext(ctx)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(token) == "" {
		return nil, ErrMagicLinkInvalid
	}
	rec, err := s.repo(ctx).ConsumeMagicLinkToken(ctx, sha256Hex(token), s.nowMs())
	if err != nil {
		if errors.Is(err, ErrMagicLinkInvalid) {
			return nil, ErrMagicLinkInvalid
		}
		return nil, fmt.Errorf("consuming magic link token: %w", err)
	}

	// rec.Email is the token's bound (canonical) email; wrap once — idempotent,
	// self-heals a legacy row, and produces the canonicalEmail the resolve/gate need.
	result, err := s.completePasswordlessLogin(ctx, canonicalize(rec.Email), "magic_link", ipAddr, userAgent)
	if err != nil {
		return nil, err
	}
	return &MagicLinkResult{LoginResult: result, ReturnTo: rec.ReturnTo}, nil
}

// completePasswordlessLogin is the shared tail of both passwordless arms
// once email control is proven: gate on the auto-create policy, resolve
// or create the user by email (the unified-account guarantee), enforce
// account status, and issue tokens.
//
// When GATEWAY_PASSWORDLESS_SIGNUP_ENABLED is false and the email has no
// account, the request must look identical to a successful login from the
// outside (anti-enumeration) — but no account exists to authenticate, so
// we return ErrEmailLoginCodeInvalid / ErrMagicLinkInvalid, the same shape
// every other "this didn't work" path returns. The proof-of-control step
// already happened, so this leaks nothing an attacker who controls the
// inbox doesn't already know.
func (s *AuthService) completePasswordlessLogin(ctx context.Context, emailAddr canonicalEmail, method, ipAddr, userAgent string) (*LoginResult, error) {
	emailStr := string(emailAddr)
	invalidErr := ErrEmailLoginCodeInvalid
	if method == "magic_link" {
		invalidErr = ErrMagicLinkInvalid
	}

	// An address an account holds as a recovery email signs in to that
	// account, or to nothing; it never reaches the resolver, which would try
	// to make a new account on it.
	if result, handled, err := s.completeRecoveryEmailLogin(ctx, emailStr, method, invalidErr, ipAddr, userAgent); handled {
		return result, err
	}

	// Project access mode is enforced inside resolveOrCreateUserByEmail below,
	// which is the only place that can tell a NEW account (self-signup context —
	// denied by invite/closed) apart from an EXISTING one (login context —
	// invite-only still admits it). Enforcing a single blanket check here could
	// not make that distinction, so it deliberately lives in the resolver.

	// Both passwordless arms — OTP and magic link — prove control of the
	// email before reaching here, so they are the one governance method
	// (email_otp). Consult the tenant's LoginPolicy before issuing tokens.
	decision, err := s.enforceLoginPolicy(ctx, emailStr, LoginMethodEmailOTP)
	if err != nil {
		return nil, err
	}

	if !s.authPolicy(ctx).PasswordlessSignupEnabled() {
		existing, err := s.repo(ctx).FindUserByEmail(ctx, emailStr)
		if err != nil {
			return nil, err
		}
		if existing == nil {
			observability.LoggerFor(ctx, s.logger).Info("passwordless_signup_disabled_unknown_email",
				zap.String("email", redactEmail(emailStr)), zap.String("method", method))
			return nil, invalidErr
		}
	}

	user, isNew, err := s.resolveOrCreateUserByEmail(ctx, emailAddr, resolveOrCreateOpts{
		emailVerified: true, // proving control of the inbox verifies the email
		ipAddr:        ipAddr,
		userAgent:     userAgent,
		method:        method,
	})
	if err != nil {
		return nil, err
	}
	if !isNew && user.ManagedByTenantID != "" && user.Status == StatusInvited {
		return nil, refuseManagedAccountPath(ctx, s.logger, s.projectID(ctx), user, method+":invited")
	}

	// A pre-existing account resolved here was NOT created verified by the
	// resolver. Redeeming an emailed OTP / magic link proves control of the
	// address, so verify the account AND clear any password planted while it
	// was unverified (anti-pre-hijacking) — identical treatment to the OAuth
	// external proof. New accounts are already created verified, so the helper
	// is a no-op for them.
	if !isNew {
		if err := s.markEmailVerifiedViaExternalProof(ctx, user, externalProof{address: emailStr, method: "passwordless"}, s.nowMs()); err != nil {
			return nil, err
		}
	}

	if ctx, err = s.activeProjectPolicyContext(ctx); err != nil {
		return nil, err
	}
	if err := s.checkAccountStatus(ctx, user, ipAddr, userAgent, sessionGateSignIn); err != nil {
		return nil, err
	}

	// email_otp is a single-factor primary: a Require2FA tenant (or a user who
	// enrolled TOTP) must complete a second factor before full tokens issue.
	if user.TotpRequired || decision.RequireSecondFactor {
		return s.requireSecondFactor(ctx, user, decision.RequireSecondFactor, "", ipAddr, userAgent)
	}

	accessToken, refreshToken, err := s.issueTokens(ctx, user, ipAddr, userAgent, credentialEnrollment{Trusted: true})
	if err != nil {
		return nil, err
	}
	observability.LoggerFor(ctx, s.logger).Info("passwordless_login_success",
		zap.String("email", redactEmail(emailStr)),
		zap.String("user_id", user.ID),
		zap.String("method", method),
		zap.Bool("new_user", isNew))

	s.audit.Log(ctx, audit.EventLoginSuccess,
		audit.WithActor(user.ID), audit.WithIP(ipAddr), audit.WithUserAgent(userAgent),
		audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"method": method, "new_user": isNew}))

	return &LoginResult{
		User:         user,
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		ExpiresIn:    s.accessTokenExpiresIn(ctx, user),
	}, nil
}
