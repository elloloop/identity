package service

import (
	"context"
	"fmt"
	"time"

	"github.com/elloloop/identity/internal/observability"

	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/emailaddr"
	"github.com/elloloop/identity/pkg/passwords"
)

// ── RequestEmailChange ─────────────────────────────────────────────────

// RequestEmailChange initiates a primary-email rotation for the user.
//
// The caller must re-authenticate with their current password (OAuth 2.1
// best practice for any high-value credential change). The new address is
// validated and checked for uniqueness; an EmailChangeToken is created
// and two emails are dispatched:
//
//   - to the NEW address: a verification link the user must click to
//     complete the change.
//   - to the OLD address: a security notice informing the user that a
//     change has been requested.
//
// The email swap does NOT take effect until ConfirmEmailChange consumes
// the token. If another user claims the new_email between this call and
// the confirm call, the confirm call will fail with ErrAlreadyExists
// (last-write-wins is rejected — the contended new_email is still owned
// by the other user, so we cannot reassign it).
//
// A session a recovery hold binds is refused (RecoveryHoldError): the
// primary email is the owner's way back in. An account a tenant manages
// keeps the address the tenant gave it (ErrManagedAccount).
func (s *AuthService) RequestEmailChange(ctx context.Context, userID string, signIn SessionSignIn, newEmail, currentPassword string) error {
	ctx, err := s.activeProjectPolicyContext(ctx)
	if err != nil {
		return err
	}
	if err := refuseNonHumanIdentity(ctx, s.repo(ctx), userID); err != nil {
		return err
	}
	if userID == "" {
		return fmt.Errorf("%w: user id is required", ErrUnauthenticated)
	}
	if err := s.requireEmailDelivery(ctx); err != nil {
		return err
	}
	if err := s.refuseHeldSession(ctx, userID, signIn); err != nil {
		return err
	}
	// Stored in the canonical form sign-in resolves an account by, so the
	// changed address is the one sign-in, the directory and SCIM find.
	newEmail, usable := emailaddr.Mailbox(newEmail)
	if newEmail == "" {
		return fmt.Errorf("%w: new email is required", ErrInvalidArgument)
	}
	if !usable {
		return fmt.Errorf("%w: new email is not a valid address", ErrInvalidArgument)
	}
	if currentPassword == "" {
		return fmt.Errorf("%w: current password is required", ErrInvalidArgument)
	}

	user, err := s.repo(ctx).GetUser(ctx, userID)
	if err != nil {
		return fmt.Errorf("fetching user: %w", err)
	}
	if user == nil {
		return fmt.Errorf("%w: user not found", ErrNotFound)
	}
	if err := refuseManagedAccountPath(ctx, s.logger, s.projectID(ctx), user, "email_change"); err != nil {
		return err
	}
	if user.PasswordHash == "" || !passwords.Verify(currentPassword, user.PasswordHash) {
		s.audit.Log(
			ctx, audit.EventPasswordChanged,
			audit.WithActor(userID), audit.WithSuccess(false),
			audit.WithDetails(map[string]any{"step": "email_change_reauth"}),
		)
		return fmt.Errorf("%w: invalid password", ErrUnauthenticated)
	}

	// Reject a new address sign-in already resolves to this account (the same
	// canonical form). Avoids creating a pointless token + emails.
	if emailaddr.Canonicalize(user.Email) == newEmail {
		return fmt.Errorf("%w: new email matches current email", ErrInvalidArgument)
	}

	// The NEW address has to satisfy the project's access policy. Without this
	// the email-change flow is a way around every access rule the project
	// has: a member of an allowlist project could move to an unlisted domain,
	// and a work-email-only project could not keep anyone on a work email.
	// Checked as a LOGIN (isSignup=false) — the account already exists and is
	// not being created here, so an invite-only project must not refuse it.
	if err := s.enforceProjectAccessLogin(ctx, canonicalize(newEmail)); err != nil {
		return err
	}
	// An account with no email that adds one becomes an email account; where
	// people may not create those themselves, they may not this way either.
	if err := s.enforceEmailAdded(ctx, user); err != nil {
		return err
	}

	existing, err := s.repo(ctx).FindUserByEmail(ctx, newEmail)
	if err != nil {
		return fmt.Errorf("checking email uniqueness: %w", err)
	}
	if existing != nil && existing.ID != userID {
		return fmt.Errorf("%w: email already in use", ErrAlreadyExists)
	}

	base, err := appBaseURL(ctx, s.cfg)
	if err != nil {
		return err
	}
	rawToken := randomToken(32)
	tokenHash := sha256Hex(rawToken)
	now := s.nowMs()
	expiry := s.authPolicy(ctx).EmailTokenExpiry()

	if err := s.repo(ctx).CreateEmailChangeToken(ctx, &EmailChangeToken{
		TokenHash: tokenHash,
		UserID:    user.ID,
		OldEmail:  user.Email,
		NewEmail:  newEmail,
		ExpiresAt: now + int64(expiry/time.Millisecond),
		CreatedAt: now,
	}); err != nil {
		return fmt.Errorf("creating email change token: %w", err)
	}

	link := fmt.Sprintf("%s/auth/confirm-email-change?token=%s", base, rawToken)
	expiresStr := formatExpiresIn(expiry)
	brand := resolveBranding(ctx, s.cfg, "")

	// Verification email to the NEW address — only here is the token
	// disclosed.
	if html, text, rerr := email.Render(email.TemplateEmailChangeVerify, brand.templateData(map[string]any{
		"UserName":  displayNameOrEmail(user),
		"NewEmail":  newEmail,
		"OldEmail":  user.Email,
		"Link":      link,
		"ExpiresIn": expiresStr,
	})); rerr != nil {
		observability.LoggerFor(ctx, s.logger).Warn("email_change_verify_render_failed", zap.Error(rerr))
	} else {
		msg := email.Message{
			To:      newEmail,
			From:    s.cfg.SMTPFrom,
			Subject: "Confirm your new email address",
			HTML:    html,
			Text:    text,
		}
		brand.applyTo(&msg)
		if err := s.mailer.Send(ctx, msg); err != nil {
			observability.LoggerFor(ctx, s.logger).Warn("email_change_verify_send_failed",
				zap.String("user_id", user.ID), zap.Error(err))
		}
	}

	// Security notice to the OLD address — never contains the token.
	if user.Email != "" {
		if html, text, rerr := email.Render(email.TemplateEmailChangeNotice, brand.templateData(map[string]any{
			"UserName":  displayNameOrEmail(user),
			"OldEmail":  user.Email,
			"NewEmail":  newEmail,
			"ExpiresIn": expiresStr,
		})); rerr != nil {
			observability.LoggerFor(ctx, s.logger).Warn("email_change_notice_render_failed", zap.Error(rerr))
		} else {
			msg := email.Message{
				To:      user.Email,
				From:    s.cfg.SMTPFrom,
				Subject: "Your email is being changed",
				HTML:    html,
				Text:    text,
			}
			brand.applyTo(&msg)
			if err := s.mailer.Send(ctx, msg); err != nil {
				observability.LoggerFor(ctx, s.logger).Warn("email_change_notice_send_failed",
					zap.String("user_id", user.ID), zap.Error(err))
			}
		}
	}

	s.audit.Log(
		ctx, audit.EventPasswordChanged,
		audit.WithActor(user.ID), audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"step": "email_change_requested"}),
	)
	return nil
}

// ── ConfirmEmailChange ─────────────────────────────────────────────────

// ConfirmEmailChange consumes a pending EmailChangeToken and swaps the
// user's primary email to the verified new address. Token must be
// unconsumed and unexpired. On success:
//
//   - user.email is updated to new_email
//   - user.email_verified is set to true (verified by clicking the link)
//   - user.email_verified_at is updated
//   - the token is marked consumed
//   - all of the user's refresh tokens are revoked (OAuth 2.1 §4.13:
//     credential changes force re-auth on every device)
//
// If the new address has been claimed by another user since the request,
// returns ErrAlreadyExists — the token is NOT consumed in that case so
// the user can call ConfirmEmailChange again if the conflict resolves
// before the token expires. A refusal by the project's access policy behaves
// the same way — the token is left unconsumed, so the call succeeds if the
// project reopens to that address before the token expires.
func (s *AuthService) ConfirmEmailChange(ctx context.Context, token string) (*User, error) {
	if token == "" {
		return nil, fmt.Errorf("%w: token is required", ErrInvalidArgument)
	}
	tokenHash := sha256Hex(token)

	rec, err := s.repo(ctx).FindEmailChangeTokenByHash(ctx, tokenHash)
	if err != nil {
		return nil, fmt.Errorf("looking up email change token: %w", err)
	}
	if rec == nil {
		return nil, fmt.Errorf("%w: invalid email change token", ErrUnauthenticated)
	}
	if rec.ConsumedAt > 0 {
		return nil, fmt.Errorf("%w: email change token already used", ErrUnauthenticated)
	}
	if rec.ExpiresAt > 0 && rec.ExpiresAt < s.nowMs() {
		return nil, fmt.Errorf("%w: email change token expired", ErrTokenExpired)
	}

	user, err := s.repo(ctx).GetUser(ctx, rec.UserID)
	if err != nil {
		return nil, fmt.Errorf("fetching user: %w", err)
	}
	if user == nil {
		return nil, fmt.Errorf("%w: user not found", ErrNotFound)
	}

	// A token minted before RequestEmailChange canonicalized carries the
	// address as typed; store the canonical form every lookup resolves by.
	newEmail, usable := canonicalMailbox(rec.NewEmail)
	if !usable {
		return nil, errNoUsableMailbox
	}

	existing, err := s.repo(ctx).FindUserByEmail(ctx, string(newEmail))
	if err != nil {
		return nil, fmt.Errorf("checking email uniqueness: %w", err)
	}
	if existing != nil && existing.ID != user.ID {
		return nil, fmt.Errorf("%w: email already in use", ErrAlreadyExists)
	}

	// Re-check the access policy at REDEMPTION, not only when the change was
	// requested. The token outlives the request, so a project that tightens
	// its policy in between (turning on block_public_email_domains, say)
	// would otherwise have every outstanding token as a hole in the new
	// policy. Redemption is the authoritative point, the same place the
	// passwordless flows put their decisive access check.
	if err := s.enforceProjectAccessLogin(ctx, newEmail); err != nil {
		return nil, err
	}
	if err := s.enforceEmailAdded(ctx, user); err != nil {
		return nil, err
	}

	now := s.nowMs()
	if err := s.repo(ctx).UpdateUserEmail(ctx, user.ID, string(newEmail), now); err != nil {
		return nil, fmt.Errorf("updating user email: %w", err)
	}

	user.Email = string(newEmail)
	user.EmailVerified = true
	user.EmailVerifiedAt = now
	user.UpdatedAt = time.UnixMilli(now)
	ReissueAddressAfterEmailChange(ctx, s.repo(ctx), s.logger, user)

	if err := s.repo(ctx).MarkEmailChangeTokenConsumed(ctx, rec.NodeID, now); err != nil {
		observability.LoggerFor(ctx, s.logger).Warn("email_change_consume_failed",
			zap.String("user_id", user.ID), zap.Error(err))
	}

	// Revoke all active sessions — credential change must force re-auth
	// on every device per OAuth 2.1 §4.13. In mode=session we also
	// revoke the Session rows so the in-flight access tokens stop
	// working immediately.
	if err := s.repo(ctx).DeleteRefreshTokensForUser(ctx, user.ID); err != nil {
		observability.LoggerFor(ctx, s.logger).Warn("email_change_session_revoke_failed",
			zap.String("user_id", user.ID), zap.Error(err))
	}
	s.revokeUserSessionsIfModeSession(ctx, user.ID, "email_change")

	s.audit.Log(
		ctx, audit.EventPasswordChanged,
		audit.WithActor(user.ID), audit.WithSuccess(true),
		audit.WithDetails(map[string]any{
			"step":      "email_change_confirmed",
			"old_email": rec.OldEmail,
			"new_email": string(newEmail),
		}),
	)
	return user, nil
}
