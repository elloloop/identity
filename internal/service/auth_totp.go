package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/elloloop/identity/internal/observability"

	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/passwords"
	"github.com/elloloop/identity/pkg/secretcrypto"
	"github.com/elloloop/identity/pkg/totp"
)

// ── BeginTotpSetup ─────────────────────────────────────────────────────

// BeginTotpSetup starts TOTP enrollment for the authenticated user.
// Returns (secret, qrURI, recoveryCodes, error). A session a recovery hold
// binds is refused (RecoveryHoldError): a second factor it enrolled would
// outlast the hold.
func (s *AuthService) BeginTotpSetup(ctx context.Context, userID string, signIn SessionSignIn) (string, string, []string, error) {
	if err := s.refuseHeldSession(ctx, userID, signIn); err != nil {
		return "", "", nil, err
	}
	if err := s.fenceManagedCaller(ctx, userID, signIn, "totp_setup"); err != nil {
		return "", "", nil, err
	}
	user, err := s.repo(ctx).GetUser(ctx, userID)
	if err != nil {
		return "", "", nil, err
	}
	if user == nil {
		return "", "", nil, fmt.Errorf("%w: user not found", ErrNotFound)
	}
	if user.IsNonHumanIdentity() {
		return "", "", nil, ErrNonHumanIdentityCredential
	}

	// Clean up any previously-started (unverified) enrollment.
	existing, err := s.repo(ctx).GetTotpCredential(ctx, userID)
	if err != nil {
		return "", "", nil, err
	}
	if existing != nil && !existing.Verified {
		_ = s.repo(ctx).DeleteTotpCredential(ctx, existing.NodeID)
	}

	secret, err := totp.GenerateSecret()
	if err != nil {
		return "", "", nil, fmt.Errorf("generating TOTP secret: %w", err)
	}

	encrypted, err := secretcrypto.Encrypt(secret, s.totpKey)
	if err != nil {
		return "", "", nil, fmt.Errorf("encrypting TOTP secret: %w", err)
	}

	now := s.nowMs()
	_, err = s.repo(ctx).CreateTotpCredential(ctx, &TotpCredRecord{
		UserID:          userID,
		SecretEncrypted: encrypted,
		Verified:        false,
		CreatedAt:       now,
	})
	if err != nil {
		return "", "", nil, fmt.Errorf("storing TOTP credential: %w", err)
	}

	email := user.Email
	if email == "" {
		email = userID
	}
	qrURI := totp.GenerateQRURI(secret, email, resolveBranding(ctx, s.cfg, ProductFromContext(ctx)).totpIssuer)

	recoveryCodes := totp.GenerateRecoveryCodes(10)
	if err := s.storeRecoveryCodes(ctx, userID, recoveryCodes); err != nil {
		return "", "", nil, err
	}

	observability.LoggerFor(ctx, s.logger).Info("totp_setup_begin", zap.String("user_id", userID))
	return secret, qrURI, recoveryCodes, nil
}

// ── VerifyTotpSetup ────────────────────────────────────────────────────

// VerifyTotpSetup completes TOTP enrollment by verifying a code. Returns
// (verified, error). Refused like BeginTotpSetup during a recovery hold.
func (s *AuthService) VerifyTotpSetup(ctx context.Context, userID string, signIn SessionSignIn, code string) (bool, error) {
	if code == "" {
		return false, fmt.Errorf("%w: code is required", ErrInvalidArgument)
	}
	if err := s.refuseHeldSession(ctx, userID, signIn); err != nil {
		return false, err
	}
	if err := s.fenceManagedCaller(ctx, userID, signIn, "totp_setup"); err != nil {
		return false, err
	}

	cred, err := s.repo(ctx).GetTotpCredential(ctx, userID)
	if err != nil {
		return false, err
	}
	if cred == nil {
		return false, fmt.Errorf("%w: no TOTP setup in progress", ErrNotFound)
	}

	secret, err := secretcrypto.Decrypt(cred.SecretEncrypted, s.totpKey)
	if err != nil {
		observability.LoggerFor(ctx, s.logger).Error("totp_decrypt_failed", zap.String("user_id", userID), zap.Error(err))
		return false, errors.New("could not decrypt TOTP secret")
	}

	if !totp.VerifyCode(secret, code) {
		s.audit.Log(
			ctx, audit.EventTotpEnabled,
			audit.WithActor(userID),
			audit.WithSuccess(false),
			audit.WithDetails(map[string]any{"reason": "invalid_code"}),
		)
		return false, fmt.Errorf("%w: invalid verification code", ErrInvalidTotpCode)
	}

	now := s.nowMs()
	_ = s.repo(ctx).UpdateTotpCredential(ctx, cred.NodeID, map[string]any{
		"verified":     true,
		"last_used_at": now,
	})
	_ = s.repo(ctx).UpdateUser(ctx, userID, map[string]any{
		"totp_required": true,
		"updated_at":    now,
	})

	s.audit.Log(
		ctx, audit.EventTotpEnabled,
		audit.WithActor(userID),
		audit.WithSuccess(true),
	)
	observability.LoggerFor(ctx, s.logger).Info("totp_setup_verified", zap.String("user_id", userID))
	return true, nil
}

// ── VerifyTotp ────────────────────────────────────────────────────────���

// VerifyTotp completes a pending login by verifying a TOTP or recovery code.
// Returns (user, accessToken, refreshToken, error). A challenge a sign-in by a
// recovery email left opens that sign-in's session, and only now starts its
// hold (startRecoveryEmailSession).
func (s *AuthService) VerifyTotp(ctx context.Context, challengeID, code, ipAddr, userAgent string) (*LoginResult, error) {
	ctx, err := s.activeProjectPolicyContext(ctx)
	if err != nil {
		return nil, err
	}
	if challengeID == "" {
		return nil, fmt.Errorf("%w: login_challenge_id is required", ErrInvalidArgument)
	}
	if code == "" {
		return nil, fmt.Errorf("%w: code is required", ErrInvalidArgument)
	}

	record, err := s.consumeLoginChallenge(ctx, challengeID)
	if err != nil {
		return nil, err
	}
	userID := record.UserID

	user, err := s.repo(ctx).GetUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, fmt.Errorf("%w: user not found", ErrNotFound)
	}
	// Re-checked before the code is spent: the address may have become
	// unverified (a SCIM email change) since the challenge was issued, and a
	// recovery code spent on a refused sign-in is lost.
	if err := s.enforceVerifiedEmail(ctx, user, ipAddr, userAgent, sessionGateSignIn); err != nil {
		return nil, err
	}

	method, err := s.verifySecondFactorCode(ctx, userID, code, ipAddr, userAgent)
	if err != nil {
		return nil, err
	}

	loginMethod := "password+totp"
	var accessToken, refreshToken string
	if record.RecoveryEmailID != "" {
		loginMethod = "recovery_email+totp"
		accessToken, refreshToken, err = s.startRecoveryEmailSession(ctx, user, record.RecoveryEmailID, "totp", ipAddr, userAgent)
	} else {
		accessToken, refreshToken, err = s.issueTokens(ctx, user, ipAddr, userAgent, credentialEnrollment{Trusted: true, SecondFactor: true})
	}
	if err != nil {
		return nil, err
	}

	s.audit.Log(
		ctx, audit.EventTotpVerified,
		audit.WithActor(userID), audit.WithIP(ipAddr), audit.WithUserAgent(userAgent),
		audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"method": method}),
	)
	s.audit.Log(
		ctx, audit.EventLoginSuccess,
		audit.WithActor(userID), audit.WithIP(ipAddr), audit.WithUserAgent(userAgent),
		audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"method": loginMethod}),
	)

	observability.LoggerFor(ctx, s.logger).Info(
		"totp_login_success",
		zap.String("user_id", userID),
		zap.Bool("recovery", method == "recovery_code"),
	)

	return &LoginResult{
		User:         user,
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		ExpiresIn:    s.accessTokenExpiresIn(ctx, user),
	}, nil
}

// ── DisableTotp ────────────────────────────────────────────────────────

// DisableTotp disables 2FA for the authenticated user. Requires password
// confirmation. Refused like BeginTotpSetup during a recovery hold.
func (s *AuthService) DisableTotp(ctx context.Context, userID string, signIn SessionSignIn, password string) error {
	if password == "" {
		return fmt.Errorf("%w: password confirmation required", ErrInvalidArgument)
	}
	if err := s.refuseHeldSession(ctx, userID, signIn); err != nil {
		return err
	}

	user, err := s.repo(ctx).GetUser(ctx, userID)
	if err != nil {
		return err
	}
	if user == nil {
		return fmt.Errorf("%w: user not found", ErrNotFound)
	}

	if user.PasswordHash == "" || !passwords.Verify(password, user.PasswordHash) {
		return fmt.Errorf("%w: invalid password", ErrUnauthenticated)
	}

	_ = s.repo(ctx).DeleteTotpCredentialsForUser(ctx, userID)
	_ = s.repo(ctx).DeleteRecoveryCodesForUser(ctx, userID)
	_ = s.repo(ctx).UpdateUser(ctx, userID, map[string]any{
		"totp_required": false,
		"updated_at":    s.nowMs(),
	})

	s.audit.Log(
		ctx, audit.EventTotpDisabled,
		audit.WithActor(userID),
		audit.WithSuccess(true),
	)
	observability.LoggerFor(ctx, s.logger).Info("totp_disabled", zap.String("user_id", userID))
	return nil
}

// ── RegenerateRecoveryCodes ────────────────────────────────────────────

// RegenerateRecoveryCodes issues a fresh batch of recovery codes.
// Requires password confirmation and TOTP to be enabled. Refused like
// BeginTotpSetup during a recovery hold: the new codes stand in for the
// second factor and the old ones stop working.
func (s *AuthService) RegenerateRecoveryCodes(ctx context.Context, userID string, signIn SessionSignIn, password string) ([]string, error) {
	if password == "" {
		return nil, fmt.Errorf("%w: password confirmation required", ErrInvalidArgument)
	}
	if err := s.refuseHeldSession(ctx, userID, signIn); err != nil {
		return nil, err
	}

	user, err := s.repo(ctx).GetUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, fmt.Errorf("%w: user not found", ErrNotFound)
	}

	if user.PasswordHash == "" || !passwords.Verify(password, user.PasswordHash) {
		return nil, fmt.Errorf("%w: invalid password", ErrUnauthenticated)
	}

	if !user.TotpRequired {
		return nil, fmt.Errorf("%w: TOTP is not enabled", ErrNotFound)
	}

	codes := totp.GenerateRecoveryCodes(10)
	if err := s.storeRecoveryCodes(ctx, userID, codes); err != nil {
		return nil, err
	}

	observability.LoggerFor(ctx, s.logger).Info("recovery_codes_regenerated", zap.String("user_id", userID))
	return codes, nil
}

// verifySecondFactorCode checks code as the account's second factor: a
// current two-step code, or an unused recovery code (spent on success). A
// wrong code is audited and refused with ErrInvalidTotpCode. It returns the
// method that matched ("totp" or "recovery_code").
func (s *AuthService) verifySecondFactorCode(ctx context.Context, userID, code, ipAddr, userAgent string) (string, error) {
	cred, err := s.repo(ctx).GetTotpCredential(ctx, userID)
	if err != nil {
		return "", err
	}
	if cred == nil || !cred.Verified {
		return "", fmt.Errorf("%w: TOTP is not enabled for this user", ErrNotFound)
	}

	totpOK := false
	recoveryUsed := false

	secret, err := secretcrypto.Decrypt(cred.SecretEncrypted, s.totpKey)
	if err != nil {
		observability.LoggerFor(ctx, s.logger).Error("totp_decrypt_failed", zap.String("user_id", userID), zap.Error(err))
		secret = ""
	}

	if secret != "" && totp.VerifyCode(secret, code) {
		totpOK = true
	} else {
		// Try recovery code.
		codeHash := totp.HashRecoveryCode(code, s.totpRecoveryPepper)
		if codeHash != "" {
			rc, rcErr := s.repo(ctx).FindRecoveryCodeByHash(ctx, userID, codeHash)
			if rcErr == nil && rc != nil && !rc.Used {
				_ = s.repo(ctx).UpdateRecoveryCode(ctx, rc.NodeID, map[string]any{
					"used":    true,
					"used_at": s.nowMs(),
				})
				recoveryUsed = true
			}
		}
	}

	if !totpOK && !recoveryUsed {
		s.audit.Log(
			ctx, audit.EventTotpVerified,
			audit.WithActor(userID), audit.WithIP(ipAddr), audit.WithUserAgent(userAgent),
			audit.WithSuccess(false),
			audit.WithDetails(map[string]any{"reason": "invalid_code"}),
		)
		return "", fmt.Errorf("%w: invalid code", ErrInvalidTotpCode)
	}

	now := s.nowMs()
	_ = s.repo(ctx).UpdateTotpCredential(ctx, cred.NodeID, map[string]any{"last_used_at": now})
	if recoveryUsed {
		return "recovery_code", nil
	}
	return "totp", nil
}
