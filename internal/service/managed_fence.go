package service

import (
	"context"
	"fmt"
	"time"

	"github.com/elloloop/identity/internal/observability"

	"go.uber.org/zap"
)

// errManagedSessionEnded refuses a managed account's credential or
// administrative change from a session that has ended, or that no session
// stands behind: a reset, suspension or removal ends the account's sessions
// in its own transaction, and an access token minted before it must not
// attach anything after it.
var errManagedSessionEnded = fmt.Errorf("%w: the session has ended", ErrUnauthenticated)

// fenceManagedSession refuses user, when a tenant manages it, unless it is
// active and the session behind signIn is one of its own that has not been
// revoked, read from repo rather than any session cache. It guards every
// change that attaches a way into the account (a passkey, two-step, a
// phone, a provider link, a password, a non-human identity) and every
// tenant-admin call, so a token outliving a reset, suspension or removal
// does nothing. A personal account is never read for. Each refusal is
// logged with path.
func fenceManagedSession(ctx context.Context, repo Repository, logger *zap.Logger, user *User, signIn SessionSignIn, path string) error {
	if user == nil || user.ManagedByTenantID == "" {
		return nil
	}
	refuse := func(reason string, err error) error {
		observability.LoggerFor(ctx, logger).Info("managed_account_refused",
			zap.String("tenant_id", user.ManagedByTenantID), zap.String("user_id", user.ID),
			zap.String("surface", path), zap.String("reason", reason))
		return err
	}
	if !isActiveStatus(user.Status) {
		return refuse("account_not_active", fmt.Errorf("%w: account is %s", ErrAccountNotActive, user.Status))
	}
	if signIn.SessionID == "" {
		return refuse("no_session", errManagedSessionEnded)
	}
	if repo == nil {
		return refuse("no_session_store", ErrServiceUnavailable)
	}
	session, err := repo.GetSessionBySid(ctx, signIn.SessionID)
	if err != nil {
		return fmt.Errorf("reading session: %w", err)
	}
	if session == nil || session.RevokedAtMs != 0 || session.UserID != user.ID {
		return refuse("session_ended", errManagedSessionEnded)
	}
	return nil
}

// fenceManagedCaller is fenceManagedSession on userID's account in the
// request's store, and, for an account a tenant manages, its standing in
// that tenant (refuseManagedAccount): set up, an active membership, a
// tenant that is not suspended.
func (s *AuthService) fenceManagedCaller(ctx context.Context, userID string, signIn SessionSignIn, path string) error {
	user, err := s.repo(ctx).GetUser(ctx, userID)
	if err != nil {
		return err
	}
	if err := fenceManagedSession(ctx, s.repo(ctx), s.logger, user, signIn, path); err != nil {
		return err
	}
	if user == nil {
		return nil
	}
	return s.refuseManagedAccount(ctx, user, path)
}

// accessTokenExpiry is how long an access token issued to user, a human,
// lasts: an account a tenant manages gets
// GATEWAY_MANAGED_ACCESS_TOKEN_EXPIRY_SECONDS, so a service that verifies
// tokens itself stops honouring one within a minute of a suspension, removal
// or reset; every other account GATEWAY_JWT_EXPIRY_SECONDS. A non-human
// identity's lifetime is its project's (accessTokenLifetime).
func (s *AuthService) accessTokenExpiry(ctx context.Context, user *User) time.Duration {
	policy := s.authPolicy(ctx)
	if user.ManagedByTenantID != "" {
		return policy.ManagedAccessTokenExpiry()
	}
	return policy.AccessTokenExpiry()
}

// accessTokenExpiresIn is how long, in whole seconds, the access token a
// sign-in issues to user, a human, lasts.
func (s *AuthService) accessTokenExpiresIn(ctx context.Context, user *User) int32 {
	return secondsToInt32(int(s.accessTokenExpiry(ctx, user) / time.Second))
}

// managedTokenCapMs caps expiresAtMs, a delegated token's expiry
// issued at nowMs for a non-human identity whose owner is owner, at
// GATEWAY_MANAGED_ACCESS_TOKEN_EXPIRY_SECONDS when a tenant manages the
// owner, or when there is no owner to judge.
func managedTokenCapMs(policy AuthPolicy, owner *User, nowMs, expiresAtMs int64) int64 {
	if owner != nil && owner.ManagedByTenantID == "" {
		return expiresAtMs
	}
	return min(expiresAtMs, nowMs+policy.ManagedAccessTokenExpiry().Milliseconds())
}
