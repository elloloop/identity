package service

import (
	"context"
	"errors"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/refusal"
)

// refuseCall logs the refusal of a call under reason (refusal.MsgRPC) and
// returns err, so a refusal reads `return refuseCall(...)`. fields name what
// the call acted on; the request's project is added.
func refuseCall(ctx context.Context, logger *zap.Logger, reason refusal.Reason, err error, fields ...zap.Field) error {
	if scope := ProjectScopeFromContext(ctx); scope != nil {
		fields = append(fields, refusal.ProjectID(scope.ProjectID))
	}
	refusal.Log(ctx, logger, refusal.MsgRPC, reason, fields...)
	return err
}

// refuse is refuseCall for an AuthService call, whose project is the request's
// or, with no project in the request, the deployment's default.
func (s *AuthService) refuse(ctx context.Context, reason refusal.Reason, err error, fields ...zap.Field) error {
	refusal.Log(ctx, s.logger, refusal.MsgRPC, reason, append(fields, refusal.ProjectID(s.projectID(ctx)))...)
	return err
}

// refuseSession logs a refusal of the session behind record, the refresh
// token being rotated, and returns err.
func (s *AuthService) refuseSession(ctx context.Context, record *RefreshTokenRecord, reason refusal.Reason, err error, fields ...zap.Field) error {
	if record != nil {
		fields = append(fields, refusal.UserID(record.UserID), refusal.SessionID(record.SID))
	}
	return s.refuse(ctx, reason, err, fields...)
}

// refuseSessionBy logs err, a refusal a gate on issuing or keeping a session
// returned, under the reason it names, and returns it. An error that names no
// refusal (a store that failed to answer) is not one, and is not logged.
func (s *AuthService) refuseSessionBy(ctx context.Context, record *RefreshTokenRecord, err error, fields ...zap.Field) error {
	if reason, ok := sessionGateRefusalReason(err); ok {
		return s.refuseSession(ctx, record, reason, err, fields...)
	}
	return err
}

// sessionGateRefusalReason is the reason for a refusal returned by a gate on
// issuing or keeping a session: the account's standing, the project's access
// rules and the verification steps it requires. A gate that could not read
// what it judges answers ErrUnavailable, which is not a refusal.
func sessionGateRefusalReason(err error) (refusal.Reason, bool) {
	switch {
	case errors.Is(err, ErrUnavailable):
		return "", false
	case errors.Is(err, ErrSessionExpired):
		return refusal.SessionTimeout, true
	case errors.Is(err, ErrEmailVerificationRequired):
		return refusal.EmailNotVerified, true
	case errors.Is(err, ErrDOBRequired):
		return refusal.DOBRequired, true
	case errors.Is(err, ErrIDVRequired):
		return refusal.IdentityVerificationRequired, true
	case errors.Is(err, ErrProductAgeRestricted):
		return refusal.ProductAgeRestricted, true
	case errors.Is(err, ErrAnonymousRefreshDisabled):
		return refusal.AnonymousDisabled, true
	case errors.Is(err, ErrAccessNotAllowed):
		return refusal.ProjectAccessDenied, true
	case errors.Is(err, ErrAccountLocked):
		return refusal.AccountLocked, true
	case errors.Is(err, ErrAccountNotActive):
		return refusal.AccountNotActive, true
	default:
		return "", false
	}
}

// tenantSelectionRefusalReason is the reason for a tenant selection refused
// with refusal.
func tenantSelectionRefusalReason(refused TenantSelectionRefusal) refusal.Reason {
	switch refused {
	case TenantSelectionNotEnabled:
		return refusal.TenantSelectionNotEnabled
	case TenantSelectionNotAMember:
		return refusal.TenantNotMember
	case TenantSelectionLoginPolicy:
		return refusal.TenantLoginPolicy
	case TenantSelectionPhoneRequired:
		return refusal.TenantPhoneRequired
	default:
		return refusal.TenantSelectionUnavailable
	}
}

// refuseOAuthGate logs err, a refusal a gate on the session of a provider
// sign-in returned, under the reason it names, and returns it. An error that
// names no refusal is not one, and is not logged.
func (s *AuthService) refuseOAuthGate(ctx context.Context, user *User, provider string, err error) error {
	if reason, ok := sessionGateRefusalReason(err); ok {
		return s.refuse(ctx, reason, err, refusal.UserID(user.ID), refusal.Provider(provider), refusal.Gate(string(sessionGateSignIn)))
	}
	return err
}
