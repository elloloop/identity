package middleware

import (
	"errors"
	"net/http"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	jwtpkg "github.com/elloloop/identity/pkg/jwt"
)

// tokenRefusalReason is why verifyRequestToken refused a token. A token that
// fails for any reason it does not distinguish (malformed, signed by no
// published key, a bad signature, a missing claim) is refusal.TokenInvalid.
func tokenRefusalReason(err error) refusal.Reason {
	switch {
	case errors.Is(err, errTokenTenantLookup):
		return refusal.TokenTenantUnavailable
	case errors.Is(err, errTokenTenantRejected):
		return refusal.TokenTenantRejected
	case errors.Is(err, jwtpkg.ErrTokenExpired):
		return refusal.TokenExpired
	case errors.Is(err, jwtpkg.ErrTokenAudience):
		return refusal.TokenAudience
	case errors.Is(err, jwtpkg.ErrTokenPurpose):
		return refusal.TokenPurpose
	default:
		return refusal.TokenInvalid
	}
}

// logRefused records a request the middleware refused: the path it named and,
// when the token verified far enough to say, whose it was. Nothing of the
// token itself is logged.
func logRefused(r *http.Request, logger *zap.Logger, reason refusal.Reason, claims *jwtpkg.Claims) {
	fields := []zap.Field{refusal.Path(r.URL.Path)}
	if claims != nil {
		fields = append(fields, refusal.TenantID(claims.Tenant), refusal.UserID(claims.Sub), refusal.SessionID(claims.SID))
	}
	refusal.Log(r.Context(), logger, refusal.MsgAuth, reason, append(fields, requestProjectField(r, claims))...)
}

// refuseToken logs a token the middleware refused and answers the request.
func refuseToken(w http.ResponseWriter, r *http.Request, logger *zap.Logger, claims *jwtpkg.Claims, err error) {
	logRefused(r, logger, tokenRefusalReason(err), claims)
	writeTokenRefusal(w, err)
}

// refuseMissingBearer logs and answers a call that needs a token and sent none.
func refuseMissingBearer(w http.ResponseWriter, r *http.Request, logger *zap.Logger) {
	logRefused(r, logger, refusal.MissingBearer, nil)
	w.Header().Set("Content-Type", "application/json")
	http.Error(w, `{"code":"unauthenticated","message":"Missing Authorization header"}`, http.StatusUnauthorized)
}

// requestProjectField is the project a refused request resolved to, else the
// one its verified token names: the auth middleware runs before the project
// is resolved.
func requestProjectField(r *http.Request, claims *jwtpkg.Claims) zap.Field {
	if scope := service.ProjectScopeFromContext(r.Context()); scope != nil {
		return refusal.ProjectID(scope.ProjectID)
	}
	if claims != nil {
		return refusal.ProjectID(claims.Project)
	}
	return refusal.ProjectID("")
}
