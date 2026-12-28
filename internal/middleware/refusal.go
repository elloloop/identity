package middleware

import (
	"errors"

	"github.com/elloloop/identity/internal/refusal"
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
