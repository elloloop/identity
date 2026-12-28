package jwttest

import (
	"context"

	"github.com/elloloop/identity/pkg/jwt"
)

// SignLogoutToken signs the word to an app that a session ended.
func (s *Signer) SignLogoutToken(ctx context.Context, claims map[string]any) (string, error) {
	return s.signClaims(ctx, claims, jwt.LogoutTokenType)
}
