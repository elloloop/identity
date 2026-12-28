package jwttest

import (
	"context"

	"github.com/elloloop/identity/pkg/jwt"
)

// SignProgramToken signs an access token that a program acts for a person with.
func (s *Signer) SignProgramToken(ctx context.Context, claims map[string]any) (string, error) {
	return s.signClaims(ctx, claims, jwt.ProgramTokenType)
}
