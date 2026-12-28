package jwt_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/jwt"
)

// Every server signs with one of these, and a service reads all of them alike.
func TestEverySignerSignsForPrograms(t *testing.T) {
	t.Parallel()
	for name, signer := range logoutSigners(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			programs, ok := signer.(interface {
				SignProgramToken(ctx context.Context, claims map[string]any) (string, error)
			})
			require.True(t, ok)
			now := time.Now().Unix()
			token, err := programs.SignProgramToken(t.Context(), map[string]any{
				"iss": testIssuer, "sub": "alice", "aud": "https://tasks.example.com", "client_id": "editor",
				"act": map[string]string{"sub": "editor"}, "grant": "grant", "scope": "tasks:read", "kind": jwt.SubjectHuman,
				"iat": now, "exp": now + 60, "jti": "token",
			})
			require.NoError(t, err)
			claims, err := jwt.VerifyProgramToken(token, signer, testIssuer)
			require.NoError(t, err)
			assert.Equal(t, "https://tasks.example.com", claims.Audience)
			assert.Equal(t, "grant", claims.Grant)
			assert.Equal(t, now+60, claims.ExpiresAt)
			_, err = jwt.VerifyAccessToken(token, signer, "", "", false)
			require.Error(t, err, "it opens no session")
		})
	}
}
