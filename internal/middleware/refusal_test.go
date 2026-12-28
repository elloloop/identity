package middleware

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	jwtpkg "github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

const refusalAudience = "https://identity.example.test"

// onlyRefusal returns the one refusal line logs holds, failing if there is not
// exactly one, with the fields it carries.
func onlyRefusal(t *testing.T, logs *observer.ObservedLogs, msg string) map[string]any {
	t.Helper()
	entries := logs.FilterMessage(msg).All()
	require.Len(t, entries, 1, "refusal lines: %v", logs.All())
	assert.Equal(t, zap.WarnLevel, entries[0].Level)
	return entries[0].ContextMap()
}

func signRefusalToken(t *testing.T, s *jwttest.Signer, claims jwtpkg.Claims, lifetime time.Duration) string {
	t.Helper()
	token, err := s.SignAccessToken(context.Background(), claims, lifetime)
	require.NoError(t, err)
	return token
}
