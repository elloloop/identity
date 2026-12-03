package jwt

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A verifier that answers or logs each refusal differently can tell why a
// token failed: an expired token, a foreign audience and a purpose ticket each
// match their sentinel and none of the others.
func TestVerifyAccessToken_RefusalsMatchTheirSentinel(t *testing.T) {
	t.Parallel()
	s := newMemSigner(t, "test-kid")
	const audience = "https://identity.example.com"
	sign := func(claims Claims, lifetime time.Duration) string {
		t.Helper()
		token, err := s.SignAccessToken(context.Background(), claims, lifetime)
		require.NoError(t, err)
		return token
	}
	foreign := Claims{Sub: "u", Audience: []string{"https://other.example.test"}}

	for name, c := range map[string]struct {
		token string
		want  error
	}{
		"expired":               {sign(Claims{Sub: "u"}, -time.Second), ErrTokenExpired},
		"foreign audience":      {sign(foreign, time.Hour), ErrTokenAudience},
		"missing audience":      {sign(Claims{Sub: "u"}, time.Hour), ErrTokenAudience},
		"single-purpose ticket": {sign(Claims{Sub: "u", Purpose: "dob_completion", Audience: []string{audience}}, time.Hour), ErrTokenPurpose},
		"not a token":           {"not-a-token", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := VerifyAccessToken(c.token, s, "", audience, true)
			require.Error(t, err)
			for _, sentinel := range []error{ErrTokenExpired, ErrTokenAudience, ErrTokenPurpose} {
				assert.Equal(t, errors.Is(c.want, sentinel), errors.Is(err, sentinel), "%v matched against %v", err, sentinel)
			}
		})
	}
}
