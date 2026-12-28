package file

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/jwt"
)

// A signer on a clock of its own makes keys that are in force on it, and signs
// tokens that are good on it, however far it is from the machine's.
func TestSignerKeepsItsClock(t *testing.T) {
	t.Parallel()
	now := time.Date(2040, time.March, 4, 5, 6, 7, 0, time.UTC)
	given := Options{Now: func() time.Time { return now }}
	path := filepath.Join(t.TempDir(), "keys.json")
	written, err := GenerateAndWrite(path, "kid", time.Hour, given)
	require.NoError(t, err)
	read, err := New(path, given)
	require.NoError(t, err)
	inMemory, err := GenerateInMemory("kid", time.Hour, given)
	require.NoError(t, err)

	for name, s := range map[string]*Signer{"written": written, "read": read, "in memory": inMemory} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, now, s.Now())
			for _, key := range s.Keys() {
				assert.True(t, key.IsActive(now), "a key is in force on the clock it was made by")
				assert.False(t, key.IsActive(now.Add(2*time.Hour)))
			}
			token, err := s.SignAccessToken(context.Background(), jwt.Claims{Sub: "user"}, time.Minute)
			require.NoError(t, err)
			claims, err := jwt.VerifyAccessToken(token, s, "", "", false)
			require.NoError(t, err)
			assert.Equal(t, now.Unix(), claims.IssuedAt)
		})
	}

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		s, err := GenerateInMemory("kid", time.Hour, Options{})
		require.NoError(t, err)
		assert.WithinDuration(t, time.Now(), s.Now(), time.Minute)
		assert.Equal(t, time.UTC, s.Now().Location())
	})
}
