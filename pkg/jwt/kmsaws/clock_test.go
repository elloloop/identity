package kmsaws

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/jwt"
)

func TestSignerKeepsItsClock(t *testing.T) {
	t.Parallel()
	api := newFakeKMS()
	api.addKey(t, "arn:key")
	ahead := time.Date(2040, time.March, 4, 5, 6, 7, 0, time.UTC)

	t.Run("given", func(t *testing.T) {
		t.Parallel()
		s, err := New(context.Background(), Config{
			API:  api,
			Keys: []KeyRef{{KID: "kid", KeyARN: "arn:key", NotBefore: ahead.Add(-time.Hour), ExpiresAt: ahead.Add(time.Hour)}},
			Now:  func() time.Time { return ahead },
		})
		require.NoError(t, err, "the key is in force on the clock that is given")
		assert.Equal(t, ahead, s.Now())

		token, err := s.SignAccessToken(context.Background(), jwt.Claims{Sub: "user"}, time.Minute)
		require.NoError(t, err)
		claims, err := jwt.VerifyAccessToken(token, s, "", "", false)
		require.NoError(t, err)
		assert.Equal(t, ahead.Unix(), claims.IssuedAt)
	})

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		s, err := New(context.Background(), Config{
			API:  api,
			Keys: []KeyRef{{KID: "kid", KeyARN: "arn:key", NotBefore: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(time.Hour)}},
		})
		require.NoError(t, err)
		assert.WithinDuration(t, time.Now(), s.Now(), time.Minute)
	})
}
