package jwttest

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

	t.Run("given", func(t *testing.T) {
		t.Parallel()
		made := time.Date(2040, time.March, 4, 5, 6, 7, 0, time.UTC)
		now := made
		s := NewSigner(t, "kid", Options{Now: func() time.Time { return now }})
		assert.Equal(t, made, s.Now())

		token, err := s.SignAccessToken(context.Background(), jwt.Claims{Sub: "user"}, time.Minute)
		require.NoError(t, err)
		claims, err := jwt.VerifyAccessToken(token, s, "", "", false)
		require.NoError(t, err)
		assert.Equal(t, made.Unix(), claims.IssuedAt)
		assert.Equal(t, made.Add(time.Minute).Unix(), claims.ExpiresAt)

		now = made.Add(time.Minute)
		_, err = jwt.VerifyAccessToken(token, s, "", "", false)
		require.ErrorIs(t, err, jwt.ErrTokenExpired)

		AssertLogoutProfile(t, s)
	})

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		for _, s := range []*Signer{NewSigner(t, "kid"), NewSigner(t, "kid", Options{})} {
			assert.WithinDuration(t, time.Now(), s.Now(), time.Minute)
		}
	})
}
