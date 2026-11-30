package service

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
)

// A Config built in code that leaves the lockout unset still locks an account
// after the default number of failures, for the default time: a lockout of
// zero seconds would end the moment it began.
func TestLockout_UnsetSettingsAreTheDefaults(t *testing.T) {
	repo := newFakeRepo()
	now := time.Now()
	svc := newTestAuthServiceWithTime(t, repo, func() time.Time { return now })
	svc.cfg.LoginMaxFailedAttempts = 0
	svc.cfg.LoginLockoutSeconds = 0
	seedUser(repo, "unset-lock@example.com", hashPW(t, strongPW), "active")

	for i := 0; i < config.DefaultLoginMaxFailedAttempts-1; i++ {
		_, err := svc.PasswordLogin(context.Background(), "unset-lock@example.com", "Wrong-PW!9", "", "")
		require.ErrorIs(t, err, ErrUnauthenticated)
	}
	assert.Empty(t, lockedAt(repo, now), "one failure short of the default threshold leaves the account unlocked")

	_, err := svc.PasswordLogin(context.Background(), "unset-lock@example.com", "Wrong-PW!9", "", "")
	require.ErrorIs(t, err, ErrUnauthenticated)
	assert.Len(t, lockedAt(repo, now), 1, "the default threshold locks the account")
	assert.Len(t, lockedAt(repo, now.Add(config.DefaultLoginLockoutSeconds*time.Second-time.Second)), 1, "and holds it for the default lockout")
	assert.Empty(t, lockedAt(repo, now.Add(config.DefaultLoginLockoutSeconds*time.Second+time.Second)), "and no longer")
}

// lockedAt lists the accounts whose lockout is in force at when.
func lockedAt(repo *fakeRepo, when time.Time) []string {
	repo.mu.Lock()
	defer repo.mu.Unlock()
	var out []string
	for _, u := range repo.users {
		if u.LockedUntil > when.UnixMilli() {
			out = append(out, u.Email)
		}
	}
	return out
}

// A non-human identity's session is idle-limited by the refresh-token
// lifetime where no tenant policy sets a timeout; with that lifetime unset it
// is the default one, never zero, which a store reads as no idle limit.
func TestNonHumanIdentitySessionLimits_UnsetRefreshLifetimeIsTheDefault(t *testing.T) {
	for _, seconds := range []int{0, -1} {
		svc := newTestAuthService(t, newFakeRepo())
		svc.cfg.RefreshExpirySeconds = seconds

		limits, err := svc.nonHumanIdentitySessionLimits(context.Background(), "")
		require.NoError(t, err, "refresh lifetime %d", seconds)
		assert.Equal(t, time.Duration(config.DefaultRefreshExpirySeconds)*time.Second, limits.Idle, "refresh lifetime %d", seconds)
		assert.Zero(t, limits.Absolute)
	}
}

// A refresh token minted under a Config that leaves the lifetime unset lives
// the default 7 days, not none: it would be expired as it was issued.
func TestPasswordLogin_UnsetRefreshLifetimeIsTheDefault(t *testing.T) {
	repo := newFakeRepo()
	now := time.Now()
	svc := newTestAuthServiceWithTime(t, repo, func() time.Time { return now })
	svc.cfg.RefreshExpirySeconds = 0
	seedUser(repo, "unset-refresh@example.com", hashPW(t, strongPW), "active")

	_, err := svc.PasswordLogin(context.Background(), "unset-refresh@example.com", strongPW, "", "")
	require.NoError(t, err)

	repo.mu.Lock()
	defer repo.mu.Unlock()
	require.Len(t, repo.refreshTokens, 1)
	for _, token := range repo.refreshTokens {
		assert.Equal(t, now.Add(config.DefaultRefreshExpirySeconds*time.Second).UnixMilli(), token.ExpiresAt)
	}
}
