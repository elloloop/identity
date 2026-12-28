package app

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/service"
)

// Every limit tag that names a surface is built with the host's value for that
// surface as its ceiling, so a project tightening the surface tightens exactly
// what the operator's setting governs.
func TestRateLimitSurfaces_EveryTaggedLimitIsBuiltWithItsSurfacesCeiling(t *testing.T) {
	cfg := &config.Config{
		RateLimitWindowSeconds:      60,
		RateLimitLoginPerIP:         11,
		RateLimitSignupPerIP:        12,
		RateLimitResetPerIP:         13,
		RateLimitVerifyPerIP:        14,
		RateLimitPasswordlessPerIP:  15,
		RateLimitPhonePerIP:         16,
		RateLimitAssurancePerIP:     17,
		RateLimitIDVPerIP:           18,
		RateLimitInvitationPerIP:    19,
		RateLimitUsernameTakenPerIP: 20,
		ManagedAccountsEnabled:      true,
	}
	bounds := service.NewHostBounds(cfg)
	seen := map[string]bool{}
	surfaced := 0
	for _, limit := range buildRateLimits(cfg) {
		seen[limit.Tag] = true
		if limit.Surface == "" {
			assert.NotContains(t, rateLimitSurfaces, limit.Tag, "%s names a surface in the table but was not given it", limit.Tag)
			continue
		}
		surfaced++
		limiter, ok := limit.Limiter.(*middleware.FixedWindowLimiter)
		require.True(t, ok, "%s: limiter type", limit.Tag)
		assert.Equal(t, bounds.RateLimitPerIP(limit.Surface).Max, limiter.Limit(),
			"%s is the %s surface: its limiter must be built with that surface's host limit", limit.Tag, limit.Surface)
	}
	assert.NotZero(t, surfaced)
	for tag := range rateLimitSurfaces {
		assert.True(t, seen[tag], "%s names a surface but no limit has that tag", tag)
	}
}

// Every limit that is on is also held host-wide, at the configured multiple of
// its per-project quota, and limits that share a budget share the host-wide
// one: splitting an address's requests over projects or over the RPCs of one
// surface multiplies nothing.
func TestRateLimits_EveryLimitThatIsOnIsAlsoHeldHostWide(t *testing.T) {
	const factor = 3
	cfg := &config.Config{RateLimitWindowSeconds: 60, RateLimitHostWideFactor: factor, RateLimitLoginPerIP: 5, RateLimitSignupPerIP: 7}
	byLimiter := map[middleware.RateLimiter]middleware.RateLimiter{}
	on := 0
	for _, limit := range buildRateLimits(cfg) {
		fixed, ok := limit.Limiter.(*middleware.FixedWindowLimiter)
		require.True(t, ok, limit.Tag)
		if fixed.Limit() <= 0 {
			assert.Nil(t, limit.HostWide, "%s is off and has no host-wide ceiling", limit.Tag)
			continue
		}
		on++
		wide, ok := limit.HostWide.(*middleware.FixedWindowLimiter)
		require.True(t, ok, "%s is on and must be held host-wide", limit.Tag)
		assert.Equal(t, fixed.Limit()*factor, wide.Limit(), limit.Tag)
		assert.Equal(t, fixed.Window(), wide.Window(), limit.Tag)
		if shared, seen := byLimiter[limit.Limiter]; seen {
			assert.Same(t, shared, limit.HostWide, "%s shares its budget, so it shares the host-wide one", limit.Tag)
		}
		byLimiter[limit.Limiter] = limit.HostWide
	}
	assert.NotZero(t, on)
}

func TestHostWideRateLimit_DefaultsAndOff(t *testing.T) {
	assert.Equal(t, 5*config.DefaultRateLimitHostWideFactor, (&config.Config{}).HostWideRateLimit(5))
	assert.Equal(t, 15, (&config.Config{RateLimitHostWideFactor: 3}).HostWideRateLimit(5))
	assert.Zero(t, (&config.Config{}).HostWideRateLimit(0), "a limit that is off has no ceiling")
}
