package app

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/middleware"
)

func TestFinishRateLimits(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{}
	one := middleware.NewFixedWindowLimiter(time.Minute, 5, 0)
	other := middleware.NewFixedWindowLimiter(time.Minute, 7, 0)
	off := middleware.NewFixedWindowLimiter(time.Minute, 0, 0)

	var tag string
	for name := range rateLimitSurfaces {
		tag = name
		break
	}
	require.NotEmpty(t, tag)
	got := finishRateLimits(cfg, []middleware.PathLimit{
		{PathPrefix: "/one", Tag: tag, Limiter: one},
		{PathPrefix: "/the-same", Tag: tag, Limiter: one},
		{PathPrefix: "/other", Tag: "a tag nobody listed", Limiter: other},
		{PathPrefix: "/off", Tag: tag, Limiter: off},
	})

	assert.Equal(t, rateLimitSurfaces[tag], got[0].Surface)
	assert.Empty(t, got[2].Surface, "a tag nobody listed is the operator's own")
	require.NotNil(t, got[0].HostWide)
	assert.Same(t, got[0].HostWide, got[1].HostWide, "one budget for two paths stays one")
	assert.NotSame(t, got[0].HostWide, got[2].HostWide)
	assert.Nil(t, got[3].HostWide, "a limit that is off has no host-wide one")
}
