package app

import (
	"context"
	"errors"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	identityconnect "github.com/elloloop/identity/internal/connect"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// todayFrom is a call from a network in a project whose own number of probes is own.
func todayFrom(ctx context.Context, network string, own int) context.Context {
	ctx = service.WithProjectScope(ctx, &service.ProjectScope{
		ProjectID: "acme", RateLimits: service.ProjectRateLimitsConfig{UsernameTakenPerIP: own},
	})
	ctx = identity.WithProject(ctx, identity.Project{ID: "acme"})
	return identity.WithCaller(ctx, identity.Caller{Network: network})
}

func TestProbe(t *testing.T) {
	t.Parallel()
	const network, another = "192.0.2.0/24", "198.51.100.0/24"

	// left takes all the probes there are, and says how many there were.
	left := func(ctx context.Context, t *testing.T, asks today) int {
		t.Helper()
		for taken := range 100 {
			release, err := asks.Probe(ctx)
			if err != nil {
				peopleRefused(t, err, connect.CodeResourceExhausted, refusal.RateLimited)
				assert.Nil(t, release)
				return taken
			}
			require.NotNil(t, release)
		}
		return -1
	}
	server := func(most int) (today, *int64) {
		counts, nowMs := servedWindows()
		return today{h: &host{cfg: &config.Config{RateLimitUsernameTakenPerIP: most}, windows: counts}}, nowMs
	}

	for _, tc := range []struct {
		name      string
		host, own int
		want      int
	}{
		{"the project has no number of its own", 3, 0, 3},
		{"the project's is stricter", 5, 2, 2},
		{"the project's is looser", 3, 9, 3},
		{"the project's is the same", 3, 3, 3},
		{"the host has none", 0, 2, 2},
		{"nobody has one", 0, 0, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			asks, _ := server(tc.host)
			assert.Equal(t, tc.want, left(todayFrom(t.Context(), network, tc.own), t, asks))
		})
	}

	t.Run("a call whose project has no scope", func(t *testing.T) {
		t.Parallel()
		asks, _ := server(2)
		assert.Equal(t, 2, left(t.Context(), t, asks))
	})

	t.Run("they come back with time", func(t *testing.T) {
		t.Parallel()
		asks, nowMs := server(2)
		ctx := todayFrom(t.Context(), network, 0)
		assert.Equal(t, 2, left(ctx, t, asks))
		*nowMs += 2 * asks.h.cfg.RateLimitWindow().Milliseconds()
		assert.Equal(t, 2, left(ctx, t, asks))
	})

	t.Run("given back", func(t *testing.T) {
		t.Parallel()
		asks, _ := server(2)
		ctx := todayFrom(t.Context(), network, 0)
		for range 10 {
			release, err := asks.Probe(ctx)
			require.NoError(t, err)
			release()
		}
		assert.Equal(t, 2, left(ctx, t, asks))
	})

	t.Run("given back twice counts once", func(t *testing.T) {
		t.Parallel()
		asks, _ := server(2)
		ctx := todayFrom(t.Context(), network, 0)
		_, err := asks.Probe(ctx)
		require.NoError(t, err)
		release, err := asks.Probe(ctx)
		require.NoError(t, err)
		release()
		release()
		assert.Equal(t, 1, left(ctx, t, asks), "the first one was told and stays taken")
	})

	t.Run("two networks", func(t *testing.T) {
		t.Parallel()
		asks, _ := server(2)
		assert.Equal(t, 2, left(todayFrom(t.Context(), network, 0), t, asks))
		assert.Equal(t, 2, left(todayFrom(t.Context(), another, 0), t, asks))
	})

	t.Run("two projects", func(t *testing.T) {
		t.Parallel()
		asks, _ := server(2)
		ctx := todayFrom(t.Context(), network, 0)
		assert.Equal(t, 2, left(ctx, t, asks))
		assert.Equal(t, 2, left(identity.WithProject(ctx, identity.Project{ID: "beta"}), t, asks))
	})

	t.Run("calls of no known network share one count", func(t *testing.T) {
		t.Parallel()
		asks, _ := server(2)
		_, err := asks.Probe(todayFrom(t.Context(), "", 0))
		require.NoError(t, err)
		assert.Equal(t, 1, left(todayFrom(t.Context(), "", 0), t, asks))
		assert.Equal(t, 2, left(todayFrom(t.Context(), network, 0), t, asks))
	})
}

// TestAssured has an app ask for a code in a project that takes sign-ins from genuine apps only.
func TestAssured(t *testing.T) {
	t.Parallel()
	server := func(asks bool) today {
		cfg := newTestConfig()
		cfg.AssuranceEnabled, cfg.AssuranceEnforceEmailLoginCode = true, asks
		auth := service.NewAuthServiceWithOAuth(struct{ service.Repository }{}, cfg, jwttest.NewSigner(t, "assured"),
			audit.NewLogger(nil, "acme", zap.NewNop()), nil, zap.NewNop(), nil)
		return today{h: &host{cfg: cfg, kept: kept{auth: auth}}}
	}
	ctx := todayFrom(t.Context(), "192.0.2.0/24", 0)
	asked := string(service.AssuranceEndpointEmailLoginCode)

	require.NoError(t, server(false).Assured(ctx, asked, ""), "a project that does not ask for it")
	peopleRefused(t, server(true).Assured(ctx, asked, ""), connect.CodePermissionDenied, refusal.ProofNotAssured)
}

func TestSends(t *testing.T) {
	t.Parallel()
	const network, another = "192.0.2.0/24", "198.51.100.0/24"
	from := func(network string, own int) context.Context {
		ctx := service.WithProjectScope(t.Context(), &service.ProjectScope{
			ProjectID: "acme", RateLimits: service.ProjectRateLimitsConfig{PasswordlessPerIP: own},
		})
		ctx = identity.WithProject(ctx, identity.Project{ID: "acme"})
		return identity.WithCaller(ctx, identity.Caller{Network: network})
	}
	server := func(most int) (today, *int64) {
		counts, nowMs := servedWindows()
		return today{h: &host{cfg: &config.Config{RateLimitPasswordlessPerIP: most}, windows: counts}}, nowMs
	}
	spent := func(t *testing.T, err error) {
		t.Helper()
		var no *identity.Refusal
		require.ErrorAs(t, err, &no)
		assert.Equal(t, connect.CodeResourceExhausted, no.Code)
		assert.Equal(t, refusal.RateLimited, no.Reason)
		assert.NotNil(t, no.Detail, "it says when to ask again")
	}

	t.Run("as many as the host says, for each network", func(t *testing.T) {
		t.Parallel()
		asks, nowMs := server(2)
		require.NoError(t, asks.Sends(from(network, 0)))
		require.NoError(t, asks.Sends(from(network, 0)))
		spent(t, asks.Sends(from(network, 0)))
		require.NoError(t, asks.Sends(from(another, 0)))
		*nowMs += asks.h.cfg.RateLimitWindow().Milliseconds()
		require.NoError(t, asks.Sends(from(network, 0)), "the next window has its own")
	})

	t.Run("fewer where the project says so", func(t *testing.T) {
		t.Parallel()
		asks, _ := server(2)
		require.NoError(t, asks.Sends(from(network, 1)))
		spent(t, asks.Sends(from(network, 1)))
	})

	t.Run("a count apart from the one of usernames", func(t *testing.T) {
		t.Parallel()
		asks, _ := server(1)
		asks.h.cfg.RateLimitUsernameTakenPerIP = 1
		require.NoError(t, asks.Sends(from(network, 0)))
		_, err := asks.Probe(from(network, 0))
		require.NoError(t, err)
	})
}

func TestTodayCodeTries(t *testing.T) {
	t.Parallel()
	cfg := newTestConfig()
	asks := today{h: &host{own: identityconnect.NewProjectSettings(nil, cfg, nil, nil)}}

	ctx := service.WithProjectScope(t.Context(), &service.ProjectScope{ProjectID: "acme"})
	want, err := asks.h.own.Limits(ctx)
	require.NoError(t, err)
	require.Positive(t, want.CodeTries)
	tries, err := asks.CodeTries(ctx)
	require.NoError(t, err)
	assert.Equal(t, want.CodeTries, tries)

	_, err = asks.CodeTries(t.Context())
	require.Error(t, err, "a call of no project has no number")
}

func TestTodayReturns(t *testing.T) {
	t.Parallel()
	const own = "https://app.acme.example/signed-in"
	auth := wiringAuth(t, struct{ service.Repository }{})
	asks := today{h: &host{own: identityconnect.NewProjectSettings(nil, newTestConfig(), auth, nil)}}
	allowed, err := service.ParseProjectReturnAllowlist([]string{own})
	require.NoError(t, err)
	ctx := service.WithProjectScope(t.Context(), &service.ProjectScope{
		ProjectID:  "acme",
		ReturnURLs: service.ProjectReturnURLs{Source: service.IntegrationSourceProject, Allowed: allowed},
	})

	t.Run("one of the project's", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, asks.Returns(ctx, own))
	})

	for name, address := range map[string]string{
		"another":                "https://app.beta.example/signed-in",
		"one that looks like it": "https://app.acme.example.beta.example/signed-in",
		"one with a name in it":  "https://app.acme.example@app.beta.example/signed-in",
		"none":                   "",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var refused *identity.Refusal
			require.ErrorAs(t, asks.Returns(ctx, address), &refused)
			assert.Equal(t, connect.CodeInvalidArgument, refused.Code)
			assert.Equal(t, refusal.ReturnNotAllowed, refused.Reason)
		})
	}

	t.Run("the list cannot be read", func(t *testing.T) {
		t.Parallel()
		away := wiringAuth(t, struct{ service.Repository }{})
		away.WithActiveProjects(fakeActiveProjects{err: errors.New("the table is away")})
		unread := today{h: &host{own: identityconnect.NewProjectSettings(nil, newTestConfig(), away, nil)}}
		err := unread.Returns(ctx, own)
		require.ErrorIs(t, err, service.ErrUnavailable)
		var refused *identity.Refusal
		assert.NotErrorAs(t, err, &refused)
	})
}
