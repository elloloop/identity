package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zaptest"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/service"
)

// retentionRepos hands each project a repository of its own, so what a sweep
// deletes in one project is told apart from what it deletes in another.
type retentionRepos struct {
	service.StubRepository
	byProject map[string]*projectRetentionRepo
}

func newRetentionRepos() *retentionRepos {
	return &retentionRepos{byProject: map[string]*projectRetentionRepo{}}
}

func (r *retentionRepos) WithProject(projectID string) service.Repository {
	if _, ok := r.byProject[projectID]; !ok {
		r.byProject[projectID] = &projectRetentionRepo{}
	}
	return r.byProject[projectID]
}

// projectRetentionRepo records the cutoffs one project's anonymous sweep ran
// with.
type projectRetentionRepo struct {
	service.StubRepository
	cutoffs []int64
}

func (r *projectRetentionRepo) DeleteStaleAnonymousUsers(_ context.Context, beforeMs int64, _ int) error {
	r.cutoffs = append(r.cutoffs, beforeMs)
	return nil
}

type listedProjects []string

func (l listedProjects) ListProjectIDs(context.Context) ([]string, error) { return l, nil }

// retentionScopes resolves each project to the retention it chose; a project
// not in it is gone or suspended, and one in failing cannot be read.
type retentionScopes struct {
	chosen  map[string]service.ProjectRetentionConfig
	failing map[string]error
}

func (s retentionScopes) ResolveByID(_ context.Context, id string) (*service.ResolvedProject, error) {
	if err := s.failing[id]; err != nil {
		return nil, err
	}
	chosen, ok := s.chosen[id]
	if !ok {
		return nil, nil
	}
	return &service.ResolvedProject{ID: id, StorageScopeID: id, Retention: chosen}, nil
}

func cutoffDaysAgo(now time.Time, days int) int64 {
	return now.Add(-time.Duration(days) * 24 * time.Hour).UnixMilli()
}

// The retention sweep honours each project's window: every project's
// anonymous users are reaped under the window that project chose within the
// host's range, and the host's where it chose none, never under another
// project's.
func TestAnonymousRetentionSweep_HonoursEachProjectsWindow(t *testing.T) {
	const hostDays = 30
	cfg := &config.Config{DefaultProjectID: "default", AnonymousRetentionDays: hostDays, AnonymousRetentionDaysMax: 365}
	now := time.UnixMilli(1_800_000_000_000)
	repos := newRetentionRepos()
	scopes := retentionScopes{chosen: map[string]service.ProjectRetentionConfig{
		"acme":    {AnonymousDays: 15},
		"globex":  {AnonymousDays: 200},
		"initech": {},
	}}
	// "suspended" is listed but the scopes do not resolve it.
	projects := listedProjects{"acme", "globex", "initech", "suspended"}

	sweep := newSweeper(repos, nil, 1, 500, 60, 0, 0, zaptest.NewLogger(t))
	sweep.now = func() time.Time { return now }
	sweep.anonymousProjects = func(ctx context.Context) ([]anonymousRetentionProject, error) {
		return anonymousRetentionProjects(ctx, repos, projects, scopes, cfg.DefaultProjectID, service.NewHostBounds(cfg))
	}
	sweep.runOnce(context.Background())

	want := map[string]int{"acme": 15, "globex": 200, "initech": hostDays, "suspended": hostDays}
	for project, days := range want {
		repo := repos.byProject[project]
		require.NotNil(t, repo, "%s was not swept", project)
		assert.Equal(t, []int64{cutoffDaysAgo(now, days)}, repo.cutoffs, "%s keeps anonymous users %d days", project, days)
	}
	assert.NotContains(t, repos.byProject, "default", "the default project is swept only where there is no control plane")
}

// With no control plane the default project alone is swept, under the host's
// window.
func TestAnonymousRetentionSweep_WithoutAControlPlaneSweepsTheDefaultProject(t *testing.T) {
	cfg := &config.Config{DefaultProjectID: "default", AnonymousRetentionDays: 30}
	repos := newRetentionRepos()
	got, err := anonymousRetentionProjects(context.Background(), repos, nil, nil, cfg.DefaultProjectID, service.NewHostBounds(cfg))
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "default", got[0].id)
	assert.Equal(t, 30, got[0].days)
}

// A host that keeps anonymous users forever (0) leaves a project that chose
// none out of the sweep, and still reaps one that chose a window.
func TestAnonymousRetentionSweep_AHostThatKeepsThemForeverStillLetsAProjectChoose(t *testing.T) {
	cfg := &config.Config{DefaultProjectID: "default", AnonymousRetentionDays: 0}
	now := time.UnixMilli(1_800_000_000_000)
	repos := newRetentionRepos()
	scopes := retentionScopes{chosen: map[string]service.ProjectRetentionConfig{
		"acme":   {AnonymousDays: 20},
		"globex": {},
	}}
	sweep := newSweeper(repos, nil, 1, 500, 60, 0, 0, zaptest.NewLogger(t))
	sweep.now = func() time.Time { return now }
	sweep.anonymousProjects = func(ctx context.Context) ([]anonymousRetentionProject, error) {
		return anonymousRetentionProjects(ctx, repos, listedProjects{"acme", "globex"}, scopes, cfg.DefaultProjectID, service.NewHostBounds(cfg))
	}
	sweep.runOnce(context.Background())

	assert.Equal(t, []int64{cutoffDaysAgo(now, 20)}, repos.byProject["acme"].cutoffs)
	assert.NotContains(t, repos.byProject, "globex", "no window anywhere: kept forever, so not even visited")
}

// A project whose config cannot be read is left out and reported; the other
// projects are still swept.
func TestAnonymousRetentionSweep_OneBrokenProjectDoesNotStopTheOthers(t *testing.T) {
	cfg := &config.Config{DefaultProjectID: "default", AnonymousRetentionDays: 30}
	repos := newRetentionRepos()
	scopes := retentionScopes{
		chosen:  map[string]service.ProjectRetentionConfig{"acme": {}},
		failing: map[string]error{"broken": errors.New("config unreadable")},
	}
	got, err := anonymousRetentionProjects(context.Background(), repos, listedProjects{"broken", "acme"}, scopes, cfg.DefaultProjectID, service.NewHostBounds(cfg))
	require.Error(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "acme", got[0].id)
}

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

// With no control plane and a host that keeps anonymous users forever there is
// nothing to sweep, and no project is even bound.
func TestAnonymousRetentionSweep_AWindowOfZeroListsNoProject(t *testing.T) {
	cfg := &config.Config{DefaultProjectID: "default"}
	repos := newRetentionRepos()
	got, err := anonymousRetentionProjects(context.Background(), repos, nil, nil, cfg.DefaultProjectID, service.NewHostBounds(cfg))
	require.NoError(t, err)
	assert.Empty(t, got)
	assert.Empty(t, repos.byProject)
}
