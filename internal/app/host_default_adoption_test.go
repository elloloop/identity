package app

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
)

// An operator who sets GATEWAY_IDV_REQUIRED is told at boot that it is only
// the host default now, so nobody relies on it to hold a new project to
// identity verification; one who does not set it is told nothing.
func TestWarnHostIDVRequirement(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  *config.Config
		want int
	}{
		{name: "required", cfg: &config.Config{IDVRequired: true}, want: 1},
		{name: "not required", cfg: &config.Config{}},
		{name: "no config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			core, logs := observer.New(zapcore.WarnLevel)
			warnHostIDVRequirement(tc.cfg, zap.New(core))
			entries := logs.FilterMessage("idv_required_is_a_host_default").All()
			if len(entries) != tc.want {
				t.Fatalf("idv_required_is_a_host_default logged %d times, want %d", len(entries), tc.want)
			}
			if tc.want == 0 {
				return
			}
			if got := entries[0].ContextMap()["setting"]; got != config.EnvIdvRequired {
				t.Fatalf("setting = %v, want %s", got, config.EnvIdvRequired)
			}
		})
	}
}

// GATEWAY_OAUTH_HUB_SHARING was replaced by each project's own source for each
// provider. With no control plane there are no projects to share with, so the
// setting never meant anything there and the server refuses it.
func TestAdoptHostDefaults_RefusesTheSettingWithoutAControlPlane(t *testing.T) {
	t.Parallel()
	deps := Deps{Config: &config.Config{OAuthHubSharing: true}}

	err := adoptHostDefaults(deps, outboundSenders{}, []string{"google"}, service.ReturnAllowlist{}, audit.NewLogger(nil, "test", nil), zap.NewNop())
	require.ErrorIs(t, err, service.ErrOAuthHubSharingWithoutProjects)

	deps.Config.OAuthHubSharing = false
	assert.NoError(t, adoptHostDefaults(deps, outboundSenders{}, []string{"google"}, service.ReturnAllowlist{}, audit.NewLogger(nil, "test", nil), zap.NewNop()),
		"a server without the setting boots")
}

// emptyProjects is a control plane with no projects: all the adoption reads.
type emptyProjects struct {
	service.ControlPlaneProjectStore
}

func (emptyProjects) ListProjects(context.Context, string, int) ([]*service.ProjectSummary, error) {
	return nil, nil
}

// upgradeSteps is an in-memory record of the upgrade steps run.
type upgradeSteps struct{ done map[string]int64 }

func (u *upgradeSteps) UpgradeStepDoneAt(_ context.Context, name string) (int64, bool, error) {
	at, ok := u.done[name]
	return at, ok, nil
}

func (u *upgradeSteps) MarkUpgradeStepDone(_ context.Context, name string, at int64) error {
	if _, ok := u.done[name]; !ok {
		u.done[name] = at
	}
	return nil
}

// A rolling upgrade has several replicas boot with the setting still present.
// The first runs the upgrade; every later one starts, ignores the setting and
// warns, instead of crash-looping until the operator removes it.
func TestAdoptHostDefaults_ASecondReplicaWithTheSettingStartsAndWarns(t *testing.T) {
	t.Parallel()
	steps := &upgradeSteps{done: map[string]int64{}}
	deps := Deps{
		Config:            &config.Config{OAuthHubSharing: true},
		ControlPlaneStore: emptyProjects{},
		UpgradeSteps:      steps,
	}
	boot := func() *observer.ObservedLogs {
		core, logs := observer.New(zap.WarnLevel)
		err := adoptHostDefaults(deps, outboundSenders{}, []string{"google"}, service.ReturnAllowlist{}, audit.NewLogger(nil, "test", nil), zap.New(core))
		require.NoError(t, err)
		return logs
	}

	assert.Zero(t, boot().FilterMessage("oauth_hub_sharing_ignored").Len(), "the first replica runs the upgrade and does not warn")
	assert.Contains(t, steps.done, "host_default_sources_oauth")
	assert.Equal(t, 1, boot().FilterMessage("oauth_hub_sharing_ignored").Len(), "a later replica warns that the setting is ignored")
}
