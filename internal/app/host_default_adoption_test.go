package app

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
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

// A host has a default for an integration only where its operator configured
// one: a server running on the compiled-in values has nothing to give a project.
func TestHostDefaultsOf_AreTheValuesTheOperatorConfigured(t *testing.T) {
	t.Parallel()
	untouched := &config.Config{
		PasskeyRPID:        config.DefaultPasskeyRPID,
		PasskeyOrigin:      config.DefaultPasskeyOrigin,
		AgeGateEnabled:     true,
		AgeGateChildMaxAge: config.DefaultAgeGateChildMaxAge,
		AgeGateAdultAge:    config.DefaultAgeGateAdultAge,
	}
	assert.Equal(t, service.HostDefaults{}, hostDefaultsOf(untouched, outboundSenders{}))

	for name, tc := range map[string]struct {
		mutate func(*config.Config)
		want   service.HostDefaults
	}{
		"allowed origins":       {func(c *config.Config) { c.AllowedOrigins = "https://app.example.com" }, service.HostDefaults{CORSOrigins: true}},
		"a relying party":       {func(c *config.Config) { c.PasskeyRPID = "example.com" }, service.HostDefaults{Passkeys: true}},
		"a date of birth rule":  {func(c *config.Config) { c.AgeGateRequireDOB = true }, service.HostDefaults{AgeRules: true}},
		"data minimization":     {func(c *config.Config) { c.MinorDataMinimization = true }, service.HostDefaults{AgeRules: true}},
		"tuned thresholds":      {func(c *config.Config) { c.AgeGateChildMaxAge = 15 }, service.HostDefaults{AgeBands: true}},
		"passwordless guardian": {func(c *config.Config) { c.GuardianStepUpAllowNoPassword = true }, service.HostDefaults{GuardianNoPasswordStepUp: true}},
		"identity verification": {func(c *config.Config) { c.IDVRequired = true }, service.HostDefaults{IDVRequired: true}},
	} {
		cfg := *untouched
		tc.mutate(&cfg)
		assert.Equal(t, tc.want, hostDefaultsOf(&cfg, outboundSenders{}), name)
	}
}
