package app

import (
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/config"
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
