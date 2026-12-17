package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLoadTraceTrustDefaultsAndOverrides(t *testing.T) {
	clearGatewayEnv(t)
	cfg := Load()
	if cfg.TraceTrustedCallers != "" || len(cfg.TraceTrustedCallerList()) != 0 || cfg.TraceTrustAllCallers {
		t.Fatalf("trace trust defaults = %q / %v, want empty / false", cfg.TraceTrustedCallers, cfg.TraceTrustAllCallers)
	}

	t.Setenv("GATEWAY_TRACE_TRUSTED_CALLERS", " edge-proxy , worker-svc ")
	t.Setenv("GATEWAY_TRACE_TRUST_ALL_CALLERS", "true")
	cfg = Load()
	require.Equal(t, []string{"edge-proxy", "worker-svc"}, cfg.TraceTrustedCallerList())
	require.True(t, cfg.TraceTrustAllCallers)
}

func TestRemovedOTelSettingsFailBoot(t *testing.T) {
	for _, name := range []string{
		"GATEWAY_OTEL_ENABLED",
		"GATEWAY_OTEL_EXPORTER_ENDPOINT",
		"GATEWAY_OTEL_EXPORTER_PROTOCOL",
		"GATEWAY_OTEL_SAMPLE_RATIO",
		"GATEWAY_OTEL_DEPLOYMENT_ENV",
		"GATEWAY_OTEL_SERVICE_VERSION",
		"GATEWAY_OTEL_LOGS_ENABLED",
		"GATEWAY_OTEL_LOGS_ENDPOINT",
	} {
		t.Run(name, func(t *testing.T) {
			clearGatewayEnv(t)
			t.Setenv(name, "true")
			err := Load().Validate()
			require.ErrorContains(t, err, name+" (removed in "+releaseV7)
			require.ErrorContains(t, err, "OTEL_")
			require.ErrorContains(t, err, "docs/UPGRADE.md")
		})
	}
}
