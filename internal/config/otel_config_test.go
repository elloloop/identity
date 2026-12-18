package config

import (
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zapcore"
)

func TestLoadTraceTrustDefaultsAndOverrides(t *testing.T) {
	clearGatewayEnv(t)
	cfg := Load()
	if cfg.TraceTrustedNetworks != "" || cfg.TraceTrustAllCallers {
		t.Fatalf("trace trust defaults = %q / %v, want empty / false", cfg.TraceTrustedNetworks, cfg.TraceTrustAllCallers)
	}

	t.Setenv("GATEWAY_TRACE_TRUSTED_NETWORKS", "10.0.0.0/8,192.168.0.0/16")
	t.Setenv("GATEWAY_TRACE_TRUST_ALL_CALLERS", "true")
	cfg = Load()
	require.Equal(t, "10.0.0.0/8,192.168.0.0/16", cfg.TraceTrustedNetworks)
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

func TestLogLevel(t *testing.T) {
	clearGatewayEnv(t)
	level, err := Load().ParsedLogLevel()
	require.NoError(t, err)
	require.Equal(t, zapcore.InfoLevel, level)

	for _, name := range []string{"debug", "info", "warn", "error"} {
		t.Setenv("GATEWAY_LOG_LEVEL", name)
		level, err := Load().ParsedLogLevel()
		require.NoError(t, err)
		require.Equal(t, name, level.String())
	}
	for _, bad := range []string{"verbose", "fatal", "panic"} {
		t.Setenv("GATEWAY_LOG_LEVEL", bad)
		require.ErrorContains(t, Load().Validate(), "GATEWAY_LOG_LEVEL")
	}
}
