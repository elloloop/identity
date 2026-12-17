package observability

import (
	"os"
	"strings"
	"testing"
)

func clearOTELEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		EnvSDKDisabled, EnvEndpoint, EnvTracesEndpoint, EnvMetricsEndpoint, EnvLogsEndpoint,
		EnvProtocol, EnvTracesProtocol, EnvMetricsProtocol, EnvLogsProtocol,
		EnvTracesExporter, EnvMetricsExporter, EnvLogsExporter,
		EnvTracesSampler, EnvTracesSamplerArg, EnvServiceName,
		"OTEL_RESOURCE_ATTRIBUTES", "OTEL_EXPORTER_OTLP_CERTIFICATE",
		"OTEL_EXPORTER_OTLP_INSECURE", "OTEL_EXPORTER_OTLP_LOGS_INSECURE",
		"OTEL_METRIC_EXPORT_INTERVAL", "OTEL_BLRP_SCHEDULE_DELAY", "OTEL_BSP_SCHEDULE_DELAY",
	} {
		t.Setenv(k, "")
		if err := os.Unsetenv(k); err != nil {
			t.Fatalf("unset %s: %v", k, err)
		}
	}
}

func TestLoadConfigValidation(t *testing.T) {
	t.Run("defaults disabled", func(t *testing.T) {
		clearOTELEnv(t)
		cfg, err := LoadConfig()
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		if cfg.TracesEnabled() || cfg.MetricsEnabled() || cfg.LogsEnabled() {
			t.Fatal("expected all OTLP signals disabled by default")
		}
		if cfg.ServiceName != ServiceName {
			t.Fatalf("ServiceName = %q, want %q", cfg.ServiceName, ServiceName)
		}
	})

	badCases := []struct {
		name string
		env  string
		val  string
	}{
		{"endpoint without scheme", EnvEndpoint, "collector.example.test:4318"},
		{"endpoint ftp scheme", EnvEndpoint, "ftp://collector.example.test:4318"},
		{"endpoint with query", EnvTracesEndpoint, "https://collector.example.test:4318?x=1"},
		{"metrics endpoint invalid", EnvMetricsEndpoint, "http://"},
		{"logs endpoint invalid", EnvLogsEndpoint, "https://user:pass@collector.example.test:4318"},
		{"bad shared protocol", EnvProtocol, "http/json"},
		{"bad traces protocol", EnvTracesProtocol, "tcp"},
		{"bad traces exporter", EnvTracesExporter, "jaeger"},
		{"bad metrics exporter", EnvMetricsExporter, "prometheus"},
		{"bad logs exporter", EnvLogsExporter, "stdout"},
		{"bad sampler", EnvTracesSampler, "invalid_sampler"},
		{"bad sampler ratio text", EnvTracesSamplerArg, "abc"},
		{"bad sampler ratio > 1", EnvTracesSamplerArg, "1.5"},
		{"bad sdk disabled", EnvSDKDisabled, "notabool"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			clearOTELEnv(t)
			t.Setenv(tc.env, tc.val)
			_, err := LoadConfig()
			if err == nil {
				t.Fatalf("expected error for %s=%q", tc.env, tc.val)
			}
			if !strings.Contains(err.Error(), tc.env) {
				t.Fatalf("error %q must name setting %s", err.Error(), tc.env)
			}
			if strings.Contains(err.Error(), "pass") {
				t.Fatalf("error %q leaked credential", err.Error())
			}
		})
	}
}
