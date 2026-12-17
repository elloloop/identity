package observability

import (
	"context"
	"strings"
	"testing"

	"go.opentelemetry.io/otel"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	tracenoop "go.opentelemetry.io/otel/trace/noop"
	"go.uber.org/zap"
)

func TestSetup_Disabled_NoOp(t *testing.T) {
	clearOTELEnv(t)
	prevTP := otel.GetTracerProvider()
	prevMP := otel.GetMeterProvider()
	t.Cleanup(func() {
		otel.SetTracerProvider(prevTP)
		otel.SetMeterProvider(prevMP)
	})

	tel, err := Setup(context.Background(), zap.NewNop())
	if err != nil {
		t.Fatalf("Setup(disabled): %v", err)
	}
	if _, ok := tel.TracerProvider.(tracenoop.TracerProvider); !ok {
		t.Fatalf("expected no-op TracerProvider when disabled, got %T", tel.TracerProvider)
	}
	if _, ok := tel.MeterProvider.(metricnoop.MeterProvider); !ok {
		t.Fatalf("expected no-op MeterProvider when disabled, got %T", tel.MeterProvider)
	}
	if err := tel.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
}

func TestSetup_InvalidEnvFailsNamingSetting(t *testing.T) {
	clearOTELEnv(t)
	t.Setenv(EnvEndpoint, "collector.example.test:4318")

	_, err := Setup(context.Background(), zap.NewNop())
	if err == nil {
		t.Fatal("Setup(bad endpoint): want error, got nil")
	}
	if !strings.Contains(err.Error(), EnvEndpoint) {
		t.Fatalf("error %q does not name %s", err.Error(), EnvEndpoint)
	}
}

func TestSetup_EnabledHTTPHappyPath(t *testing.T) {
	clearOTELEnv(t)
	prevTP := otel.GetTracerProvider()
	prevMP := otel.GetMeterProvider()
	t.Cleanup(func() {
		otel.SetTracerProvider(prevTP)
		otel.SetMeterProvider(prevMP)
	})

	t.Setenv(EnvEndpoint, "https://collector.example.test:4318")
	t.Setenv(EnvProtocol, ProtocolHTTPProtobuf)
	t.Setenv(EnvTracesSampler, "traceidratio")
	t.Setenv(EnvTracesSamplerArg, "0.5")

	tel, err := Setup(context.Background(), zap.NewNop())
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	defer func() { _ = tel.Shutdown(context.Background()) }()
	if tel.sdkTracer == nil || tel.sdkMeter == nil {
		t.Fatalf("expected non-nil SDK providers when endpoint is set")
	}
}

func TestSetup_EnabledGRPCHappyPath(t *testing.T) {
	clearOTELEnv(t)
	prevTP := otel.GetTracerProvider()
	prevMP := otel.GetMeterProvider()
	t.Cleanup(func() {
		otel.SetTracerProvider(prevTP)
		otel.SetMeterProvider(prevMP)
	})

	t.Setenv(EnvEndpoint, "http://collector.example.test:4317")
	t.Setenv(EnvProtocol, ProtocolGRPC)
	t.Setenv(EnvTracesSampler, "always_on")

	tel, err := Setup(context.Background(), zap.NewNop())
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	defer func() { _ = tel.Shutdown(context.Background()) }()
	if tel.sdkTracer == nil || tel.sdkMeter == nil {
		t.Fatalf("expected non-nil SDK providers for gRPC")
	}
}
