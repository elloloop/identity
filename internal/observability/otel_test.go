package observability

import (
	"context"
	"strings"
	"testing"

	"go.opentelemetry.io/otel"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"
)

// With export off, traces cost no export, yet every span still has a trace id
// for logs and responses to carry.
func TestSetup_Disabled_TraceIDsWithoutRecording(t *testing.T) {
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
	_, span := tel.TracerProvider.Tracer("test").Start(context.Background(), "request")
	if !span.SpanContext().IsValid() {
		t.Fatal("span has no valid trace id with export off")
	}
	if span.IsRecording() {
		t.Fatal("span records with export off")
	}
	span.End()
	if otel.GetTracerProvider() != tel.TracerProvider {
		t.Fatal("the id-only tracer provider is not the global one")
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
