package observability

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	colmetrics "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"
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

	tel, err := Setup(context.Background(), zap.NewNop(), nil)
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

	_, err := Setup(context.Background(), zap.NewNop(), nil)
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

	tel, err := Setup(context.Background(), zap.NewNop(), nil)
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

	tel, err := Setup(context.Background(), zap.NewNop(), nil)
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	defer func() { _ = tel.Shutdown(context.Background()) }()
	if tel.sdkTracer == nil || tel.sdkMeter == nil {
		t.Fatalf("expected non-nil SDK providers for gRPC")
	}
}

// The metric export pushes every series of the Prometheus registry it is
// given, so a collector receives what /metrics serves.
func TestSetup_MetricExportPushesThePrometheusSeries(t *testing.T) {
	var mu sync.Mutex
	var names []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		req := &colmetrics.ExportMetricsServiceRequest{}
		if r.URL.Path != "/v1/metrics" || proto.Unmarshal(body, req) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		for _, rm := range req.GetResourceMetrics() {
			for _, sm := range rm.GetScopeMetrics() {
				for _, m := range sm.GetMetrics() {
					names = append(names, m.GetName())
				}
			}
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	clearOTELEnv(t)
	t.Setenv(EnvEndpoint, srv.URL)
	t.Setenv(EnvTracesExporter, "none")
	t.Setenv(EnvLogsExporter, "none")
	prevTP, prevMP := otel.GetTracerProvider(), otel.GetMeterProvider()
	t.Cleanup(func() {
		otel.SetTracerProvider(prevTP)
		otel.SetMeterProvider(prevMP)
	})
	reg := prometheus.NewRegistry()
	counter := prometheus.NewCounter(prometheus.CounterOpts{Name: "acme_widgets_total", Help: "Widgets."})
	reg.MustRegister(counter)
	counter.Inc()

	tel, err := Setup(context.Background(), zap.NewNop(), reg)
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if err := tel.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if !slices.Contains(names, "acme_widgets_total") {
		t.Fatalf("pushed metrics %v, want acme_widgets_total", names)
	}
}

func TestModuleVersion(t *testing.T) {
	for name, tc := range map[string]struct {
		info debug.BuildInfo
		want string
	}{
		"identity built as the main module": {info: debug.BuildInfo{Main: debug.Module{Path: modulePath, Version: "v7.0.0"}}, want: "v7.0.0"},
		"identity built from a checkout":    {info: debug.BuildInfo{Main: debug.Module{Path: modulePath, Version: "(devel)"}}},
		"identity embedded by a host": {info: debug.BuildInfo{
			Main: debug.Module{Path: "example.com/host", Version: "v1.2.3"},
			Deps: []*debug.Module{{Path: "example.com/other", Version: "v0.1.0"}, {Path: modulePath, Version: "v7.0.1"}},
		}, want: "v7.0.1"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := moduleVersion(&tc.info); got != tc.want {
				t.Errorf("moduleVersion = %q, want %q", got, tc.want)
			}
		})
	}
}

// A stamped build names its release on every resource.
func TestBuildResource_CarriesTheStampedRelease(t *testing.T) {
	clearOTELEnv(t)
	prev := buildVersion
	buildVersion = "v9.9.9"
	t.Cleanup(func() { buildVersion = prev })

	res, err := BuildResource(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	got, ok := res.Set().Value("service.version")
	if !ok || got.AsString() != "v9.9.9" {
		t.Errorf("service.version = %v, want v9.9.9", got.AsString())
	}
}
