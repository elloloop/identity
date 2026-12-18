package observability

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"

	"go.opentelemetry.io/otel"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/observability/otlplogtest"
)

func keepErrorHandler(t *testing.T) {
	t.Helper()
	prev := otel.GetErrorHandler()
	t.Cleanup(func() { otel.SetErrorHandler(prev) })
}

func newExportLogger(t *testing.T, url string, report *zap.Logger) (*LogExport, *zap.Logger) {
	t.Helper()
	clearOTELEnv(t)
	t.Setenv(EnvEndpoint, url)
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig(%q): %v", url, err)
	}
	keepErrorHandler(t)
	export, err := NewLogExport(context.Background(), cfg, report)
	if err != nil {
		t.Fatalf("NewLogExport: %v", err)
	}
	core, err := export.Core(zapcore.InfoLevel)
	if err != nil {
		t.Fatalf("Core: %v", err)
	}
	return export, zap.New(core)
}

func TestLogExport_TheStandardResourceVariablesOverrideAndAdd(t *testing.T) {
	collector := otlplogtest.New(t)
	clearOTELEnv(t)
	t.Setenv(EnvLogsEndpoint, collector.URL+"/v1/logs")
	t.Setenv(EnvServiceName, "identity-under-test")
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "deployment.environment=test")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	keepErrorHandler(t)
	export, err := NewLogExport(context.Background(), cfg, zap.NewNop())
	if err != nil {
		t.Fatalf("NewLogExport: %v", err)
	}
	core, err := export.Core(zapcore.InfoLevel)
	if err != nil {
		t.Fatalf("Core: %v", err)
	}
	logger := zap.New(core)
	logger.Debug("below_the_level")
	logger.Info("line")
	if err := export.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	got := collector.Records()
	if len(got) != 1 {
		t.Fatalf("records = %+v, want one", got)
	}
	if got[0].Resource["service.name"] != "identity-under-test" {
		t.Errorf("service.name = %q, want OTEL_SERVICE_NAME's value", got[0].Resource["service.name"])
	}
	if got[0].Resource["deployment.environment"] != "test" {
		t.Errorf("deployment.environment = %q, want OTEL_RESOURCE_ATTRIBUTES's value", got[0].Resource["deployment.environment"])
	}
}

func TestLogExport_PostsUnderTheEndpointsPath(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	export, logger := newExportLogger(t, srv.URL+"/otlp/", zap.NewNop())
	logger.Info("line")
	if err := export.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if gotPath != "/otlp/v1/logs" {
		t.Fatalf("posted to %q, want /otlp/v1/logs", gotPath)
	}

	clearOTELEnv(t)
	t.Setenv(EnvLogsEndpoint, srv.URL+"/custom/logs")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	keepErrorHandler(t)
	sigExport, err := NewLogExport(context.Background(), cfg, zap.NewNop())
	if err != nil {
		t.Fatalf("NewLogExport(signal): %v", err)
	}
	core, err := sigExport.Core(zapcore.InfoLevel)
	if err != nil {
		t.Fatalf("Core(signal): %v", err)
	}
	zap.New(core).Info("line")
	if err := sigExport.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown(signal): %v", err)
	}
	if gotPath != "/custom/logs" {
		t.Fatalf("signal endpoint posted to %q, want /custom/logs", gotPath)
	}
}

func TestEndpointDestination_IsSchemeAndHostOnly(t *testing.T) {
	if got := EndpointDestination("https://user:pw@collector.example.test:4318/otlp"); got != "https://collector.example.test:4318" {
		t.Fatalf("EndpointDestination() = %q, want scheme and host only", got)
	}
}

func closedEndpoint(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := l.Addr().String()
	if err := l.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return "http://" + addr
}

func TestLogExport_AnUnreachableCollectorNeverBlocksLogging(t *testing.T) {
	reportCore, reports := observer.New(zapcore.DebugLevel)
	export, logger := newExportLogger(t, closedEndpoint(t), zap.New(reportCore))

	const lines = 20000
	start := time.Now()
	for range lines {
		logger.Info("line_to_nowhere")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("logging %d lines took %v with the collector down, want it never to wait on the export", lines, elapsed)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = export.Shutdown(ctx)

	otel.Handle(errors.New("another failure"))
	if n := reports.FilterMessage("otel_export_failed").Len(); n != 1 {
		t.Fatalf("export failure reported %d times within a minute, want exactly once", n)
	}
}

func TestLogExport_ShutdownGivesUpOnAHungCollector(t *testing.T) {
	release := make(chan struct{})
	hung := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	t.Cleanup(hung.Close)
	t.Cleanup(func() { close(release) })

	export, logger := newExportLogger(t, hung.URL, zap.NewNop())
	logger.Info("never_delivered")

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := export.Shutdown(ctx); err == nil {
		t.Fatal("Shutdown against a hung collector returned nil, want the deadline error")
	}
	if elapsed := time.Since(start); elapsed > logExportShutdownBudget {
		t.Fatalf("Shutdown took %v, want it bounded by the caller's deadline", elapsed)
	}
}

func TestExportErrorReporter_ReportsAtMostOncePerInterval(t *testing.T) {
	core, logs := observer.New(zapcore.DebugLevel)
	r := &exportErrorReporter{logger: zap.New(core), now: time.Now}

	r.Handle(errors.New("first"))
	r.Handle(errors.New("second"))
	if n := logs.FilterMessage("otel_export_failed").Len(); n != 1 {
		t.Fatalf("reported %d times within one interval, want 1", n)
	}

	r.last.Store(time.Now().Add(-exportErrorInterval - time.Second).UnixNano())
	r.Handle(errors.New("third"))
	if n := logs.FilterMessage("otel_export_failed").Len(); n != 2 {
		t.Fatalf("reported %d times after the interval passed, want 2", n)
	}
}

// A line logged through LoggerFor reaches the collector linked to the span it
// was logged under, so a log backend can open the line's trace; a line logged
// without a request context carries no link.
func TestLogExport_LoggerForLinksTheRecordToItsSpan(t *testing.T) {
	collector := otlplogtest.New(t)
	export, logger := newExportLogger(t, collector.URL, zap.NewNop())
	tp := sdktrace.NewTracerProvider()
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
	ctx, span := tp.Tracer("test").Start(WithRequestID(context.Background(), "req-1"), "request")

	LoggerFor(ctx, logger).Info("in_request")
	logger.Info("at_boot")
	span.End()
	if err := export.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	byBody := map[string]otlplogtest.Record{}
	for _, r := range collector.Records() {
		byBody[r.Body] = r
	}
	in := byBody["in_request"]
	if in.TraceID != span.SpanContext().TraceID().String() || in.SpanID != span.SpanContext().SpanID().String() {
		t.Errorf("in-request record links to %s/%s, want the span's %s/%s",
			in.TraceID, in.SpanID, span.SpanContext().TraceID(), span.SpanContext().SpanID())
	}
	if _, ok := in.Attributes[contextLogField]; ok {
		t.Errorf("the context field must not be exported as an attribute; got %v", in.Attributes)
	}
	if boot := byBody["at_boot"]; boot.TraceID != "" {
		t.Errorf("boot record links to trace %s, want none", boot.TraceID)
	}
}
