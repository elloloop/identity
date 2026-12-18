package observability

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// TestLoggerFor_AttachesTraceID asserts the M8 correlation contract:
// when a span is recording in the context, LoggerFor returns a logger
// whose lines carry the active trace id.
func TestLoggerFor_AttachesTraceID(t *testing.T) {
	t.Parallel()

	// Stand up an isolated TracerProvider so the global noop default
	// doesn't leak into this assertion.
	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	defer func() { _ = tp.Shutdown(context.Background()) }()

	ctx, span := tp.Tracer("test").Start(context.Background(), "root")
	defer span.End()

	core, logs := observer.New(zapcore.InfoLevel)
	logger := zap.New(core)

	LoggerFor(ctx, logger).Info("hello")

	if logs.Len() != 1 {
		t.Fatalf("want 1 log line, got %d", logs.Len())
	}
	got := logs.All()[0].ContextMap()
	want := span.SpanContext().TraceID().String()
	if got[TraceIDLogField] != want {
		t.Errorf("trace_id = %v, want %v", got[TraceIDLogField], want)
	}
}

// TestLoggerFor_NoSpanReturnsBase asserts no junk trace_id fields are
// added when the context carries no active span. This keeps log
// lines free of all-zero trace ids when OTel is disabled.
func TestLoggerFor_NoSpanReturnsBase(t *testing.T) {
	t.Parallel()

	core, logs := observer.New(zapcore.InfoLevel)
	logger := zap.New(core)

	LoggerFor(context.Background(), logger).Info("hello")

	if logs.Len() != 1 {
		t.Fatalf("want 1 log line, got %d", logs.Len())
	}
	if _, ok := logs.All()[0].ContextMap()[TraceIDLogField]; ok {
		t.Errorf("trace_id should not be set for non-recording context")
	}
}

func TestTraceIDFromContext(t *testing.T) {
	t.Parallel()

	if got := TraceIDFromContext(context.Background()); got != "" {
		t.Errorf("empty context: trace_id = %q, want \"\"", got)
	}

	tp := sdktrace.NewTracerProvider()
	defer func() { _ = tp.Shutdown(context.Background()) }()
	ctx, span := tp.Tracer("t").Start(context.Background(), "n")
	defer span.End()
	if got := TraceIDFromContext(ctx); got != span.SpanContext().TraceID().String() {
		t.Errorf("trace_id = %q, want %q", got, span.SpanContext().TraceID().String())
	}
}

func TestLoggerFor_AttachesCorrelationIDs(t *testing.T) {
	t.Parallel()
	tp := sdktrace.NewTracerProvider()
	defer func() { _ = tp.Shutdown(context.Background()) }()
	ctx, span := tp.Tracer("test").Start(WithRequestID(context.Background(), "req-1"), "root")
	defer span.End()

	core, logs := observer.New(zapcore.InfoLevel)
	LoggerFor(ctx, zap.New(core)).Info("hello", zap.String("user_id", "u-1"))

	got := logs.All()[0].ContextMap()
	if got[TraceIDLogField] != span.SpanContext().TraceID().String() ||
		got[SpanIDLogField] != span.SpanContext().SpanID().String() ||
		got[RequestIDLogField] != "req-1" {
		t.Errorf("fields = %v, want the span's trace and span ids and the request id", got)
	}
	if got["user_id"] != "u-1" {
		t.Errorf("the line's own fields are kept; got %v", got)
	}
	if _, ok := got[contextLogField]; ok {
		t.Errorf("the context field must not be rendered; got %v", got)
	}
}

func TestLoggerFor_RequestIDWithoutSpan(t *testing.T) {
	t.Parallel()
	core, logs := observer.New(zapcore.InfoLevel)
	LoggerFor(WithRequestID(context.Background(), "req-1"), zap.New(core)).Info("hello")

	got := logs.All()[0].ContextMap()
	if got[RequestIDLogField] != "req-1" {
		t.Errorf("request_id = %v, want req-1", got[RequestIDLogField])
	}
	if _, ok := got[TraceIDLogField]; ok {
		t.Errorf("no span, so no trace_id; got %v", got)
	}
}

// Any encoder, an embedding host's JSON one included, writes nothing for the
// field that hands the context to the log export.
func TestLoggerFor_JSONLineCarriesNoContext(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	enc := zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig())
	logger := zap.New(zapcore.NewCore(enc, zapcore.AddSync(&buf), zapcore.InfoLevel))

	LoggerFor(WithRequestID(context.Background(), "req-1"), logger).Info("hello")

	line := buf.String()
	if strings.Contains(line, `"context"`) {
		t.Errorf("line %s renders the context field", line)
	}
	if !strings.Contains(line, `"request_id":"req-1"`) {
		t.Errorf("line %s lacks the request id", line)
	}
}

// A background job's pass is a trace of its own, even when started from a
// request's context, and every line it logs names the job.
func TestStartJob_OwnTraceAndJobField(t *testing.T) {
	tp := sdktrace.NewTracerProvider()
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	t.Cleanup(func() { otel.SetTracerProvider(prev) })
	parent, span := tp.Tracer("test").Start(context.Background(), "request")
	defer span.End()

	pass, end := StartJob(parent, "sweeper")
	defer end(nil)
	core, logs := observer.New(zapcore.InfoLevel)
	LoggerFor(pass, zap.New(core)).Info("swept")

	got := logs.All()[0].ContextMap()
	if got[JobLogField] != "sweeper" {
		t.Errorf("job = %v, want sweeper", got[JobLogField])
	}
	if got[TraceIDLogField] == span.SpanContext().TraceID().String() || got[TraceIDLogField] == nil {
		t.Errorf("pass trace = %v, want a new trace, not the request's %s", got[TraceIDLogField], span.SpanContext().TraceID())
	}
}
