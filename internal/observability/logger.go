package observability

import (
	"context"

	"go.opentelemetry.io/otel/trace"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// TraceIDLogField is the field name a line's trace id is logged under.
// Deployers searching their log backend for a specific trace pivot on this
// key regardless of the backend's structured-log conventions.
const TraceIDLogField = "trace_id"

// contextLogField is the key of the field that hands a line's context to the
// OTLP log bridge, which reads any field holding a context.Context and sets
// the exported record's trace and span from it. Its type is SkipType, so every
// encoder, an embedding host's included, writes nothing for it.
const contextLogField = "context"

// LoggerFor is the logger for a line logged while serving ctx: base with the
// request's trace and span ids and its request id, or a background job's
// name, each left out when ctx has none, and with ctx handed to the OTLP log export so the exported record
// links to its span. Every log call that has a request's context goes through
// it. The project and user a line concerns stay the line's own fields: their
// meaning differs from line to line (a refused token's claimed user is not a
// verified caller), and the request id joins any line to the rest of its
// request.
func LoggerFor(ctx context.Context, base *zap.Logger) *zap.Logger {
	if base == nil {
		return zap.NewNop()
	}
	fields := make([]zap.Field, 0, 5)
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		fields = append(fields,
			zap.String(TraceIDLogField, sc.TraceID().String()),
			zap.String(SpanIDLogField, sc.SpanID().String()))
	}
	if id := RequestIDFromContext(ctx); id != "" {
		fields = append(fields, zap.String(RequestIDLogField, id))
	}
	if job := jobFrom(ctx); job != "" {
		fields = append(fields, zap.String(JobLogField, job))
	}
	if len(fields) == 0 {
		return base
	}
	fields = append(fields, zap.Field{Key: contextLogField, Type: zapcore.SkipType, Interface: ctx})
	return base.With(fields...)
}

// TraceIDFromContext returns the active trace id from ctx as a hex
// string, or "" if the context carries no valid span. Callers
// embedding the id into non-zap structures (audit details, response
// headers) use this to avoid pulling in the otel/trace package
// directly.
func TraceIDFromContext(ctx context.Context) string {
	sc := trace.SpanContextFromContext(ctx)
	if !sc.IsValid() || !sc.HasTraceID() {
		return ""
	}
	return sc.TraceID().String()
}
