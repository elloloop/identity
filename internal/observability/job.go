package observability

import (
	"context"

	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// JobLogField is the field a line logged by a background job's pass names
// the job under.
const JobLogField = "job"

type jobKey struct{}

// StartJob opens one pass of the background job name: a trace of its own,
// whatever ctx carries, and name on every line logged through LoggerFor under
// the returned context. The returned end records err, when non-nil, on the
// pass's span and ends it.
func StartJob(ctx context.Context, name string) (context.Context, func(err error)) {
	ctx = context.WithValue(ctx, jobKey{}, name)
	ctx, span := Tracer().Start(ctx, "job "+name, trace.WithNewRoot(), trace.WithSpanKind(trace.SpanKindInternal))
	return ctx, func(err error) {
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, "pass failed")
		}
		span.End()
	}
}

func jobFrom(ctx context.Context) string {
	name, _ := ctx.Value(jobKey{}).(string)
	return name
}
