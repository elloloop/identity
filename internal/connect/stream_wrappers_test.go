package connect

import (
	"context"
	"errors"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/elloloop/identity/internal/observability"
)

// streamOf is a stream of one procedure, as a server sees it.
type streamOf struct {
	connect.StreamingHandlerConn
	procedure string
}

func (s streamOf) Spec() connect.Spec { return connect.Spec{Procedure: s.procedure} }

const streamProcedure = "/identity.v1.IdentityService/Watch"

func TestInterceptorsLeaveTheStreamsThisServerOpensAlone(t *testing.T) {
	for name, interceptor := range map[string]connect.Interceptor{
		"edge": &Edge{}, "outcome": NewOutcomeInterceptor(nil),
	} {
		var opened []string
		next := func(_ context.Context, spec connect.Spec) connect.StreamingClientConn {
			opened = append(opened, spec.Procedure)
			return nil
		}
		interceptor.WrapStreamingClient(next)(t.Context(), connect.Spec{Procedure: streamProcedure})
		assert.Equal(t, []string{streamProcedure}, opened, name)
	}
}

// What becomes of a stream is recorded as that of any other call.
func TestOutcomeInterceptorRecordsStreams(t *testing.T) {
	for name, tc := range map[string]struct {
		err             error
		result, refusal string
		fault           bool
	}{
		"served": {result: "ok"},
		"refused": {
			err: connect.NewError(connect.CodeUnimplemented, nil), result: "unimplemented", refusal: "feature_disabled",
		},
		"failed": {err: connect.NewError(connect.CodeInternal, errors.New("broke")), result: "internal", fault: true},
	} {
		t.Run(name, func(t *testing.T) {
			spans := tracetest.NewSpanRecorder()
			provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans))
			outcome := &observability.RequestOutcome{}
			serve := NewOutcomeInterceptor(provider).WrapStreamingHandler(
				func(context.Context, connect.StreamingHandlerConn) error { return tc.err })

			err := serve(observability.WithRequestOutcome(t.Context(), outcome), streamOf{procedure: streamProcedure})

			assert.Equal(t, tc.err, err, "the answer is left as it was")
			got := outcome.Snapshot()
			assert.Equal(t, streamProcedure, got.Procedure)
			assert.Equal(t, tc.result, got.ResultCode)
			assert.Equal(t, tc.refusal, got.RefusalCode)
			assert.Equal(t, tc.fault, got.FaultCause != "")
			require.Len(t, spans.Ended(), 1)
			assert.Equal(t, streamProcedure, spans.Ended()[0].Name())
		})
	}
}
