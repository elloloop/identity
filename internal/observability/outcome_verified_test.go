package observability

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/trace"

	jwtpkg "github.com/elloloop/identity/pkg/jwt"
)

func TestSetResultAndMarkFaultLogged(t *testing.T) {
	outcome := &RequestOutcome{}
	ctx := WithRequestOutcome(t.Context(), outcome)
	SetResult(ctx, "ok\nnot a second line")
	SetResult(ctx, "")
	assert.Equal(t, "ok_not a second line", outcome.ResultCode)
	assert.False(t, outcome.FaultLogged)

	MarkFaultLogged(ctx, "internal", errors.New("the store\nis away"))
	assert.Equal(t, "internal", outcome.ResultCode)
	assert.Equal(t, "the store_is away", outcome.FaultCause)
	assert.True(t, outcome.FaultLogged, "no second error line is written of it")

	SetResult(t.Context(), "ok")
	MarkFaultLogged(t.Context(), "internal", nil)
}

func TestVerifiedCallerOfAToken(t *testing.T) {
	claims := &jwtpkg.Claims{Sub: "ann", Project: "acme", Tenant: "t1", SID: "s1"}
	ids, trusted := VerifiedIDsFromJWT(claims)
	assert.Equal(t, []string{"user:ann", "project:acme", "tenant:t1", "session:s1"}, ids)
	assert.Equal(t, []string{"ann", "user:ann", "acme", "project:acme"}, trusted)
	for _, none := range []*jwtpkg.Claims{nil, {}} {
		ids, trusted := VerifiedIDsFromJWT(none)
		assert.Empty(t, ids)
		assert.Empty(t, trusted)
	}

	outcome := &RequestOutcome{}
	ctx := WithRequestOutcome(t.Context(), outcome)
	RecordVerifiedJWTCaller(ctx, nil)
	assert.Empty(t, outcome.VerifiedCallerIDs)
	RecordVerifiedJWTCaller(ctx, claims)
	RecordVerifiedJWTCaller(ctx, claims)
	assert.Equal(t, []string{"user:ann", "project:acme", "tenant:t1", "session:s1"}, outcome.VerifiedCallerIDs)
	assert.Empty(t, outcome.CallingService)
}

type outcomeSecretKey struct{}

// What goes to a log sink holds the trace and nothing else of the request.
func TestLogContextHoldsTheTraceAlone(t *testing.T) {
	ctx := context.WithValue(t.Context(), outcomeSecretKey{}, "secret")
	assert.Equal(t, context.Background(), LogContext(ctx))

	span := trace.NewSpanContext(trace.SpanContextConfig{TraceID: trace.TraceID{1}, SpanID: trace.SpanID{2}})
	got := LogContext(trace.ContextWithSpanContext(ctx, span))
	assert.Equal(t, span, trace.SpanContextFromContext(got))
	assert.Nil(t, got.Value(outcomeSecretKey{}))

	field := TraceContextField(trace.ContextWithSpanContext(ctx, span))
	assert.Equal(t, "context", field.Key)
	held, ok := field.Interface.(context.Context)
	require.True(t, ok)
	assert.Equal(t, got, held)
}

func TestMeterFor(t *testing.T) {
	assert.NotNil(t, MeterFor(nil))
	provider := metricnoop.NewMeterProvider()
	assert.Equal(t, provider.Meter(InstrumentationName), MeterFor(provider))
}
