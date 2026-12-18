package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

func newTestTracerProvider(t *testing.T) (*sdktrace.TracerProvider, *tracetest.SpanRecorder) {
	t.Helper()
	sr := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
	return tp, sr
}

func makeTraceparent(t *testing.T) (header string, traceID trace.TraceID, spanID trace.SpanID) {
	t.Helper()
	traceID, err := trace.TraceIDFromHex("11112222333344445555666677778888")
	require.NoError(t, err)
	spanID, err = trace.SpanIDFromHex("0102030405060708")
	require.NoError(t, err)
	sc := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    traceID,
		SpanID:     spanID,
		TraceFlags: trace.FlagsSampled,
		Remote:     true,
	})
	ctx := trace.ContextWithRemoteSpanContext(context.Background(), sc)
	carrier := propagation.MapCarrier{}
	propagation.TraceContext{}.Inject(ctx, carrier)
	return carrier["traceparent"], traceID, spanID
}

func TestRequestTelemetry_TrustedVsUntrustedTraceparent(t *testing.T) {
	tp, sr := newTestTracerProvider(t)
	core, logs := observer.New(zap.InfoLevel)
	logger := zap.New(core)
	traceparent, upstreamTraceID, upstreamSpanID := makeTraceparent(t)

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observability.SetProcedure(r.Context(), "/identity.v1.IdentityService/Health")
		observability.SetResult(r.Context(), "ok")
		w.WriteHeader(http.StatusOK)
	})

	t.Run("untrusted caller gets new root trace with link", func(t *testing.T) {
		logs.TakeAll()
		h := RequestTelemetryMiddleware(RequestTelemetryConfig{
			Logger:         logger,
			TracerProvider: tp,
			TrustedCallers: []string{"trusted-svc"},
			ResolveCaller: func(r *http.Request) (string, []string, []string) {
				return "untrusted-svc", []string{"service:untrusted-svc"}, []string{"untrusted-svc"}
			},
		})(okHandler)

		req := httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/Health", nil)
		req.Header.Set("traceparent", traceparent)
		req.Header.Set("X-Request-ID", "alice@example.com") // invalid free text must be replaced
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		spans := sr.Ended()
		require.NotEmpty(t, spans)
		sp := spans[len(spans)-1]
		assert.Equal(t, "/identity.v1.IdentityService/Health", sp.Name())
		assert.NotEqual(t, upstreamTraceID, sp.SpanContext().TraceID())
		require.Len(t, sp.Links(), 1)
		assert.Equal(t, upstreamTraceID, sp.Links()[0].SpanContext.TraceID())
		assert.Equal(t, upstreamSpanID, sp.Links()[0].SpanContext.SpanID())

		entries := logs.FilterMessage("request").All()
		require.Len(t, entries, 1)
		fields := entries[0].ContextMap()
		assert.Equal(t, sp.SpanContext().TraceID().String(), fields["trace_id"])
		assert.Equal(t, upstreamTraceID.String(), fields["caller_trace_id"])
		assert.Equal(t, "ok", fields["result_code"])
		assert.Equal(t, "untrusted-svc", fields["calling_service"])
		assert.Equal(t, []interface{}{"service:untrusted-svc"}, fields["verified_caller_ids"])
		reqID, _ := fields["request_id"].(string)
		assert.NotEmpty(t, reqID)
		assert.NotContains(t, reqID, "@")
	})

	t.Run("trusted caller joins upstream trace", func(t *testing.T) {
		logs.TakeAll()
		beforeCount := len(sr.Ended())
		h := RequestTelemetryMiddleware(RequestTelemetryConfig{
			Logger:         logger,
			TracerProvider: tp,
			TrustedCallers: []string{"trusted-svc"},
			ResolveCaller: func(r *http.Request) (string, []string, []string) {
				return "trusted-svc", []string{"service:trusted-svc"}, []string{"trusted-svc"}
			},
		})(okHandler)

		req := httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/Health", nil)
		req.Header.Set("traceparent", traceparent)
		req.Header.Set("X-Request-ID", "req-good-1")
		h.ServeHTTP(httptest.NewRecorder(), req)

		spans := sr.Ended()
		require.Len(t, spans, beforeCount+1)
		sp := spans[len(spans)-1]
		assert.Equal(t, upstreamTraceID, sp.SpanContext().TraceID())
		assert.Equal(t, upstreamSpanID, sp.Parent().SpanID())
		assert.Empty(t, sp.Links())

		entries := logs.FilterMessage("request").All()
		require.Len(t, entries, 1)
		fields := entries[0].ContextMap()
		assert.Equal(t, upstreamTraceID.String(), fields["trace_id"])
		assert.Equal(t, "req-good-1", fields["request_id"])
		_, hasCallerTrace := fields["caller_trace_id"]
		assert.False(t, hasCallerTrace)
	})
}

func TestRequestTelemetry_RefusalAndFaultLogs(t *testing.T) {
	tp, sr := newTestTracerProvider(t)
	core, logs := observer.New(zap.InfoLevel)
	logger := zap.New(core)

	t.Run("auth refusal via refusal.Log emits single refusal line without duplicate", func(t *testing.T) {
		logs.TakeAll()
		h := RequestTelemetryMiddleware(RequestTelemetryConfig{
			Logger:         logger,
			TracerProvider: tp,
		})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			refusal.Log(r.Context(), logger, refusal.MsgAuth, refusal.MissingBearer, refusal.Path(r.URL.Path))
			w.WriteHeader(http.StatusUnauthorized)
		}))

		req := httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/GetCurrentUser", nil)
		req.RemoteAddr = "198.51.100.77:1234"
		h.ServeHTTP(httptest.NewRecorder(), req)

		assert.Empty(t, logs.FilterMessage("refusal").All())
		authRefused := logs.FilterMessage(refusal.MsgAuth).All()
		require.Len(t, authRefused, 1)
		assert.Equal(t, string(refusal.MissingBearer), authRefused[0].ContextMap()["reason_code"])
		_, hasIP := authRefused[0].ContextMap()["remote_addr"]
		assert.False(t, hasIP)
		require.Len(t, logs.FilterMessage("request").All(), 1)
	})

	t.Run("http 429 refusal emits one refusal line with fixed reason_code", func(t *testing.T) {
		logs.TakeAll()
		h := RequestTelemetryMiddleware(RequestTelemetryConfig{
			Logger:         logger,
			TracerProvider: tp,
		})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusTooManyRequests)
		}))

		req := httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/PasswordSignin", nil)
		req.RemoteAddr = "198.51.100.88:5555"
		h.ServeHTTP(httptest.NewRecorder(), req)

		refusals := logs.FilterMessage("refusal").All()
		require.Len(t, refusals, 1)
		assert.Equal(t, "rate_limited", refusals[0].ContextMap()["reason_code"])
		_, hasIP := refusals[0].ContextMap()["remote_addr"]
		assert.False(t, hasIP)
		require.Len(t, logs.FilterMessage("request").All(), 1)
	})

	t.Run("service fault emits request_error and error span", func(t *testing.T) {
		logs.TakeAll()
		h := RequestTelemetryMiddleware(RequestTelemetryConfig{
			Logger:         logger,
			TracerProvider: tp,
		})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			observability.SetFault(r.Context(), "internal", assert.AnError)
			w.WriteHeader(http.StatusInternalServerError)
		}))

		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/PasswordSignin", nil))

		errs := logs.FilterMessage("request_error").All()
		require.Len(t, errs, 1)
		assert.Contains(t, errs[0].ContextMap()["cause"], "assert.AnError")
		spans := sr.Ended()
		sp := spans[len(spans)-1]
		assert.Equal(t, codes.Error, sp.Status().Code)
	})

	t.Run("panic recovery emits one error line without duplicating request_error", func(t *testing.T) {
		logs.TakeAll()
		h := RequestTelemetryMiddleware(RequestTelemetryConfig{
			Logger:         logger,
			TracerProvider: tp,
		})(RecoverMiddleware(logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			panic("boom\nnewline")
		})))

		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/boom", nil))

		assert.Empty(t, logs.FilterMessage("request_error").All())
		panics := logs.FilterMessage("http_handler_panic").All()
		require.Len(t, panics, 1)
		cause, _ := panics[0].ContextMap()["cause"].(string)
		assert.True(t, strings.HasPrefix(cause, "panic:"))
		require.Len(t, logs.FilterMessage("request").All(), 1)
	})
}
