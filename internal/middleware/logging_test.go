package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/observability"
)

func TestLoggingMiddleware_LogsRequest(t *testing.T) {
	t.Parallel()

	core, logs := observer.New(zapcore.InfoLevel)
	logger := zap.New(core)

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler := LoggingMiddleware(logger)(inner)

	req := httptest.NewRequest(http.MethodGet, "/some/path", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	require.Equal(t, 1, logs.Len())
	entry := logs.All()[0]
	assert.Equal(t, "request", entry.Message)

	fields := entry.ContextMap()
	assert.Equal(t, http.MethodGet, fields["method"])
	assert.Equal(t, "/some/path", fields["path"])
	assert.EqualValues(t, http.StatusOK, fields["status"])
	assert.Contains(t, fields, "duration")
	assert.Contains(t, fields, "remote_addr")
}

func TestLoggingMiddleware_CapturesNonDefaultStatus(t *testing.T) {
	t.Parallel()

	core, logs := observer.New(zapcore.InfoLevel)
	logger := zap.New(core)

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	})

	handler := LoggingMiddleware(logger)(inner)

	req := httptest.NewRequest(http.MethodPost, "/teapot", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	require.Equal(t, 1, logs.Len())
	fields := logs.All()[0].ContextMap()
	assert.EqualValues(t, http.StatusTeapot, fields["status"])
	assert.Equal(t, http.StatusTeapot, rec.Code)
}

func TestLoggingMiddleware_DefaultStatusIsOK(t *testing.T) {
	t.Parallel()

	core, logs := observer.New(zapcore.InfoLevel)
	logger := zap.New(core)

	// Inner handler that does NOT call WriteHeader explicitly. Status should
	// default to 200 because responseWriter pre-sets it.
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})

	handler := LoggingMiddleware(logger)(inner)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	require.Equal(t, 1, logs.Len())
	fields := logs.All()[0].ContextMap()
	assert.EqualValues(t, http.StatusOK, fields["status"])
}

// TestLoggingMiddleware_EmitsTraceID asserts the M8 correlation
// contract: a request served with an active recording span in its
// context produces a log line carrying the active trace id under
// observability.TraceIDLogField.
func TestLoggingMiddleware_EmitsTraceID(t *testing.T) {
	t.Parallel()

	tp := sdktrace.NewTracerProvider(sdktrace.WithSampler(sdktrace.AlwaysSample()))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
	ctx, span := tp.Tracer("test").Start(context.Background(), "request")
	defer span.End()

	core, logs := observer.New(zapcore.InfoLevel)
	logger := zap.New(core)

	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	r := httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/PasswordLogin", nil).WithContext(ctx)
	LoggingMiddleware(logger)(inner).ServeHTTP(httptest.NewRecorder(), r)

	require.Equal(t, 1, logs.Len())
	got := logs.All()[0].ContextMap()[observability.TraceIDLogField]
	assert.Equal(t, span.SpanContext().TraceID().String(), got)
}

// TestLoggingMiddleware_OmitsTraceIDWithoutSpan asserts log lines for
// requests without an active span do not carry the all-zeros trace id.
func TestLoggingMiddleware_OmitsTraceIDWithoutSpan(t *testing.T) {
	t.Parallel()

	core, logs := observer.New(zapcore.InfoLevel)
	logger := zap.New(core)
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	LoggingMiddleware(logger)(inner).ServeHTTP(
		httptest.NewRecorder(),
		httptest.NewRequest(http.MethodGet, "/", nil),
	)
	require.Equal(t, 1, logs.Len())
	_, present := logs.All()[0].ContextMap()[observability.TraceIDLogField]
	assert.False(t, present, "trace_id must not be set when no span is recording")
}

func logRequest(t *testing.T, header http.Header) map[string]any {
	t.Helper()
	core, logs := observer.New(zapcore.InfoLevel)
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	r := httptest.NewRequest(http.MethodPost, "/identity.v1.TenantService/ListMyTenants", nil)
	r.Header = header
	LoggingMiddleware(zap.New(core))(inner).ServeHTTP(httptest.NewRecorder(), r)
	require.Equal(t, 1, logs.Len())
	return logs.All()[0].ContextMap()
}

// The RPC's server span starts inside this middleware, so a caller's trace
// reaches the request line only through its traceparent header.
func TestLoggingMiddleware_TraceIDFromTraceparentWithoutSpan(t *testing.T) {
	t.Parallel()

	fields := logRequest(t, http.Header{
		"Traceparent": {"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"},
	})
	assert.Equal(t, "4bf92f3577b34da6a3ce929d0e0e4736", fields[observability.TraceIDLogField])
}

func TestLoggingMiddleware_OmitsTraceIDForInvalidTraceparent(t *testing.T) {
	t.Parallel()

	for name, traceparent := range map[string]string{
		"all-zero trace id":  "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
		"all-zero parent id": "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
		"forbidden version":  "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"not hex":            "00-4bf92f3577b34da6a3ce929d0e0e47zz-00f067aa0ba902b7-01",
		"short trace id":     "00-4bf92f3577b34da6a3ce929d0e0e47-00f067aa0ba902b7-01",
		"free text":          "user@example.com",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fields := logRequest(t, http.Header{"Traceparent": {traceparent}})
			assert.NotContains(t, fields, observability.TraceIDLogField)
		})
	}
}

func TestLoggingMiddleware_RequestID(t *testing.T) {
	t.Parallel()

	longest := strings.Repeat("a", maxRequestIDLen)
	for name, tc := range map[string]struct {
		header string
		want   string
	}{
		"uuid":                {header: "0f8fad5b-d9cb-469f-a165-70867728950e", want: "0f8fad5b-d9cb-469f-a165-70867728950e"},
		"hex":                 {header: "9a3c1e0b7d2f4a6e", want: "9a3c1e0b7d2f4a6e"},
		"at the length cap":   {header: longest, want: longest},
		"over the length cap": {header: longest + "a"},
		"an email address":    {header: "someone@example.com"},
		"free text":           {header: "Jane Doe"},
		"a control byte":      {header: "abc\x00def"},
		"absent":              {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			header := http.Header{}
			if tc.header != "" {
				header.Set("X-Request-ID", tc.header)
			}
			fields := logRequest(t, header)
			if tc.want == "" {
				assert.NotContains(t, fields, "request_id")
				return
			}
			assert.Equal(t, tc.want, fields["request_id"])
		})
	}
}

func TestLoggingMiddleware_UserAgentProduct(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		userAgent string
		want      string
	}{
		"connect client": {userAgent: "connect-go/1.19.1 (go1.27.5)", want: "connect-go/1.19.1"},
		"go client":      {userAgent: "Go-http-client/2.0", want: "Go-http-client/2.0"},
		"browser": {
			userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
			want:      "Mozilla/5.0",
		},
		"first token not a product": {userAgent: "someone@example.com/1.0 acme/2"},
		"over the length cap":       {userAgent: strings.Repeat("a", maxUserAgentProductLen+1)},
		"leading space":             {userAgent: " connect-go/1.19.1"},
		"absent":                    {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			header := http.Header{}
			if tc.userAgent != "" {
				header.Set("User-Agent", tc.userAgent)
			}
			fields := logRequest(t, header)
			if tc.want == "" {
				assert.NotContains(t, fields, "user_agent_product")
				return
			}
			assert.Equal(t, tc.want, fields["user_agent_product"])
		})
	}
}

func TestResponseWriter_WriteHeader_DelegatesAndCaptures(t *testing.T) {
	t.Parallel()

	rec := httptest.NewRecorder()
	rw := &responseWriter{ResponseWriter: rec, statusCode: http.StatusOK}

	rw.WriteHeader(http.StatusForbidden)

	assert.Equal(t, http.StatusForbidden, rw.statusCode)
	assert.Equal(t, http.StatusForbidden, rec.Code)
}
