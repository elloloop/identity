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

func TestLoggingMiddleware_RequestIDFromContext(t *testing.T) {
	t.Parallel()

	core, logs := observer.New(zapcore.InfoLevel)
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	ctx := observability.WithRequestID(context.Background(), "0f8fad5b-d9cb-469f-a165-70867728950e")
	r := httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/ListMyTenants", nil).WithContext(ctx)
	LoggingMiddleware(zap.New(core))(inner).ServeHTTP(httptest.NewRecorder(), r)

	require.Equal(t, 1, logs.Len())
	assert.Equal(t, "0f8fad5b-d9cb-469f-a165-70867728950e", logs.All()[0].ContextMap()[observability.RequestIDLogField])
}

// The request line logs only the ids the request context carries: a caller's
// own headers reach it only through RequestContextMiddleware's judgment.
func TestLoggingMiddleware_IgnoresCallerIDHeaders(t *testing.T) {
	t.Parallel()

	fields := logRequest(t, http.Header{
		"Traceparent":  {"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"},
		"X-Request-Id": {"0f8fad5b-d9cb-469f-a165-70867728950e"},
	})
	assert.NotContains(t, fields, observability.TraceIDLogField)
	assert.NotContains(t, fields, observability.RequestIDLogField)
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

// answering serves a request whose RPC layer recorded procedure and code.
func answering(procedure, code string, status int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observability.RecordOutcome(r.Context(), procedure, code)
		w.WriteHeader(status)
	})
}

func TestLoggingMiddleware_CodeProcedureAndLevel(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		inner     http.Handler
		wantCode  string
		wantProc  string
		wantLevel zapcore.Level
	}{
		"rpc failed on the server": {
			inner:    answering("/identity.v1.IdentityService/PasswordLogin", "internal", http.StatusOK),
			wantCode: "internal", wantProc: "/identity.v1.IdentityService/PasswordLogin", wantLevel: zapcore.ErrorLevel,
		},
		"rpc dependency unavailable": {
			inner:    answering("/identity.v1.IdentityService/PasswordLogin", "unavailable", http.StatusOK),
			wantCode: "unavailable", wantProc: "/identity.v1.IdentityService/PasswordLogin", wantLevel: zapcore.WarnLevel,
		},
		"rpc refused": {
			inner:    answering("/identity.v1.IdentityService/PasswordLogin", "not_found", http.StatusOK),
			wantCode: "not_found", wantProc: "/identity.v1.IdentityService/PasswordLogin", wantLevel: zapcore.InfoLevel,
		},
		"no rpc, refused before it": {
			inner:    http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }),
			wantCode: "unauthenticated", wantLevel: zapcore.InfoLevel,
		},
		"no rpc, server error": {
			inner:    http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }),
			wantCode: "internal", wantLevel: zapcore.ErrorLevel,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			core, logs := observer.New(zapcore.DebugLevel)
			LoggingMiddleware(zap.New(core))(tc.inner).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/x", nil))

			require.Equal(t, 1, logs.Len())
			line := logs.All()[0]
			assert.Equal(t, tc.wantLevel, line.Level)
			fields := line.ContextMap()
			assert.Equal(t, tc.wantCode, fields["code"])
			if tc.wantProc == "" {
				assert.NotContains(t, fields, "procedure")
			} else {
				assert.Equal(t, tc.wantProc, fields["procedure"])
			}
		})
	}
}

// Request lines are sampled per code: a flood of one code spends only its own
// budget, and a failure on the server's side is always written.
func TestLoggingMiddleware_SampledPerCode(t *testing.T) {
	core, logs := observer.New(zapcore.InfoLevel)
	logger := zap.New(core)
	flooding := LoggingMiddleware(logger)(answering("/identity.v1.IdentityService/LookupUsers", "resource_exhausted", http.StatusOK))
	failing := LoggingMiddleware(logger)(answering("/identity.v1.IdentityService/LookupUsers", "data_loss", http.StatusOK))
	other := LoggingMiddleware(logger)(answering("/identity.v1.IdentityService/LookupUsers", "failed_precondition", http.StatusOK))

	const flood = 10 * requestLineInitial
	for range flood {
		flooding.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/x", nil))
	}
	for range 3 {
		failing.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/x", nil))
		other.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/x", nil))
	}

	byCode := map[any]int{}
	for _, line := range logs.All() {
		byCode[line.ContextMap()["code"]]++
	}
	assert.Less(t, byCode["resource_exhausted"], flood, "the flood is sampled")
	assert.GreaterOrEqual(t, byCode["resource_exhausted"], requestLineInitial)
	assert.Equal(t, 3, byCode["data_loss"], "failures on the server's side are always written")
	assert.Equal(t, 3, byCode["failed_precondition"], "another code keeps its own budget")
}
