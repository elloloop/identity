package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"github.com/elloloop/identity/internal/observability"
)

const (
	callerTraceID     = "4bf92f3577b34da6a3ce929d0e0e4736"
	callerSpanID      = "00f067aa0ba902b7"
	callerTraceparent = "00-" + callerTraceID + "-" + callerSpanID + "-01"
	internalPeer      = "10.1.2.3:40000"
	publicPeer        = "203.0.113.7:40000"
	ingressPeer       = "10.0.0.1:40000"
)

var mintedRequestID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// testRouteOf stands in for the mux: it knows the RPC prefix and the sign-in
// pages, and no other route.
func testRouteOf(r *http.Request) string {
	switch {
	case strings.HasPrefix(r.URL.Path, "/identity.v1.IdentityService/"):
		return "/identity.v1.IdentityService/"
	case strings.HasPrefix(r.URL.Path, "/auth/"):
		return "GET /auth/"
	}
	return ""
}

// served is what one request through RequestContextMiddleware left behind:
// the context the next handler saw, the response, and the recorded spans.
type served struct {
	ctx   context.Context
	resp  *httptest.ResponseRecorder
	spans []sdktrace.ReadOnlySpan
}

func serveTraced(t *testing.T, trust TraceTrust, tp *sdktrace.TracerProvider, rec *tracetest.SpanRecorder, r *http.Request) served {
	t.Helper()
	var got served
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.ctx = r.Context()
		w.WriteHeader(http.StatusOK)
	})
	got.resp = httptest.NewRecorder()
	RequestContextMiddleware(tp, trust, testRouteOf)(next).ServeHTTP(got.resp, r)
	got.spans = rec.Ended()
	return got
}

func recordingProvider(t *testing.T) (*sdktrace.TracerProvider, *tracetest.SpanRecorder) {
	t.Helper()
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec), sdktrace.WithSampler(sdktrace.AlwaysSample()))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
	return tp, rec
}

func trustInternal(t *testing.T) TraceTrust {
	t.Helper()
	networks, err := ParseCIDRs("10.0.0.0/8")
	require.NoError(t, err)
	return TraceTrust{Networks: networks, Proxies: networks}
}

func rpcRequest(peerAddr string, header http.Header) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/PasswordLogin", nil)
	r.RemoteAddr = peerAddr
	for k, v := range header {
		r.Header[k] = v
	}
	return r
}

func TestRequestContext_TrustedCallerContinuesItsTrace(t *testing.T) {
	t.Parallel()
	tp, rec := recordingProvider(t)

	got := serveTraced(t, trustInternal(t), tp, rec, rpcRequest(internalPeer, http.Header{"Traceparent": {callerTraceparent}}))

	require.Len(t, got.spans, 1)
	span := got.spans[0]
	assert.Equal(t, callerTraceID, span.SpanContext().TraceID().String())
	assert.Equal(t, callerSpanID, span.Parent().SpanID().String())
	assert.Equal(t, trace.SpanKindServer, span.SpanKind())
	assert.Equal(t, callerTraceID, observability.TraceIDFromContext(got.ctx))
	assert.Equal(t, callerTraceID, got.resp.Header().Get(TraceIDHeader))
}

func TestRequestContext_UntrustedCallerGetsANewLinkedTrace(t *testing.T) {
	t.Parallel()

	for name, r := range map[string]*http.Request{
		"public peer": rpcRequest(publicPeer, http.Header{"Traceparent": {callerTraceparent}}),
		"public client behind a trusted ingress": rpcRequest(ingressPeer, http.Header{
			"Traceparent":     {callerTraceparent},
			"X-Forwarded-For": {"198.51.100.4"},
		}),
		"public client forging an internal hop": rpcRequest(ingressPeer, http.Header{
			"Traceparent":     {callerTraceparent},
			"X-Forwarded-For": {"10.9.9.9, 198.51.100.4"},
		}),
		"public peer forging an internal address": rpcRequest(publicPeer, http.Header{
			"Traceparent":     {callerTraceparent},
			"X-Forwarded-For": {"10.9.9.9"},
		}),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tp, rec := recordingProvider(t)

			got := serveTraced(t, trustInternal(t), tp, rec, r)

			require.Len(t, got.spans, 1)
			span := got.spans[0]
			assert.NotEqual(t, callerTraceID, span.SpanContext().TraceID().String())
			assert.False(t, span.Parent().IsValid(), "an untrusted caller's span must not be the parent")
			require.Len(t, span.Links(), 1)
			assert.Equal(t, callerTraceID, span.Links()[0].SpanContext.TraceID().String())
			assert.Equal(t, span.SpanContext().TraceID().String(), got.resp.Header().Get(TraceIDHeader))
		})
	}
}

func TestRequestContext_MalformedTraceparentStartsANewTrace(t *testing.T) {
	t.Parallel()

	for name, traceparent := range map[string]string{
		"all-zero trace id":  "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
		"all-zero parent id": "00-" + callerTraceID + "-0000000000000000-01",
		"forbidden version":  "ff-" + callerTraceID + "-00f067aa0ba902b7-01",
		"not hex":            "00-4bf92f3577b34da6a3ce929d0e0e47zz-00f067aa0ba902b7-01",
		"free text":          "user@example.com",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tp, rec := recordingProvider(t)

			got := serveTraced(t, trustInternal(t), tp, rec, rpcRequest(internalPeer, http.Header{"Traceparent": {traceparent}}))

			require.Len(t, got.spans, 1)
			span := got.spans[0]
			assert.True(t, span.SpanContext().TraceID().IsValid())
			assert.NotEqual(t, callerTraceID, span.SpanContext().TraceID().String())
			assert.False(t, span.Parent().IsValid())
		})
	}
}

func TestRequestContext_NoTrustConfiguredTrustsNobody(t *testing.T) {
	t.Parallel()
	tp, rec := recordingProvider(t)

	got := serveTraced(t, TraceTrust{}, tp, rec, rpcRequest("127.0.0.1:1", http.Header{"Traceparent": {callerTraceparent}}))

	require.Len(t, got.spans, 1)
	assert.NotEqual(t, callerTraceID, got.spans[0].SpanContext().TraceID().String())
}

func TestRequestContext_TrustAllCallers(t *testing.T) {
	t.Parallel()
	tp, rec := recordingProvider(t)

	got := serveTraced(t, TraceTrust{AllCallers: true}, tp, rec, rpcRequest(publicPeer, http.Header{
		"Traceparent":  {callerTraceparent},
		"X-Request-Id": {"caller-request-1"},
	}))

	require.Len(t, got.spans, 1)
	assert.Equal(t, callerTraceID, got.spans[0].SpanContext().TraceID().String())
	assert.Equal(t, "caller-request-1", observability.RequestIDFromContext(got.ctx))
}

func TestRequestContext_WithoutTraceparentStartsATrace(t *testing.T) {
	t.Parallel()
	tp, rec := recordingProvider(t)

	got := serveTraced(t, trustInternal(t), tp, rec, rpcRequest(internalPeer, nil))

	require.Len(t, got.spans, 1)
	traceID := got.spans[0].SpanContext().TraceID()
	assert.True(t, traceID.IsValid())
	assert.Equal(t, traceID.String(), got.resp.Header().Get(TraceIDHeader))
}

func TestRequestContext_RequestID(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		peer, sent string
		keep       bool
	}{
		"trusted caller's id kept":          {peer: internalPeer, sent: "0f8fad5b-d9cb-469f-a165-70867728950e", keep: true},
		"trusted caller's id at the cap":    {peer: internalPeer, sent: strings.Repeat("a", maxRequestIDLen), keep: true},
		"trusted caller's id over the cap":  {peer: internalPeer, sent: strings.Repeat("a", maxRequestIDLen+1)},
		"trusted caller's free text":        {peer: internalPeer, sent: "someone@example.com"},
		"trusted caller sent none":          {peer: internalPeer},
		"untrusted caller's id is replaced": {peer: publicPeer, sent: "0f8fad5b-d9cb-469f-a165-70867728950e"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tp, rec := recordingProvider(t)
			header := http.Header{}
			if tc.sent != "" {
				header.Set(observability.RequestIDHeader, tc.sent)
			}

			got := serveTraced(t, trustInternal(t), tp, rec, rpcRequest(tc.peer, header))

			id := observability.RequestIDFromContext(got.ctx)
			if tc.keep {
				assert.Equal(t, tc.sent, id)
			} else {
				assert.Regexp(t, mintedRequestID, id)
			}
			assert.Equal(t, id, got.resp.Header().Get(observability.RequestIDHeader))
		})
	}
}

func TestRequestContext_MintedRequestIDsDiffer(t *testing.T) {
	t.Parallel()
	tp, rec := recordingProvider(t)

	first := serveTraced(t, trustInternal(t), tp, rec, rpcRequest(internalPeer, nil))
	second := serveTraced(t, trustInternal(t), tp, rec, rpcRequest(internalPeer, nil))

	assert.NotEqual(t, observability.RequestIDFromContext(first.ctx), observability.RequestIDFromContext(second.ctx))
}

// A span is named by what the request reached, never by the path the caller
// sent, so made-up paths cannot mint span names.
func TestRequestContext_SpanNames(t *testing.T) {
	t.Parallel()

	for path, want := range map[string]string{
		"/identity.v1.IdentityService/PasswordLogin": "POST /identity.v1.IdentityService/PasswordLogin",
		"/identity.v1.IdentityService/NoSuchMethod":  "POST /identity.v1.IdentityService/",
		"/identity.v1.IdentityService/a/b":           "POST /identity.v1.IdentityService/",
		"/auth/login/0f8fad5b":                       "GET /auth/",
		"/x.php/0f8fad5b":                            "POST unrouted",
		"/.well-known/jwks.json":                     "POST unrouted",
	} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			tp, rec := recordingProvider(t)
			r := httptest.NewRequest(http.MethodPost, path, nil)

			got := serveTraced(t, trustInternal(t), tp, rec, r)

			require.Len(t, got.spans, 1)
			assert.Equal(t, want, got.spans[0].Name())
		})
	}
}

func TestRequestContext_HealthProbesAreNotTraced(t *testing.T) {
	t.Parallel()

	for _, path := range []string{"/livez", "/readyz", "/health", "/healthz", "/"} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			tp, rec := recordingProvider(t)

			got := serveTraced(t, trustInternal(t), tp, rec, httptest.NewRequest(http.MethodGet, path, nil))

			assert.Empty(t, got.spans)
			assert.Regexp(t, mintedRequestID, got.resp.Header().Get(observability.RequestIDHeader))
		})
	}
}

// With trace export off the server still runs under a tracer that records
// nothing, and every request still has a trace id to log and return.
func TestRequestContext_IDOnlyTracerStillGivesTraceIDs(t *testing.T) {
	t.Parallel()
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec), sdktrace.WithSampler(sdktrace.NeverSample()))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

	trusted := serveTraced(t, trustInternal(t), tp, rec, rpcRequest(internalPeer, http.Header{"Traceparent": {callerTraceparent}}))
	fresh := serveTraced(t, trustInternal(t), tp, rec, rpcRequest(internalPeer, nil))

	assert.Empty(t, rec.Ended(), "nothing is recorded")
	assert.Equal(t, callerTraceID, observability.TraceIDFromContext(trusted.ctx))
	assert.Equal(t, callerTraceID, trusted.resp.Header().Get(TraceIDHeader))
	assert.Len(t, observability.TraceIDFromContext(fresh.ctx), 32)
}
