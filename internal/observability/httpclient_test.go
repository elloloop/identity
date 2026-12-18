package observability

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

// captured serves one call and keeps the headers it brought.
func captured(t *testing.T) (*httptest.Server, *http.Header) {
	t.Helper()
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	return srv, &got
}

func call(ctx context.Context, t *testing.T, c *http.Client, url string, header http.Header) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
}

// requestSpan installs a recording tracer as the global provider, which the
// traced clients use, and returns a context inside a request's span.
func requestSpan(t *testing.T) (context.Context, trace.Span, *tracetest.SpanRecorder) {
	t.Helper()
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	t.Cleanup(func() {
		otel.SetTracerProvider(prev)
		_ = tp.Shutdown(context.Background())
	})
	ctx, span := tp.Tracer("test").Start(WithRequestID(context.Background(), "req-1"), "request", trace.WithSpanKind(trace.SpanKindServer))
	return ctx, span, rec
}

func clientSpans(rec *tracetest.SpanRecorder) []sdktrace.ReadOnlySpan {
	var out []sdktrace.ReadOnlySpan
	for _, s := range rec.Ended() {
		if s.SpanKind() == trace.SpanKindClient {
			out = append(out, s)
		}
	}
	return out
}

func TestTracePeerClient_CarriesTheRequestsTraceAndID(t *testing.T) {
	ctx, span, rec := requestSpan(t)
	srv, got := captured(t)

	call(ctx, t, TracePeerClient(&http.Client{Timeout: time.Second}), srv.URL, nil)
	span.End()

	sc := trace.SpanContextFromContext(propagation.TraceContext{}.Extract(context.Background(), propagation.HeaderCarrier(*got)))
	if sc.TraceID() != span.SpanContext().TraceID() {
		t.Errorf("traceparent %q is not the request's trace", got.Get("Traceparent"))
	}
	if got.Get(RequestIDHeader) != "req-1" {
		t.Errorf("X-Request-ID = %q, want req-1", got.Get(RequestIDHeader))
	}
	spans := clientSpans(rec)
	if len(spans) != 1 || spans[0].Parent().SpanID() != span.SpanContext().SpanID() {
		t.Fatalf("client spans = %v, want one under the request's span", spans)
	}
	if !strings.HasPrefix(spans[0].Name(), "POST 127.0.0.1:") {
		t.Errorf("span name = %q, want method and host", spans[0].Name())
	}
}

func TestTracePeerClient_KeepsAnIDTheCallerSet(t *testing.T) {
	ctx, span, _ := requestSpan(t)
	defer span.End()
	srv, got := captured(t)

	call(ctx, t, TracePeerClient(nil), srv.URL, http.Header{RequestIDHeader: {"set-by-caller"}})

	if got.Get(RequestIDHeader) != "set-by-caller" {
		t.Errorf("X-Request-ID = %q, want the caller's own", got.Get(RequestIDHeader))
	}
}

func TestTraceProviderClient_SendsNoIDs(t *testing.T) {
	ctx, span, rec := requestSpan(t)
	srv, got := captured(t)

	call(ctx, t, TraceProviderClient(&http.Client{Timeout: time.Second}), srv.URL, nil)
	span.End()

	for _, h := range []string{"Traceparent", "Tracestate", "Baggage", RequestIDHeader} {
		if v := got.Get(h); v != "" {
			t.Errorf("provider received %s: %q", h, v)
		}
	}
	if spans := clientSpans(rec); len(spans) != 1 || spans[0].Parent().SpanID() != span.SpanContext().SpanID() {
		t.Fatalf("client spans = %v, want one under the request's span", spans)
	}
}

// The traced copy leaves the caller's client as it was.
func TestTracedClients_CopyTheClient(t *testing.T) {
	base := &http.Client{Timeout: 3 * time.Second}
	traced := TraceProviderClient(base)
	if base.Transport != nil {
		t.Error("the caller's client was changed")
	}
	if traced.Timeout != base.Timeout {
		t.Errorf("timeout = %v, want the caller's %v", traced.Timeout, base.Timeout)
	}
}
