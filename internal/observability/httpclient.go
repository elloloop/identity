package observability

import (
	"net/http"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/propagation"
)

// RequestIDHeader carries a request's correlation id: a caller's in, on every
// response, and to a peer.
const RequestIDHeader = "X-Request-ID"

// TracePeerClient returns a copy of c whose every call is a client span of the
// request it is made for and carries that request's traceparent and
// X-Request-ID, so the receiving service continues the same trace. It is for
// calls to services that take part in the deployment's tracing: webhook
// receivers.
func TracePeerClient(c *http.Client) *http.Client {
	return traced(c, propagation.TraceContext{}, func(base http.RoundTripper) http.RoundTripper {
		return requestIDTransport{base: base}
	})
}

// TraceProviderClient returns a copy of c whose every call is a client span of
// the request it is made for and sends none of its ids: a third-party
// provider (an OAuth, SMS, messaging, CAPTCHA or identity-verification API)
// learns nothing of the deployment's traces.
func TraceProviderClient(c *http.Client) *http.Client {
	return traced(c, propagation.NewCompositeTextMapPropagator(), nil)
}

func traced(c *http.Client, propagator propagation.TextMapPropagator, inner func(http.RoundTripper) http.RoundTripper) *http.Client {
	out := http.Client{}
	if c != nil {
		out = *c
	}
	base := out.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	if inner != nil {
		base = inner(base)
	}
	out.Transport = otelhttp.NewTransport(base,
		otelhttp.WithPropagators(propagator),
		otelhttp.WithMeterProvider(metricnoop.NewMeterProvider()),
		otelhttp.WithSpanNameFormatter(func(_ string, r *http.Request) string { return r.Method + " " + r.URL.Host }),
	)
	return &out
}

// requestIDTransport sends the request id of the request a call is made for.
type requestIDTransport struct {
	base http.RoundTripper
}

func (t requestIDTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	id := RequestIDFromContext(r.Context())
	if id == "" || r.Header.Get(RequestIDHeader) != "" {
		return t.base.RoundTrip(r)
	}
	r = r.Clone(r.Context())
	r.Header.Set(RequestIDHeader, id)
	return t.base.RoundTrip(r)
}
