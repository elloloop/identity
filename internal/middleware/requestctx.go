package middleware

import (
	"net"
	"net/http"
	"strings"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/elloloop/identity/internal/observability"
)

const (
	// RequestIDHeader carries a request's correlation id in and, on every
	// response, out.
	RequestIDHeader = "X-Request-ID"
	// TraceIDHeader names, on every response, the trace the request was served
	// under, so a caller can quote it.
	TraceIDHeader = "X-Trace-ID"

	maxRequestIDLen = 128

	// unroutedSpanName names, after its method, the span of a request no
	// route matched, so a caller probing made-up paths shares one name.
	unroutedSpanName = "unrouted"
)

// RouteOf names the route a request reaches by its registered pattern (as
// http.ServeMux.Handler reports it), or "" when none matches.
type RouteOf func(*http.Request) string

// TraceTrust decides whose traceparent and X-Request-ID a request may bring
// with it. A trusted caller's trace is continued and its request id kept; any
// other caller's trace starts anew, linked to the one it sent, and its request
// id is replaced, so a stranger cannot write into or flood the traces and logs
// of the deployment.
type TraceTrust struct {
	// AllCallers trusts every caller.
	AllCallers bool
	// Networks trusts a caller whose resolved address is in one of them.
	Networks []*net.IPNet
	// Proxies are the trusted proxies the caller's address is resolved
	// through, as ClientIPMiddleware resolves it.
	Proxies []*net.IPNet
}

// Trusts reports whether the caller at peerAddr, behind the X-Forwarded-For
// lines xff, is trusted. It judges the resolved client address, not the
// transport peer: behind an ingress every request, a public one included,
// arrives from the ingress's own address.
func (t TraceTrust) Trusts(peerAddr string, xff []string) bool {
	if t.AllCallers {
		return true
	}
	if len(t.Networks) == 0 {
		return false
	}
	return ipIn(ResolveClientIP(peerAddr, xff, t.Proxies), t.Networks)
}

func (t TraceTrust) trustsRequest(r *http.Request) bool {
	return t.Trusts(r.RemoteAddr, r.Header.Values("X-Forwarded-For"))
}

// RequestIDFor is the request id a request is served under: the one the
// caller sent, when the caller is trusted and the id is a short token, else a
// new one.
func RequestIDFor(sent string, trusted bool) string {
	if trusted {
		if id := headerToken(sent, maxRequestIDLen); id != "" {
			return id
		}
	}
	return observability.NewRequestID()
}

// RequestContextMiddleware is the outermost hop of the chain. It serves every
// request except a health probe under a server span (from tp, the global
// provider when nil) that continues a trusted caller's trace, puts the
// request's id on its context, and names both on the response. Spans are
// named by routeOf's pattern, never by the path a caller sent.
func RequestContextMiddleware(tp trace.TracerProvider, trust TraceTrust, routeOf RouteOf) func(http.Handler) http.Handler {
	if tp == nil {
		tp = otel.GetTracerProvider()
	}
	return func(next http.Handler) http.Handler {
		identify := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := r.Context()
			id := RequestIDFor(r.Header.Get(RequestIDHeader), trust.trustsRequest(r))
			w.Header().Set(RequestIDHeader, id)
			if traceID := observability.TraceIDFromContext(ctx); traceID != "" {
				w.Header().Set(TraceIDHeader, traceID)
			}
			next.ServeHTTP(w, r.WithContext(observability.WithRequestID(ctx, id)))
		})
		return otelhttp.NewHandler(identify, "",
			otelhttp.WithTracerProvider(tp),
			// Identity's RPC metrics are its own (MetricsMiddleware); this
			// middleware adds none.
			otelhttp.WithMeterProvider(metricnoop.NewMeterProvider()),
			otelhttp.WithPropagators(propagation.TraceContext{}),
			otelhttp.WithPublicEndpointFn(func(r *http.Request) bool { return !trust.trustsRequest(r) }),
			otelhttp.WithFilter(func(r *http.Request) bool { return !isHealthPath(r.URL.Path) }),
			otelhttp.WithSpanNameFormatter(func(_ string, r *http.Request) string { return serverSpanName(r, routeOf) }),
		)
	}
}

// serverSpanName names a request's span from what it reached, never from text
// the caller chose: an RPC the service declares by its procedure, any other
// request by its route's registered pattern, and a request no route matched
// by a fixed name.
func serverSpanName(r *http.Request, routeOf RouteOf) string {
	if _, ok := rpcMethodFromPath(r.URL.Path); ok {
		return r.Method + " " + r.URL.Path
	}
	pattern := ""
	if routeOf != nil {
		pattern = routeOf(r)
	}
	switch {
	case pattern == "":
		return r.Method + " " + unroutedSpanName
	case strings.Contains(pattern, " "):
		return pattern
	default:
		return r.Method + " " + pattern
	}
}
