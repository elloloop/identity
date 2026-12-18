package middleware

import (
	"net/http"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/protobuf/reflect/protoreflect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/observability"
)

// Metric names are fixed by the M8 spec — deployers' alerting rules
// and dashboards reference these exact identifiers.
const (
	metricRequestsTotal = "identity_rpc_requests_total"
	metricDurationSec   = "identity_rpc_duration_seconds"
)

// RPCMetrics owns the RED metric handles for the Connect handler chain.
// A single instance is registered against a prometheus.Registerer at
// boot; the HTTP middleware reads from it on every request.
type RPCMetrics struct {
	requests *prometheus.CounterVec
	duration *prometheus.HistogramVec
}

// NewRPCMetrics constructs the metrics and registers them with reg. A
// non-nil error is returned if registration collides — typically a
// second call against the default registry within the same process.
// Pass nil to register against a fresh isolated registry (suitable for
// tests, integration harnesses, and benchmarks that want clean state);
// the production binary explicitly passes prometheus.DefaultRegisterer
// so /metrics serves the same counters that record traffic.
func NewRPCMetrics(reg prometheus.Registerer) (*RPCMetrics, error) {
	if reg == nil {
		reg = prometheus.NewRegistry()
	}
	requests := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: metricRequestsTotal,
		Help: "Total number of identity Connect RPCs handled, labelled by RPC method and Connect status code.",
	}, []string{"method", "code"})
	duration := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    metricDurationSec,
		Help:    "Identity Connect RPC handler duration in seconds, labelled by RPC method.",
		Buckets: prometheus.DefBuckets,
	}, []string{"method"})

	for _, c := range []prometheus.Collector{requests, duration} {
		if err := reg.Register(c); err != nil {
			return nil, err
		}
	}
	return &RPCMetrics{requests: requests, duration: duration}, nil
}

// MetricsMiddleware records the RED counters for each Connect RPC.
// Non-Connect paths (/metrics, /healthz, /.well-known/jwks.json) are
// passed through unmeasured — they aren't RPCs and would pollute the
// label cardinality.
func MetricsMiddleware(m *RPCMetrics) func(http.Handler) http.Handler {
	if m == nil {
		return func(next http.Handler) http.Handler { return next }
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			method, ok := rpcMethodFromPath(r.URL.Path)
			if !ok {
				next.ServeHTTP(w, r)
				return
			}
			start := time.Now()
			wrapped := &responseWriter{ResponseWriter: w, statusCode: http.StatusOK}
			next.ServeHTTP(wrapped, r)

			elapsed := time.Since(start).Seconds()
			_, code := observability.OutcomeFrom(r.Context()).Get()
			if code == "" {
				code = connectCodeFromHTTP(wrapped.statusCode)
			}
			m.requests.WithLabelValues(method, code).Inc()
			m.duration.WithLabelValues(method).Observe(elapsed)
		})
	}
}

// rpcMethodFromPath returns "RpcName" for a Connect path of the form
// "/identity.v1.IdentityService/RpcName" naming a method the service
// declares. Returns ok=false for any other path (health checks, JWKS,
// /metrics) and for a method the service does not have, so a caller cannot
// mint metric labels or span names by calling made-up methods.
func rpcMethodFromPath(path string) (string, bool) {
	prefix := "/" + identityv1connect.IdentityServiceName + "/"
	if !strings.HasPrefix(path, prefix) {
		return "", false
	}
	method := path[len(prefix):]
	if identityServiceMethods.ByName(protoreflect.Name(method)) == nil {
		return "", false
	}
	return method, true
}

var identityServiceMethods = identitypb.File_identity_v1_identity_proto.Services().
	ByName(protoreflect.FullName(identityv1connect.IdentityServiceName).Name()).Methods()

// connectCodeFromHTTP names, in the RPC codes' vocabulary, the outcome of a
// request no RPC recorded an Outcome for (one the middleware refused before
// the RPC layer, or any other route), from its HTTP status. "ok" labels a
// success, as gRPC does.
func connectCodeFromHTTP(httpStatus int) string {
	switch {
	case httpStatus >= 200 && httpStatus < 300:
		return "ok"
	case httpStatus == http.StatusBadRequest:
		return "invalid_argument"
	case httpStatus == http.StatusUnauthorized:
		return "unauthenticated"
	case httpStatus == http.StatusForbidden:
		return "permission_denied"
	case httpStatus == http.StatusNotFound:
		return "not_found"
	case httpStatus == http.StatusConflict:
		return "already_exists"
	case httpStatus == http.StatusTooManyRequests:
		return "resource_exhausted"
	case httpStatus == http.StatusGatewayTimeout, httpStatus == http.StatusRequestTimeout:
		return "deadline_exceeded"
	case httpStatus == http.StatusNotImplemented:
		return "unimplemented"
	case httpStatus == http.StatusServiceUnavailable:
		return "unavailable"
	case httpStatus >= 500:
		return "internal"
	default:
		return "unknown"
	}
}
