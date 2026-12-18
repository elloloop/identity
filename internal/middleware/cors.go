package middleware

import (
	"net/http"
	"strings"

	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/origin"
	"github.com/elloloop/identity/internal/service"
)

// CORSMiddleware handles CORS preflight requests and injects response headers
// for allowed origins. hostOrigins must be the validated output of
// origin.ParseAllowedOrigins: the host's GATEWAY_ALLOWED_ORIGINS. An exact
// entry matches case-sensitively on scheme+host+port; a wildcard pattern
// matches one DNS label under its parent (origin.Pattern). The response always
// echoes the concrete request Origin, never a pattern, and carries
// Vary: Origin so a shared cache never serves one origin's CORS headers to
// another.
//
// Which list admits an Origin depends on the project the request resolved to
// (service.ProjectScope), because every project belongs to a different party
// and an origin one project allows must not reach another:
//
//   - the project's own list (CORSAllowedOrigins) always applies;
//   - the host's list applies too only when the project chose it
//     (CORSUsesHostDefault);
//   - when no project resolves (a deployment with no default project and a
//     request no project claims), there is no project to share anything with
//     and the host's list is the whole policy.
//
// A request whose Origin is not admitted gets no Access-Control-Allow-*
// header at all, on a preflight as on any other request. This middleware must
// run INSIDE the project resolver so the scope is present, including on the
// OPTIONS preflight, which carries no credentials and so relies on Host →
// project resolution (the resolver runs ahead of auth).
// exposedHeaders are the response headers a cross-origin page may read: the
// gRPC-Web status, and the request and trace ids a person can quote when
// reporting a failed call.
var exposedHeaders = strings.Join([]string{"grpc-status", "grpc-message", observability.RequestIDHeader, TraceIDHeader}, ",")

func CORSMiddleware(hostOrigins origin.Allowlist) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Add("Vary", "Origin")
			requestOrigin := r.Header.Get("Origin")
			allowed := requestOrigin != "" && originAllowed(r, hostOrigins, requestOrigin)
			if allowed {
				w.Header().Set("Access-Control-Allow-Origin", requestOrigin)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
				w.Header().Set("Access-Control-Expose-Headers", exposedHeaders)
			}

			if r.Method != http.MethodOptions {
				next.ServeHTTP(w, r)
				return
			}
			if allowed {
				w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
				// x-project-key carries the publishable project credential (ProjectKeyHeader)
				// that routes a browser request to its control-plane project; without it in
				// the allow-list a cross-origin SPA cannot select a non-default project.
				// x-product (ProductHeader) names the product the request authenticates for,
				// so a browser app is gated by its own product's guardrails rather than
				// silently falling back to the deployment default. x-assurance-token
				// carries the client-assurance token (assurance.HeaderName) the gated
				// auth endpoints require; without it a cross-origin SPA that completed
				// the exchange could never attach the token.
				w.Header().Set("Access-Control-Allow-Headers", "content-type, authorization, connect-protocol-version, connect-timeout-ms, x-user-id, cookie, x-user-agent, x-grpc-web, grpc-timeout, x-project-key, x-product, x-assurance-token")
				w.Header().Set("Access-Control-Max-Age", "86400")
			}
			w.WriteHeader(http.StatusNoContent)
		})
	}
}

// originAllowed reports whether requestOrigin may call the project r resolved
// to; see CORSMiddleware for which lists apply.
func originAllowed(r *http.Request, hostOrigins origin.Allowlist, requestOrigin string) bool {
	scope := service.ProjectScopeFromContext(r.Context())
	if scope == nil {
		return hostOrigins.Allows(requestOrigin)
	}
	if scope.CORSAllowedOrigins.Allows(requestOrigin) {
		return true
	}
	return scope.CORSUsesHostDefault() && hostOrigins.Allows(requestOrigin)
}
