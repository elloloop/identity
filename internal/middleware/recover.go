package middleware

import (
	"fmt"
	"net/http"
	"runtime/debug"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/observability"
)

// RecoverMiddleware catches panics in any downstream handler, logs them
// with the stack trace, and returns a generic 500 to the client.
//
// Connect-Go does not recover panics by itself — a nil deref in any RPC
// handler would otherwise crash the goroutine and propagate to the HTTP
// server. At a million requests/day even a 0.001 % panic rate hits real
// users; we prefer a logged 500 to an unexplained TCP reset.
func RecoverMiddleware(logger *zap.Logger) func(http.Handler) http.Handler {
	if logger == nil {
		logger = zap.NewNop()
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() { //nolint:contextcheck // it reads the request's own context, below
				if rec := recover(); rec != nil {
					ctx := r.Context()
					fields := []zap.Field{
						zap.Any("panic", rec),
						zap.String("method", observability.SanitizeLogValue(r.Method)),
						zap.String("path", observability.SanitizeLogValue(r.URL.Path)),
						zap.ByteString("stack", debug.Stack()),
					}
					if observability.OutcomeFromContext(ctx) != nil {
						cause := fmt.Sprintf("panic: %T", rec)
						observability.MarkFaultLogged(ctx, "internal", fmt.Errorf("%s", cause))
						fields = append(fields, zap.String("cause", cause), observability.TraceContextField(ctx))
					}
					logger.Error("http_handler_panic", fields...)
					if !refuse(w, r, connect.CodeInternal, "internal error") {
						http.Error(w, "internal server error", http.StatusInternalServerError)
					}
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}
