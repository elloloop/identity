package middleware

import (
	"net/http"
	"strings"
	"time"

	"go.opentelemetry.io/otel/propagation"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/observability"
)

const (
	requestIDHeader        = "X-Request-ID"
	maxRequestIDLen        = 128
	maxUserAgentProductLen = 64
)

// LoggingMiddleware logs one "request" line per request: method, path,
// response status code, duration and remote address, plus whatever the
// caller sent to correlate the call with its own logs: the trace id of its
// W3C traceparent, its X-Request-ID, and the first product token of its
// User-Agent.
func LoggingMiddleware(logger *zap.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			wrapped := &responseWriter{ResponseWriter: w, statusCode: http.StatusOK}

			next.ServeHTTP(wrapped, r)

			fields := []zap.Field{
				zap.String("method", r.Method),
				zap.String("path", r.URL.Path),
				zap.Int("status", wrapped.statusCode),
				zap.Duration("duration", time.Since(start)),
				zap.String("remote_addr", r.RemoteAddr),
			}
			if traceID := requestTraceID(r); traceID != "" {
				fields = append(fields, zap.String(observability.TraceIDLogField, traceID))
			}
			if requestID := headerToken(r.Header.Get(requestIDHeader), maxRequestIDLen); requestID != "" {
				fields = append(fields, zap.String("request_id", requestID))
			}
			if product := userAgentProduct(r.UserAgent()); product != "" {
				fields = append(fields, zap.String("user_agent_product", product))
			}
			logger.Info("request", fields...)
		})
	}
}

// requestTraceID reads the trace from the request's traceparent header, not
// only from its context: the RPC's server span is started inside this
// middleware, so r's context carries a span only when something outside the
// handler started one.
func requestTraceID(r *http.Request) string {
	ctx := propagation.TraceContext{}.Extract(r.Context(), propagation.HeaderCarrier(r.Header))
	return observability.TraceIDFromContext(ctx)
}

// userAgentProduct keeps only the User-Agent's first product token
// (connect-go/1.19.1, Go-http-client/2.0, Mozilla/5.0): enough to tell one
// calling service from another, never a browser's full string.
func userAgentProduct(userAgent string) string {
	product, _, _ := strings.Cut(userAgent, " ")
	return headerToken(product, maxUserAgentProductLen)
}

// headerToken returns a caller-supplied header value when it is a short run of
// letters, digits and - . _ : /, and "" otherwise, so a request line never
// carries free text (an address, a name) a caller put in a header.
func headerToken(value string, maxLen int) string {
	if value == "" || len(value) > maxLen {
		return ""
	}
	for i := 0; i < len(value); i++ {
		if !isHeaderTokenByte(value[i]) {
			return ""
		}
	}
	return value
}

func isHeaderTokenByte(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("-._:/", c) >= 0
}

// responseWriter wraps http.ResponseWriter to capture the status code.
type responseWriter struct {
	http.ResponseWriter
	statusCode int
}

// WriteHeader captures the status code and delegates to the inner writer.
func (rw *responseWriter) WriteHeader(code int) {
	rw.statusCode = code
	rw.ResponseWriter.WriteHeader(code)
}
