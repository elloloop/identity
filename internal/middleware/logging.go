package middleware

import (
	"net/http"
	"strings"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/elloloop/identity/internal/observability"
)

const maxUserAgentProductLen = 64

// RequestLogMessage is the message of the one line every HTTP request ends
// with. LoggingMiddleware samples these lines itself, per code, so a logger
// that samples by message leaves them alone.
const RequestLogMessage = "request"

// Sampling of request lines: per code, the first requestLineInitial lines in
// each requestLineWindow are written, then every requestLineThereafter-th, so
// a flood of one code (successes, or a scanner's refused calls) spends only
// its own budget. A failure on the server's side is always written.
const (
	requestLineWindow     = time.Second
	requestLineInitial    = 100
	requestLineThereafter = 100
)

var requestLines = observability.NewWindowSampler[string](time.Now, requestLineWindow)

// LoggingMiddleware writes the request line once the request is answered. It
// puts an Outcome on the request's context for the RPC layer to record the
// procedure and code into; a request no RPC answered takes its code from its
// HTTP status.
func LoggingMiddleware(logger *zap.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			wrapped := &responseWriter{ResponseWriter: w, statusCode: http.StatusOK}
			ctx, outcome := observability.WithOutcome(r.Context())

			next.ServeHTTP(wrapped, r.WithContext(ctx))

			procedure, code := outcome.Get()
			if code == "" {
				code = connectCodeFromHTTP(wrapped.statusCode)
			}
			level := requestLineLevel(code)
			if level < zapcore.ErrorLevel && !requestLines.Admit(code, requestLineInitial, requestLineThereafter) {
				return
			}
			fields := []zap.Field{
				zap.String("method", r.Method),
				zap.String("path", r.URL.Path),
				zap.Int("status", wrapped.statusCode),
				zap.String("code", code),
				zap.Duration("duration", time.Since(start)),
				zap.String("remote_addr", r.RemoteAddr),
			}
			if procedure != "" {
				fields = append(fields, zap.String("procedure", procedure))
			}
			if product := userAgentProduct(r.UserAgent()); product != "" {
				fields = append(fields, zap.String("user_agent_product", product))
			}
			observability.LoggerFor(r.Context(), logger).Log(level, RequestLogMessage, fields...)
		})
	}
}

// requestLineLevel is the level a request line is written at, by its code: an
// error for a failure on the server's side, a warning for a dependency that
// did not answer or a call the server does not serve, and info otherwise; a
// refusal is the caller's doing and has its own line.
func requestLineLevel(code string) zapcore.Level {
	switch code {
	case "internal", "unknown", "data_loss":
		return zapcore.ErrorLevel
	case "unavailable", "deadline_exceeded", "unimplemented":
		return zapcore.WarnLevel
	}
	return zapcore.InfoLevel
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
