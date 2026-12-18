package middleware

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
	tracenoop "go.opentelemetry.io/otel/trace/noop"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/observability"
)

const (
	requestIDHeader        = "X-Request-ID"
	maxRequestIDLen        = 128
	maxUserAgentProductLen = 64
	telemetryTracerName    = "github.com/elloloop/identity"
)

// RequestTelemetryConfig configures RequestTelemetryMiddleware.
type RequestTelemetryConfig struct {
	Logger          *zap.Logger
	TracerProvider  trace.TracerProvider
	TrustedCallers  []string
	TrustAllCallers bool
	// ResolveCaller optionally identifies verified non-secret caller details
	// before starting the root span so trusted callers can join inbound traces.
	ResolveCaller func(r *http.Request) (callingService string, verifiedIDs []string, trustKeys []string)
}

// TrustedCallerSet normalizes a slice of trusted service credential names or IDs
// into a fast lookup map.
func TrustedCallerSet(callers []string) map[string]bool {
	if len(callers) == 0 {
		return nil
	}
	out := make(map[string]bool, len(callers))
	for _, c := range callers {
		if c = strings.TrimSpace(c); c != "" {
			out[c] = true
		}
	}
	return out
}

// LoggingMiddleware preserves basic request logging for standalone unit tests.
func LoggingMiddleware(logger *zap.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			wrapped := &responseWriter{ResponseWriter: w, statusCode: http.StatusOK}

			next.ServeHTTP(wrapped, r)

			fields := []zap.Field{
				zap.String("method", observability.SanitizeLogValue(r.Method)),
				zap.String("path", observability.SanitizeLogValue(r.URL.Path)),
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

// RequestTelemetryMiddleware wraps each HTTP request in a server span (joining
// incoming traceparent only for trusted callers and linking untrusted ones on a
// new root trace) and emits one structured completion line plus at most one
// refusal or service-fault line.
func RequestTelemetryMiddleware(cfg RequestTelemetryConfig) func(http.Handler) http.Handler {
	logger := cfg.Logger
	if logger == nil {
		logger = zap.NewNop()
	}
	tp := cfg.TracerProvider
	if tp == nil {
		tp = tracenoop.NewTracerProvider()
	}
	trusted := TrustedCallerSet(cfg.TrustedCallers)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			requestID := extractOrNewRequestID(r)
			outcome := &observability.RequestOutcome{}
			ctx := observability.WithRequestOutcome(r.Context(), outcome)

			var callingService string
			var verifiedIDs []string
			var trustKeys []string
			if cfg.ResolveCaller != nil {
				callingService, verifiedIDs, trustKeys = cfg.ResolveCaller(r)
				if callingService != "" || len(verifiedIDs) > 0 {
					observability.SetVerifiedCaller(ctx, callingService, verifiedIDs...)
				}
			}
			isTrusted := cfg.TrustAllCallers || isTrustedCaller(trusted, callingService, verifiedIDs, trustKeys)

			var callerTraceID string
			ctx, span, callerTraceID := startRequestSpan(ctx, tp, r, callingService, isTrusted, requestID)

			wrapped := &responseWriter{ResponseWriter: w, statusCode: http.StatusOK}
			next.ServeHTTP(wrapped, r.WithContext(ctx))

			emitRequestTelemetry(ctx, logger, span, r, outcome, requestID, callerTraceID, isTrusted, wrapped.statusCode, time.Since(start))
		})
	}
}

func isTrustedCaller(trusted map[string]bool, callingService string, verifiedIDs, trustKeys []string) bool {
	if len(trusted) == 0 {
		return false
	}
	if callingService != "" && trusted[callingService] {
		return true
	}
	for _, id := range verifiedIDs {
		if id != "" && trusted[id] {
			return true
		}
	}
	for _, k := range trustKeys {
		if k != "" && trusted[k] {
			return true
		}
	}
	return false
}

func startRequestSpan(
	ctx context.Context,
	tp trace.TracerProvider,
	r *http.Request,
	callingService string,
	trusted bool,
	requestID string,
) (context.Context, trace.Span, string) {
	prop := otel.GetTextMapPropagator()
	extracted := ctx
	if prop != nil {
		extracted = prop.Extract(ctx, propagation.HeaderCarrier(r.Header))
	}
	remoteSC := trace.SpanContextFromContext(extracted)
	if !remoteSC.IsValid() {
		extracted = propagation.TraceContext{}.Extract(ctx, propagation.HeaderCarrier(r.Header))
		remoteSC = trace.SpanContextFromContext(extracted)
	}
	var callerTraceID string
	if remoteSC.IsValid() && remoteSC.HasTraceID() {
		callerTraceID = remoteSC.TraceID().String()
	}

	urlPath := observability.SanitizeLogValue(r.URL.Path)
	attrs := []attribute.KeyValue{
		attribute.String("http.request.method", observability.SanitizeLogValue(r.Method)),
		attribute.String("url.path", urlPath),
		attribute.String("request.id", requestID),
	}
	if callingService != "" {
		attrs = append(attrs, attribute.String("calling.service", observability.SanitizeLogValue(callingService)))
	}
	if callerTraceID != "" {
		attrs = append(attrs,
			attribute.String("caller.trace_id", callerTraceID),
			attribute.Bool("caller.trace_trusted", trusted),
		)
	}

	opts := []trace.SpanStartOption{
		trace.WithSpanKind(trace.SpanKindServer),
		trace.WithAttributes(attrs...),
	}
	parentCtx := ctx
	switch {
	case remoteSC.IsValid() && trusted:
		parentCtx = extracted
	case remoteSC.IsValid() && !trusted:
		opts = append(opts, trace.WithNewRoot(), trace.WithLinks(trace.Link{SpanContext: remoteSC}))
	default:
		opts = append(opts, trace.WithNewRoot())
	}

	spanName := urlPath
	if spanName == "" {
		spanName = observability.SanitizeLogValue(r.Method)
	}
	newCtx, span := tp.Tracer(telemetryTracerName).Start(parentCtx, spanName, opts...)
	return newCtx, span, callerTraceID
}

func emitRequestTelemetry(
	ctx context.Context,
	logger *zap.Logger,
	span trace.Span,
	r *http.Request,
	outcome *observability.RequestOutcome,
	requestID, callerTraceID string,
	trusted bool,
	statusCode int,
	duration time.Duration,
) {
	if statusCode == 0 {
		statusCode = http.StatusOK
	}
	snap := outcome.Snapshot()
	resultCode := snap.ResultCode
	if resultCode == "" {
		resultCode = httpStatusToResultCode(statusCode)
	}
	refusalCode := snap.RefusalCode
	faultCause := snap.FaultCause
	if refusalCode == "" && faultCause == "" && !snap.FaultLogged && !snap.RefusalLogged {
		if statusCode >= http.StatusInternalServerError {
			faultCause = httpStatusToFaultCause(statusCode)
		} else if statusCode >= http.StatusBadRequest {
			refusalCode = httpStatusToRefusalCode(statusCode)
		}
	}

	callingService := snap.CallingService
	product := cleanLogValue(userAgentProduct(r.UserAgent()))
	if callingService == "" {
		callingService = product
	}

	method := cleanLogValue(r.Method)
	urlPath := cleanLogValue(r.URL.Path)
	remoteAddr := cleanLogValue(r.RemoteAddr)
	requestID = cleanLogValue(requestID)
	callerTraceID = cleanLogValue(callerTraceID)
	callingService = cleanLogValue(callingService)
	proc := cleanLogValue(snap.Procedure)
	faultCause = cleanLogValue(faultCause)
	refusalCode = cleanLogValue(refusalCode)
	resultCode = cleanLogValue(resultCode)
	verifiedCallerIDs := make([]string, len(snap.VerifiedCallerIDs))
	for i, id := range snap.VerifiedCallerIDs {
		verifiedCallerIDs[i] = cleanLogValue(id)
	}

	if span != nil {
		span.SetAttributes(
			attribute.Int("http.response.status_code", statusCode),
			attribute.String("rpc.response.status_code", resultCode),
		)
		if proc != "" {
			span.SetName(proc)
			span.SetAttributes(attribute.String("rpc.method", proc))
		}
		if refusalCode != "" {
			span.SetAttributes(attribute.String("refusal.reason_code", refusalCode))
		}
		if faultCause != "" {
			span.SetStatus(codes.Error, faultCause)
		}
		span.End()
	}

	traceID := cleanLogValue(observability.TraceIDFromContext(ctx))
	if traceID == "" && trusted && callerTraceID != "" {
		traceID = callerTraceID
	}

	fields := make([]zap.Field, 0, 15)
	fields = append(fields,
		observability.TraceContextField(ctx),
		zap.String("method", method),
		zap.String("path", urlPath),
		zap.Int("status", statusCode),
		zap.Duration("duration", duration),
		zap.Int64("duration_ms", duration.Milliseconds()),
		zap.String("remote_addr", remoteAddr),
		zap.String("result_code", resultCode),
		zap.String("request_id", requestID),
		zap.String("calling_service", callingService),
		zap.Strings("verified_caller_ids", verifiedCallerIDs),
	)
	if traceID != "" {
		fields = append(fields, zap.String(observability.TraceIDLogField, traceID))
	}
	if product != "" {
		fields = append(fields, zap.String("user_agent_product", product))
	}
	if proc != "" {
		fields = append(fields, zap.String("rpc.method", proc))
	}
	if callerTraceID != "" && callerTraceID != traceID {
		fields = append(fields, zap.String("caller_trace_id", callerTraceID))
	}

	if faultCause != "" && !snap.FaultLogged {
		errFields := []zap.Field{
			observability.TraceContextField(ctx),
			zap.String("method", method),
			zap.String("path", urlPath),
			zap.String("result_code", resultCode),
			zap.String("request_id", requestID),
			zap.String("cause", faultCause),
			zap.String("calling_service", callingService),
			zap.Strings("verified_caller_ids", verifiedCallerIDs),
		}
		if traceID != "" {
			errFields = append(errFields, zap.String(observability.TraceIDLogField, traceID))
		}
		if proc != "" {
			errFields = append(errFields, zap.String("rpc.method", proc))
		}
		logger.Error("request_error", errFields...)
	} else if refusalCode != "" && !snap.RefusalLogged {
		refFields := []zap.Field{
			observability.TraceContextField(ctx),
			zap.String("method", method),
			zap.String("path", urlPath),
			zap.String("result_code", resultCode),
			zap.String("reason_code", refusalCode),
			zap.String("request_id", requestID),
			zap.String("calling_service", callingService),
			zap.Strings("verified_caller_ids", verifiedCallerIDs),
		}
		if traceID != "" {
			refFields = append(refFields, zap.String(observability.TraceIDLogField, traceID))
		}
		if proc != "" {
			refFields = append(refFields, zap.String("rpc.method", proc))
		}
		logger.Warn("refusal", refFields...)
	}

	logger.Info("request", fields...)
}

func cleanLogValue(s string) string {
	s = observability.SanitizeLogValue(s)
	s = strings.ReplaceAll(s, "\r", "_")
	return strings.ReplaceAll(s, "\n", "_")
}

func extractOrNewRequestID(r *http.Request) string {
	if r != nil {
		if tok := headerToken(r.Header.Get(requestIDHeader), maxRequestIDLen); tok != "" {
			return tok
		}
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "req-" + strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b[:])
}

func httpStatusToResultCode(code int) string {
	switch {
	case code >= 200 && code < 300:
		return "ok"
	case code == http.StatusBadRequest:
		return "invalid_argument"
	case code == http.StatusUnauthorized:
		return "unauthenticated"
	case code == http.StatusForbidden:
		return "permission_denied"
	case code == http.StatusNotFound:
		return "not_found"
	case code == http.StatusConflict:
		return "already_exists"
	case code == http.StatusTooManyRequests:
		return "resource_exhausted"
	case code == http.StatusServiceUnavailable:
		return "unavailable"
	case code >= 500:
		return "internal"
	default:
		return strconv.Itoa(code)
	}
}

func httpStatusToRefusalCode(code int) string {
	switch code {
	case http.StatusBadRequest:
		return "invalid_argument"
	case http.StatusUnauthorized:
		return "unauthenticated"
	case http.StatusForbidden:
		return "permission_denied"
	case http.StatusNotFound:
		return "not_found"
	case http.StatusMethodNotAllowed:
		return "method_not_allowed"
	case http.StatusConflict:
		return "already_exists"
	case http.StatusRequestEntityTooLarge:
		return "request_too_large"
	case http.StatusTooManyRequests:
		return "rate_limited"
	default:
		return "request_refused"
	}
}

func httpStatusToFaultCause(code int) string {
	if text := http.StatusText(code); text != "" {
		return observability.SanitizeLogValue(strings.ToLower(strings.ReplaceAll(text, " ", "_")))
	}
	return "internal"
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

// Write ensures implicit 200 status capture when handlers write directly.
func (rw *responseWriter) Write(b []byte) (int, error) {
	if rw.statusCode == 0 {
		rw.statusCode = http.StatusOK
	}
	return rw.ResponseWriter.Write(b)
}

// Unwrap exposes the underlying ResponseWriter for http.ResponseController.
func (rw *responseWriter) Unwrap() http.ResponseWriter {
	return rw.ResponseWriter
}

// Flush forwards streaming flushes when the underlying writer supports them.
func (rw *responseWriter) Flush() {
	if f, ok := rw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
