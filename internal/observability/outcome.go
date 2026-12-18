package observability

import (
	"context"
	"slices"
	"strings"
	"sync"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	"go.uber.org/zap"

	jwtpkg "github.com/elloloop/identity/pkg/jwt"
)

type outcomeCtxKey struct{}

// RequestOutcome records per-request RPC procedure, outcome, refusal reason,
// fault cause, and verified non-secret caller identities across middleware and
// handler layers so request logs and spans report one consistent view.
type RequestOutcome struct {
	mu                sync.Mutex
	Procedure         string
	ResultCode        string
	RefusalCode       string
	RefusalLogged     bool
	FaultLogged       bool
	FaultCause        string
	CallingService    string
	VerifiedCallerIDs []string
}

// RequestOutcomeSnapshot is an immutable point-in-time copy of RequestOutcome.
type RequestOutcomeSnapshot struct {
	Procedure         string
	ResultCode        string
	RefusalCode       string
	RefusalLogged     bool
	FaultLogged       bool
	FaultCause        string
	CallingService    string
	VerifiedCallerIDs []string
}

// WithRequestOutcome returns ctx carrying outcome.
func WithRequestOutcome(ctx context.Context, outcome *RequestOutcome) context.Context {
	if outcome == nil {
		return ctx
	}
	return context.WithValue(ctx, outcomeCtxKey{}, outcome)
}

// OutcomeFromContext returns the active RequestOutcome attached to ctx, or nil.
func OutcomeFromContext(ctx context.Context) *RequestOutcome {
	if ctx == nil {
		return nil
	}
	o, _ := ctx.Value(outcomeCtxKey{}).(*RequestOutcome)
	return o
}

// Snapshot returns a thread-safe copy of RequestOutcome.
func (o *RequestOutcome) Snapshot() RequestOutcomeSnapshot {
	if o == nil {
		return RequestOutcomeSnapshot{}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return RequestOutcomeSnapshot{
		Procedure:         o.Procedure,
		ResultCode:        o.ResultCode,
		RefusalCode:       o.RefusalCode,
		RefusalLogged:     o.RefusalLogged,
		FaultLogged:       o.FaultLogged,
		FaultCause:        o.FaultCause,
		CallingService:    o.CallingService,
		VerifiedCallerIDs: slices.Clone(o.VerifiedCallerIDs),
	}
}

// SetProcedure records the RPC procedure name on the active RequestOutcome and span.
func SetProcedure(ctx context.Context, proc string) {
	proc = SanitizeLogValue(proc)
	if proc == "" {
		return
	}
	if o := OutcomeFromContext(ctx); o != nil {
		o.mu.Lock()
		o.Procedure = proc
		o.mu.Unlock()
	}
	if sp := trace.SpanFromContext(ctx); sp.IsRecording() {
		sp.SetName(proc)
		sp.SetAttributes(attribute.String("rpc.method", proc))
	}
}

// SetResult records a non-error RPC completion result code.
func SetResult(ctx context.Context, resultCode string) {
	if o := OutcomeFromContext(ctx); o != nil && resultCode != "" {
		o.mu.Lock()
		o.ResultCode = SanitizeLogValue(resultCode)
		o.mu.Unlock()
	}
}

// MarkRefusalLogged records that a structured refusal line (auth_refused / rpc_refused)
// has already been written for this request and tags reason on the active span.
func MarkRefusalLogged(ctx context.Context, reasonCode string) {
	reasonCode = SanitizeLogValue(reasonCode)
	if o := OutcomeFromContext(ctx); o != nil {
		o.mu.Lock()
		o.RefusalLogged = true
		if reasonCode != "" {
			o.RefusalCode = reasonCode
		}
		o.mu.Unlock()
	}
	if reasonCode != "" {
		if sp := trace.SpanFromContext(ctx); sp.IsRecording() {
			sp.SetAttributes(attribute.String("refusal.reason_code", reasonCode))
		}
	}
}

// SetRefusal records a fixed refusal reason code and result code for the active request.
func SetRefusal(ctx context.Context, resultCode, reasonCode string) {
	resultCode = SanitizeLogValue(resultCode)
	reasonCode = SanitizeLogValue(reasonCode)
	if o := OutcomeFromContext(ctx); o != nil {
		o.mu.Lock()
		if resultCode != "" {
			o.ResultCode = resultCode
		}
		if o.RefusalCode == "" && reasonCode != "" {
			o.RefusalCode = reasonCode
		}
		o.mu.Unlock()
	}
	if reasonCode != "" {
		if sp := trace.SpanFromContext(ctx); sp.IsRecording() {
			sp.SetAttributes(attribute.String("refusal.reason_code", reasonCode))
		}
	}
}

// SetFault records a service-side internal error cause on the active request and span.
func SetFault(ctx context.Context, resultCode string, err error) {
	setFault(ctx, resultCode, err, false)
}

// MarkFaultLogged records a service-side fault when an explicit error log line
// (such as http_handler_panic or scim_*_unavailable) has already been emitted.
func MarkFaultLogged(ctx context.Context, resultCode string, err error) {
	setFault(ctx, resultCode, err, true)
}

func setFault(ctx context.Context, resultCode string, err error, logged bool) {
	resultCode = SanitizeLogValue(resultCode)
	cause := "internal error"
	if err != nil {
		if sanitized := SanitizeLogValue(err.Error()); sanitized != "" {
			cause = sanitized
		}
	}
	if o := OutcomeFromContext(ctx); o != nil {
		o.mu.Lock()
		if resultCode != "" {
			o.ResultCode = resultCode
		}
		o.FaultCause = cause
		if logged {
			o.FaultLogged = true
		}
		o.mu.Unlock()
	}
	if sp := trace.SpanFromContext(ctx); sp.IsRecording() {
		if err != nil {
			sp.RecordError(err)
		}
		sp.SetStatus(codes.Error, cause)
	}
}

// SetVerifiedCaller appends non-secret verified caller IDs and sets callingService
// if provided and not yet set.
func SetVerifiedCaller(ctx context.Context, callingService string, ids ...string) {
	o := OutcomeFromContext(ctx)
	if o == nil {
		return
	}
	callingService = SanitizeLogValue(callingService)
	o.mu.Lock()
	defer o.mu.Unlock()
	if callingService != "" && o.CallingService == "" {
		o.CallingService = callingService
	}
	for _, id := range ids {
		id = SanitizeLogValue(id)
		if id == "" || slices.Contains(o.VerifiedCallerIDs, id) {
			continue
		}
		o.VerifiedCallerIDs = append(o.VerifiedCallerIDs, id)
	}
}

// VerifiedIDsFromJWT returns non-secret verified caller identifiers and
// trace-trust lookup keys derived from verified access token claims.
func VerifiedIDsFromJWT(claims *jwtpkg.Claims) (verifiedIDs, trustKeys []string) {
	if claims == nil {
		return nil, nil
	}
	if claims.Sub != "" {
		subID := "user:" + claims.Sub
		verifiedIDs = append(verifiedIDs, subID)
		trustKeys = append(trustKeys, claims.Sub, subID)
	}
	if claims.Project != "" {
		projID := "project:" + claims.Project
		verifiedIDs = append(verifiedIDs, projID)
		trustKeys = append(trustKeys, claims.Project, projID)
	}
	if claims.Tenant != "" {
		verifiedIDs = append(verifiedIDs, "tenant:"+claims.Tenant)
	}
	if claims.SID != "" {
		verifiedIDs = append(verifiedIDs, "session:"+claims.SID)
	}
	return verifiedIDs, trustKeys
}

// RecordVerifiedJWTCaller records verified non-secret IDs from verified JWT claims.
func RecordVerifiedJWTCaller(ctx context.Context, claims *jwtpkg.Claims) {
	if claims == nil {
		return
	}
	ids, _ := VerifiedIDsFromJWT(claims)
	SetVerifiedCaller(ctx, "", ids...)
}

// LogContext returns a minimal background context carrying only ctx's active
// trace SpanContext so OTel zap log bridges attach trace/span IDs without
// exposing request-scoped structs or configuration through log fields.
func LogContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	sc := trace.SpanFromContext(ctx).SpanContext()
	if !sc.IsValid() {
		return context.Background()
	}
	return trace.ContextWithSpanContext(context.Background(), sc)
}

// TraceContextField returns a zap field carrying only the active SpanContext for
// OTel log bridging without passing request context values into log sinks.
func TraceContextField(ctx context.Context) zap.Field {
	return zap.Any("context", LogContext(ctx))
}

// SanitizeLogValue replaces control characters and newlines and caps length at 256 bytes.
func SanitizeLogValue(s string) string {
	const maxLen = 256
	if len(s) > maxLen {
		s = s[:maxLen]
	}
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '_'
		}
		return r
	}, s)
	s = strings.ReplaceAll(s, "\r", "_")
	return strings.ReplaceAll(s, "\n", "_")
}
