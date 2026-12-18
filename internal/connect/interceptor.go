package connect

import (
	"context"
	"errors"
	"strings"

	"connectrpc.com/connect"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	tracenoop "go.opentelemetry.io/otel/trace/noop"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/observability"
)

const connectTracerName = "github.com/elloloop/identity/connect"

// NewOutcomeInterceptor records Connect procedure names, outcomes, fixed
// refusal reason codes, and service-fault causes on the request outcome and
// active trace span. When invoked directly without outer HTTP telemetry
// middleware, it starts a fallback server span on tp.
func NewOutcomeInterceptor(tp trace.TracerProvider) connect.Interceptor {
	if tp == nil {
		tp = tracenoop.NewTracerProvider()
	}
	return &outcomeInterceptor{tp: tp}
}

type outcomeInterceptor struct {
	tp trace.TracerProvider
}

func (i *outcomeInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		proc := req.Spec().Procedure
		var span trace.Span
		if !trace.SpanFromContext(ctx).SpanContext().IsValid() {
			ctx, span = i.tp.Tracer(connectTracerName).Start(ctx, proc,
				trace.WithSpanKind(trace.SpanKindServer),
				trace.WithAttributes(attribute.String("rpc.method", proc)),
			)
			defer span.End()
		}
		observability.SetProcedure(ctx, proc)
		resp, err := next(ctx, req)
		recordRPCOutcome(ctx, span, err)
		return resp, err
	}
}

func (i *outcomeInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (i *outcomeInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		proc := conn.Spec().Procedure
		var span trace.Span
		if !trace.SpanFromContext(ctx).SpanContext().IsValid() {
			ctx, span = i.tp.Tracer(connectTracerName).Start(ctx, proc,
				trace.WithSpanKind(trace.SpanKindServer),
				trace.WithAttributes(attribute.String("rpc.method", proc)),
			)
			defer span.End()
		}
		observability.SetProcedure(ctx, proc)
		err := next(ctx, conn)
		recordRPCOutcome(ctx, span, err)
		return err
	}
}

func recordRPCOutcome(ctx context.Context, fallbackSpan trace.Span, err error) {
	if err == nil {
		observability.SetResult(ctx, "ok")
		return
	}
	code := connect.CodeOf(err)
	resultCode := code.String()
	if isServiceFaultCode(code) {
		observability.SetFault(ctx, resultCode, err)
		if fallbackSpan != nil {
			fallbackSpan.RecordError(err)
			fallbackSpan.SetStatus(codes.Error, observability.SanitizeLogValue(err.Error()))
		}
		return
	}
	reasonCode := extractConnectRefusalReason(err, code)
	observability.SetRefusal(ctx, resultCode, reasonCode)
	if fallbackSpan != nil {
		fallbackSpan.SetAttributes(attribute.String("refusal.reason_code", reasonCode))
	}
}

func isServiceFaultCode(code connect.Code) bool {
	switch code {
	case connect.CodeInternal, connect.CodeUnavailable, connect.CodeUnknown, connect.CodeDataLoss:
		return true
	default:
		return false
	}
}

func extractConnectRefusalReason(err error, code connect.Code) string {
	var cerr *connect.Error
	if errors.As(err, &cerr) {
		for _, detail := range cerr.Details() {
			msg, decErr := detail.Value()
			if decErr != nil || msg == nil {
				continue
			}
			switch d := msg.(type) {
			case *identitypb.TenantSelectionRefusedDetails:
				return strings.ToLower(d.GetReason().String())
			case *identitypb.ManagedAccountRefusedDetails:
				return strings.ToLower(d.GetReason().String())
			case *identitypb.DOBRequiredDetails:
				return "dob_required"
			case *identitypb.RecoveryHoldDetails:
				return "recovery_hold"
			case *identitypb.PasswordChangeRequiredDetails:
				return "password_change_required"
			}
		}
	}
	if code == connect.CodeUnimplemented {
		return "feature_disabled"
	}
	return code.String()
}
