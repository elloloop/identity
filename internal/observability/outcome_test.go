package observability

import (
	"context"
	"errors"
	"testing"

	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestRequestOutcomeLifecycleAndSanitization(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

	outcome := &RequestOutcome{}
	ctx := WithRequestOutcome(context.Background(), outcome)
	ctx, span := tp.Tracer(InstrumentationName).Start(ctx, "initial")

	SetProcedure(ctx, "/identity.v1.IdentityService/PasswordLogin")
	SetVerifiedCaller(ctx, "svc-a", "user:u1", "project:p1", "user:u1", "")
	SetRefusal(ctx, "permission_denied", "token_project_mismatch")
	MarkRefusalLogged(ctx, "token_project_mismatch")
	SetFault(ctx, "internal", errors.New("db\nfailed\rbad"))
	span.End()

	snap := outcome.Snapshot()
	if snap.Procedure != "/identity.v1.IdentityService/PasswordLogin" {
		t.Fatalf("Procedure = %q", snap.Procedure)
	}
	if !snap.RefusalLogged || snap.RefusalCode != "token_project_mismatch" {
		t.Fatalf("refusal state = (%v, %q)", snap.RefusalLogged, snap.RefusalCode)
	}
	if snap.FaultCause != "db_failed_bad" || snap.ResultCode != "internal" {
		t.Fatalf("fault = (%q, %q)", snap.ResultCode, snap.FaultCause)
	}
	if snap.CallingService != "svc-a" || len(snap.VerifiedCallerIDs) != 2 {
		t.Fatalf("caller = (%q, %v)", snap.CallingService, snap.VerifiedCallerIDs)
	}

	spans := exp.GetSpans()
	if len(spans) != 1 || spans[0].Status.Code != codes.Error || spans[0].Name != "/identity.v1.IdentityService/PasswordLogin" {
		t.Fatalf("unexpected span: %+v", spans)
	}
}
