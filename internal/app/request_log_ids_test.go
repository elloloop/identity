package app

import (
	"context"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnectgen "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/repo/memory"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// Every line identity writes while serving a request carries that request's
// ids: a trusted caller can find all of them, the middleware's refusal and the
// service's alike, by the trace and request id it sent.
func TestRequestLogLines_CarryTheRequestsIDs(t *testing.T) {
	tp := sdktrace.NewTracerProvider(sdktrace.WithSampler(sdktrace.NeverSample()))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
	prevTP := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	t.Cleanup(func() { otel.SetTracerProvider(prevTP) })

	core, logs := observer.New(zapcore.DebugLevel)
	cfg := newTestConfig()
	cfg.TraceTrustedNetworks = "127.0.0.0/8,::1/128"
	repo := memory.New()
	built, err := New(Deps{
		Config:             cfg,
		Logger:             zap.New(core),
		Signer:             jwttest.NewSigner(t, "log-ids"),
		Repo:               repo,
		DB:                 repo,
		TOTPKey:            []byte("01234567890123456789012345678901"),
		TOTPRecoveryPepper: []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH"),
		MetricsRegistry:    prometheus.NewRegistry(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	built.Start()
	t.Cleanup(built.Stop)
	srv := httptest.NewServer(built.Handler)
	t.Cleanup(srv.Close)
	client := identityconnectgen.NewIdentityServiceClient(srv.Client(), srv.URL)

	for _, tc := range []struct {
		name, traceID, requestID string
		call                     func(context.Context, callerIDs) error
		wantMessage              string
	}{
		{
			name: "middleware refusal", traceID: "4bf92f3577b34da6a3ce929d0e0e4736", requestID: "caller-request-1",
			wantMessage: "auth_refused",
			call: func(ctx context.Context, h callerIDs) error {
				req := connect.NewRequest(&identitypb.ListMyTenantsRequest{})
				h.apply(req.Header())
				req.Header().Set("Authorization", "Bearer not-a-token")
				_, err := client.ListMyTenants(ctx, req)
				return err
			},
		},
		{
			name: "service refusal", traceID: "5bf92f3577b34da6a3ce929d0e0e4737", requestID: "caller-request-2",
			wantMessage: "rpc_refused",
			call: func(ctx context.Context, h callerIDs) error {
				req := connect.NewRequest(&identitypb.RefreshTokenRequest{RefreshToken: "not-a-refresh-token"})
				h.apply(req.Header())
				_, err := client.RefreshToken(ctx, req)
				return err
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := logs.Len()
			if err := tc.call(context.Background(), callerIDs{traceID: tc.traceID, requestID: tc.requestID}); err == nil {
				t.Fatal("the call succeeded; want it refused")
			}
			lines := logs.All()[before:]
			messages := map[string]bool{}
			for _, line := range lines {
				messages[line.Message] = true
				fields := line.ContextMap()
				if fields[observability.TraceIDLogField] != tc.traceID || fields[observability.RequestIDLogField] != tc.requestID {
					t.Errorf("line %q carries trace %v request %v, want %s %s",
						line.Message, fields[observability.TraceIDLogField], fields[observability.RequestIDLogField], tc.traceID, tc.requestID)
				}
			}
			if !messages[tc.wantMessage] || !messages["request"] {
				t.Errorf("lines %v, want %s and the request line", messages, tc.wantMessage)
			}
		})
	}
}

type callerIDs struct{ traceID, requestID string }

func (h callerIDs) apply(header interface{ Set(string, string) }) {
	header.Set("Traceparent", "00-"+h.traceID+"-00f067aa0ba902b7-01")
	header.Set("X-Request-ID", h.requestID)
}
