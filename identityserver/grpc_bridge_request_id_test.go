package identityserver

import (
	"context"
	"regexp"
	"testing"

	"google.golang.org/grpc/metadata"

	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/observability"
)

// A native gRPC call gets its request id as an HTTP request does: a trusted
// caller's x-request-id is kept, and any other call gets a new one.
func TestGRPCBridge_RequestID(t *testing.T) {
	networks, err := middleware.ParseCIDRs("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	b := &grpcBridge{traceTrust: middleware.TraceTrust{Networks: networks, Proxies: networks}}
	sent := metadata.Pairs("x-request-id", "caller-request-1")
	minted := regexp.MustCompile(`^[0-9a-f]{32}$`)

	for _, tc := range []struct {
		name string
		ctx  context.Context
		keep bool
	}{
		{"trusted caller keeps its id", peerContext("10.0.0.2", sent), true},
		{"untrusted caller gets a new id", peerContext("198.51.100.4", sent), false},
		{"public client behind a trusted proxy gets a new id", peerContext("10.0.0.2", metadata.Pairs("x-request-id", "caller-request-1", "x-forwarded-for", "203.0.113.5")), false},
		{"trusted caller that sent none gets a new id", peerContext("10.0.0.2", nil), false},
		{"no peer gets a new id", metadata.NewIncomingContext(context.Background(), sent), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := observability.RequestIDFromContext(b.withRequestID(tc.ctx))
			if tc.keep {
				if got != "caller-request-1" {
					t.Fatalf("request id = %q, want the caller's", got)
				}
				return
			}
			if !minted.MatchString(got) {
				t.Fatalf("request id = %q, want a minted one", got)
			}
		})
	}
}
