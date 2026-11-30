package identityserver_test

import (
	"context"
	"net"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
)

const panicMarker = "x-test-panic"

// A panic below RegisterGRPC, here in a host interceptor that runs before the
// bridge, is answered with Internal and leaves the server serving.
func TestRegisterGRPC_RecoversAPanic(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	grpcSrv := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if md, _ := metadata.FromIncomingContext(ctx); len(md.Get(panicMarker)) > 0 {
			panic("host interceptor failure")
		}
		return handler(ctx, req)
	}))
	newTestServer(t).RegisterGRPC(grpcSrv)
	go func() { _ = grpcSrv.Serve(lis) }()
	t.Cleanup(grpcSrv.Stop)
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	client := identitypb.NewIdentityServiceClient(conn)

	panicking := metadata.AppendToOutgoingContext(context.Background(), panicMarker, "1")
	if _, err := client.LookupUsers(panicking, lookupRequest()); status.Code(err) != codes.Internal {
		t.Fatalf("panicking call: code = %v (%v), want Internal", status.Code(err), err)
	}
	_, err = client.LookupUsers(context.Background(), lookupRequest())
	if code := status.Code(err); code == codes.Internal || code == codes.Unavailable {
		t.Fatalf("a call after the panic: code = %v (%v), want it served", code, err)
	}
}
