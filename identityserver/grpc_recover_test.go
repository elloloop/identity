package identityserver

import (
	"context"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/emptypb"
)

const panicDetail = "secret-detail: index out of range [-1]"

// panickyService is a service whose unary and streaming handlers panic, and
// one that does not, to drive the recovery over a real gRPC connection.
var panickyService = grpc.ServiceDesc{
	ServiceName: "test.Panicky",
	HandlerType: (*any)(nil),
	Methods: []grpc.MethodDesc{
		{MethodName: "Boom", Handler: unaryHandler(func() { panic(panicDetail) })},
		{MethodName: "Fine", Handler: unaryHandler(func() {})},
	},
	Streams: []grpc.StreamDesc{{
		StreamName:    "BoomStream",
		ServerStreams: true,
		Handler:       func(any, grpc.ServerStream) error { panic(panicDetail) },
	}},
}

func unaryHandler(act func()) func(any, context.Context, func(any) error, grpc.UnaryServerInterceptor) (any, error) {
	return func(_ any, _ context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
		if err := dec(new(emptypb.Empty)); err != nil {
			return nil, err
		}
		act()
		return new(emptypb.Empty), nil
	}
}

func recoveringConn(t *testing.T) (*grpc.ClientConn, *observer.ObservedLogs) {
	t.Helper()
	core, logs := observer.New(zap.ErrorLevel)
	server := grpc.NewServer()
	recoveringRegistrar{ServiceRegistrar: server, logger: zap.New(core)}.RegisterService(&panickyService, struct{}{})
	listener := bufconn.Listen(1024 * 1024)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient("passthrough:///recover", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn, logs
}

// A handler that panics is answered with Internal and nothing of the panic,
// the panic is logged on the server, and the server keeps serving.
func TestRecoveringRegistrar_UnaryPanicIsInternalAndServerKeepsServing(t *testing.T) {
	conn, logs := recoveringConn(t)
	ctx := context.Background()

	err := conn.Invoke(ctx, "/test.Panicky/Boom", new(emptypb.Empty), new(emptypb.Empty))
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.NotContains(t, err.Error(), panicDetail, "the client is told nothing of the panic")

	require.Equal(t, 1, logs.Len())
	entry := logs.All()[0]
	assert.Equal(t, "grpc_handler_panic", entry.Message)
	assert.Equal(t, panicDetail, entry.ContextMap()["panic"])
	assert.Equal(t, "test.Panicky/Boom", entry.ContextMap()["procedure"])
	assert.NotEmpty(t, entry.ContextMap()["stack"])

	for range 2 {
		require.NoError(t, conn.Invoke(ctx, "/test.Panicky/Fine", new(emptypb.Empty), new(emptypb.Empty)), "a later call is served")
	}
	assert.Equal(t, codes.Internal, status.Code(conn.Invoke(ctx, "/test.Panicky/Boom", new(emptypb.Empty), new(emptypb.Empty))), "and a second panic is recovered too")
}

func TestRecoveringRegistrar_StreamPanicIsInternalAndServerKeepsServing(t *testing.T) {
	conn, logs := recoveringConn(t)
	ctx := context.Background()

	stream, err := conn.NewStream(ctx, &grpc.StreamDesc{StreamName: "BoomStream", ServerStreams: true}, "/test.Panicky/BoomStream")
	require.NoError(t, err)
	require.NoError(t, stream.SendMsg(new(emptypb.Empty)))
	require.NoError(t, stream.CloseSend())
	err = stream.RecvMsg(new(emptypb.Empty))
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.NotContains(t, err.Error(), panicDetail)
	require.Equal(t, 1, logs.Len())
	assert.Equal(t, "test.Panicky/BoomStream", logs.All()[0].ContextMap()["procedure"])

	require.NoError(t, conn.Invoke(ctx, "/test.Panicky/Fine", new(emptypb.Empty), new(emptypb.Empty)))
}
