package identityserver

import (
	"context"
	"runtime/debug"

	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// errInternal is what a client is told of a handler that panicked: nothing
// about the panic.
var errInternal = status.Error(codes.Internal, "internal error")

// recoveringRegistrar registers services on the host's registrar with every
// handler wrapped to recover a panic. The host owns the *grpc.Server and its
// interceptors, so identity cannot install a recovery interceptor of its own;
// without this a handler panic would take the whole host process down, where
// the HTTP surface answers it with a logged 500 (middleware.RecoverMiddleware).
// The wrapper sits outside the host's interceptors as well, so it also answers
// for a panic in one of them.
type recoveringRegistrar struct {
	grpc.ServiceRegistrar
	logger *zap.Logger
}

func (r recoveringRegistrar) RegisterService(desc *grpc.ServiceDesc, impl any) {
	wrapped := *desc
	wrapped.Methods = make([]grpc.MethodDesc, len(desc.Methods))
	for i, m := range desc.Methods {
		wrapped.Methods[i] = grpc.MethodDesc{MethodName: m.MethodName, Handler: r.recoverUnary(desc.ServiceName, m)}
	}
	wrapped.Streams = make([]grpc.StreamDesc, len(desc.Streams))
	for i, s := range desc.Streams {
		wrapped.Streams[i] = s
		wrapped.Streams[i].Handler = r.recoverStream(desc.ServiceName, s)
	}
	r.ServiceRegistrar.RegisterService(&wrapped, impl)
}

func (r recoveringRegistrar) recoverUnary(service string, m grpc.MethodDesc) func(any, context.Context, func(any) error, grpc.UnaryServerInterceptor) (any, error) {
	return func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (resp any, err error) {
		defer r.recoverPanic(service+"/"+m.MethodName, &err)
		return m.Handler(srv, ctx, dec, interceptor)
	}
}

func (r recoveringRegistrar) recoverStream(service string, s grpc.StreamDesc) grpc.StreamHandler {
	return func(srv any, stream grpc.ServerStream) (err error) {
		defer r.recoverPanic(service+"/"+s.StreamName, &err)
		return s.Handler(srv, stream)
	}
}

// recoverPanic turns a panic into errInternal and logs it, with its stack,
// server-side only.
func (r recoveringRegistrar) recoverPanic(procedure string, err *error) {
	rec := recover()
	if rec == nil {
		return
	}
	r.logger.Error("grpc_handler_panic",
		zap.Any("panic", rec),
		zap.String("procedure", procedure),
		zap.ByteString("stack", debug.Stack()),
	)
	*err = errInternal
}
