package identityserver

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"connectrpc.com/connect"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/protoadapt"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
)

// grpcBridge answers the calls of a gRPC server with the HTTP handler: it hands each one over in memory, as a request
// that came from the address of the client. So a call meets the same project, limits, gate and log line whichever way
// it comes, and one door has to be right, not two.
//
// What a client sends beside its message is read as headers are. The token in authorization is verified here; no name
// in the metadata says who calls, also not where an interceptor of the host set it.
type grpcBridge struct {
	handler http.Handler
	// calls hand a call over and read its answer, by the full name of the method.
	calls map[string]*connect.Client[anyMessage, anyMessage]
}

func newGRPCBridge(handler http.Handler) *grpcBridge {
	b := &grpcBridge{handler: handler, calls: map[string]*connect.Client[anyMessage, anyMessage]{}}
	service := identitypb.File_identity_v1_identity_proto.Services().ByName("IdentityService")
	for i := range service.Methods().Len() {
		method := service.Methods().Get(i)
		name := "/" + string(service.FullName()) + "/" + string(method.Name())
		b.calls[name] = connect.NewClient[anyMessage, anyMessage](b, "http://identity"+name,
			connect.WithCodec(anyCodec{}),
			connect.WithAcceptCompression("gzip", nil, nil), // It never leaves the process.
			connect.WithResponseInitializer(func(_ connect.Spec, answer any) error {
				return answer.(*anyMessage).make(method.Output())
			}))
	}
	return b
}

// service describes the contract to a gRPC server, with each call answered by the bridge.
func (b *grpcBridge) service() *grpc.ServiceDesc {
	desc := identitypb.IdentityService_ServiceDesc
	desc.Methods = slices.Clone(desc.Methods)
	for i, generated := range desc.Methods {
		desc.Methods[i].Handler = func(srv any, ctx context.Context, dec func(any) error, host grpc.UnaryServerInterceptor) (any, error) {
			// The generated handler knows the type of the message. It would go on to a method of srv, and goes on here.
			return generated.Handler(srv, ctx, dec, func(ctx context.Context, in any, info *grpc.UnaryServerInfo, _ grpc.UnaryHandler) (any, error) {
				answer := func(ctx context.Context, in any) (any, error) { return b.answer(ctx, info.FullMethod, in) }
				if host == nil {
					return answer(ctx, in)
				}
				return host(ctx, in, info, answer)
			})
		}
	}
	return &desc
}

// answer hands a call over and returns what the handler said.
func (b *grpcBridge) answer(ctx context.Context, name string, in any) (any, error) {
	message, is := in.(proto.Message)
	if !is {
		return nil, status.Errorf(codes.Internal, "%T is no message", in) // An interceptor of the host changed it.
	}
	call := connect.NewRequest(&anyMessage{message})
	headersOf(ctx, call.Header())
	answer, err := b.calls[name].CallUnary(ctx, call)
	if err != nil {
		var refused *connect.Error
		if errors.As(err, &refused) {
			sayWhen(ctx, refused.Meta())
		}
		return nil, toGRPCError(err)
	}
	sayWhen(ctx, answer.Header())
	return answer.Msg.Message, nil
}

// Do serves a request of the client in this process.
func (b *grpcBridge) Do(r *http.Request) (*http.Response, error) {
	asked := r.WithContext(r.Context()) // A copy, as the request is the client's.
	asked.URL, asked.RequestURI = &url.URL{Path: r.URL.Path}, r.URL.Path
	asked.Proto, asked.ProtoMajor, asked.ProtoMinor = "HTTP/2.0", 2, 0
	if from, is := peer.FromContext(r.Context()); is && from.Addr != nil {
		asked.RemoteAddr = from.Addr.String()
	}
	asked.Host = ""
	if sent, _ := metadata.FromIncomingContext(r.Context()); len(sent.Get(":authority")) > 0 {
		asked.Host = sent.Get(":authority")[0]
	}
	answer := &answerInMemory{header: http.Header{}}
	b.handler.ServeHTTP(answer, asked)
	answer.WriteHeader(http.StatusOK) // A handler that wrote nothing.
	return &http.Response{
		Status:     http.StatusText(answer.status),
		StatusCode: answer.status,
		Proto:      asked.Proto, ProtoMajor: asked.ProtoMajor, ProtoMinor: asked.ProtoMinor,
		Header:        answer.header,
		Body:          io.NopCloser(&answer.body),
		ContentLength: int64(answer.body.Len()),
		Request:       r,
	}, nil
}

// answerInMemory keeps what a handler writes.
type answerInMemory struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (a *answerInMemory) Header() http.Header { return a.header }

func (a *answerInMemory) WriteHeader(status int) {
	if a.status == 0 {
		a.status = status
	}
}

func (a *answerInMemory) Write(b []byte) (int, error) {
	a.WriteHeader(http.StatusOK)
	return a.body.Write(b)
}

// protocolNames are the names in the metadata that belong to a protocol and not to a call: the request inside has its
// own.
var protocolNames = []string{
	"accept", "accept-encoding", "connection", "content-encoding", "content-length", "content-type", "host",
	"keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
}

// headersOf writes what a client sent beside its message into the headers of the request inside.
func headersOf(ctx context.Context, headers http.Header) {
	sent, _ := metadata.FromIncomingContext(ctx)
	for name, values := range sent {
		if strings.HasPrefix(name, ":") || strings.HasPrefix(name, "grpc-") || strings.HasPrefix(name, "connect-") ||
			strings.HasSuffix(name, "-bin") || slices.Contains(protocolNames, name) {
			continue
		}
		headers[http.CanonicalHeaderKey(name)] = slices.Clone(values)
	}
}

// sayWhen tells the client when it may ask again, where the answer says so. Nothing else in the headers of an answer is
// for a gRPC client.
func sayWhen(ctx context.Context, answer http.Header) {
	if after := answer.Get("Retry-After"); after != "" {
		// It fails only where the headers are sent already, and nothing sends them before this.
		_ = grpc.SetHeader(ctx, metadata.Pairs("retry-after", after))
	}
}

// anyMessage lets one client carry the messages of every call.
type anyMessage struct{ proto.Message }

// make puts an empty message of a type of the contract into m.
func (m *anyMessage) make(of protoreflect.MessageDescriptor) error {
	kind, err := protoregistry.GlobalTypes.FindMessageByName(of.FullName())
	if err != nil {
		return connect.NewError(connect.CodeInternal, err)
	}
	m.Message = kind.New().Interface()
	return nil
}

// anyCodec writes and reads the message in an anyMessage.
type anyCodec struct{}

func (anyCodec) Name() string { return "proto" }

func (anyCodec) Marshal(m any) ([]byte, error) { return proto.Marshal(m.(*anyMessage).Message) }

func (anyCodec) Unmarshal(b []byte, m any) error { return proto.Unmarshal(b, m.(*anyMessage).Message) }

// toGRPCError says a refusal with the code, the words and the details it has over HTTP.
func toGRPCError(err error) error {
	code := codes.Code(connect.CodeOf(err))
	var refused *connect.Error
	if !errors.As(err, &refused) {
		return status.Error(code, err.Error())
	}
	said := status.New(code, refused.Message())
	for _, detail := range refused.Details() {
		message, err := detail.Value()
		if err != nil {
			continue // A type this program does not know.
		}
		if with, err := said.WithDetails(protoadapt.MessageV1Of(message)); err == nil {
			said = with
		}
	}
	return said.Err()
}
