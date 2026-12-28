package identityserver

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/types/descriptorpb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/app"
	"github.com/elloloop/identity/internal/middleware"
)

const updateProfile = "/identity.v1.IdentityService/UpdateProfile"

// overGRPC serves handler to a gRPC client, the way a host does it with RegisterGRPC.
func overGRPC(t *testing.T, handler http.Handler, options ...grpc.ServerOption) identitypb.IdentityServiceClient {
	t.Helper()
	return identitypb.NewIdentityServiceClient(dialOverGRPC(t, handler, options...))
}

func dialOverGRPC(t *testing.T, handler http.Handler, options ...grpc.ServerOption) *grpc.ClientConn {
	t.Helper()
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer(options...)
	(&Server{built: &app.Built{Handler: handler}, logger: zap.NewNop()}).RegisterGRPC(server)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient("passthrough:///identity", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// profiles answers UpdateProfile, and none of the other calls.
type profiles struct {
	identityv1connect.UnimplementedIdentityServiceHandler
	update func(context.Context, *connect.Request[identitypb.UpdateProfileRequest]) (*connect.Response[identitypb.UpdateProfileResponse], error)
}

func (p profiles) UpdateProfile(ctx context.Context, asked *connect.Request[identitypb.UpdateProfileRequest]) (*connect.Response[identitypb.UpdateProfileResponse], error) {
	if p.update == nil {
		return connect.NewResponse(&identitypb.UpdateProfileResponse{User: &identitypb.User{Name: asked.Msg.Name}}), nil
	}
	return p.update(ctx, asked)
}

func served(p profiles) http.Handler {
	_, handler := identityv1connect.NewIdentityServiceHandler(p)
	return handler
}

func TestACallOverGRPCIsARequestOfItsClient(t *testing.T) {
	var asked *http.Request
	var headers http.Header
	client := overGRPC(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked, headers = r, r.Header.Clone()
		served(profiles{}).ServeHTTP(w, r)
	}))

	answer, err := client.UpdateProfile(metadata.NewOutgoingContext(t.Context(), metadata.Pairs(
		"authorization", "Bearer token", "x-project-key", "pk_1", "x-forwarded-for", "203.0.113.7", "x-forwarded-for", "198.51.100.4",
	)), &identitypb.UpdateProfileRequest{Name: "Ada"})
	require.NoError(t, err)
	require.Equal(t, "Ada", answer.User.Name)
	require.Equal(t, http.MethodPost, asked.Method)
	require.Equal(t, updateProfile, asked.URL.String(), "no host: the address inside the process is nobody's")
	require.Equal(t, updateProfile, asked.RequestURI)
	require.Equal(t, "identity", asked.Host, "the name the client dialed")
	require.Equal(t, "bufconn", asked.RemoteAddr, "the address the client came from")
	require.Equal(t, "Bearer token", headers.Get("Authorization"))
	require.Equal(t, "pk_1", headers.Get("X-Project-Key"))
	require.Equal(t, []string{"203.0.113.7", "198.51.100.4"}, headers.Values("X-Forwarded-For"))
	require.Equal(t, "application/proto", headers.Get("Content-Type"))
}

func TestTheHeadersOfACallOverGRPC(t *testing.T) {
	for name, passes := range map[string]bool{
		"authorization": true, "x-project-key": true, "x-assurance-token": true, "user-agent": true, "traceparent": true,
		":authority": false, "grpc-timeout": false, "connect-timeout-ms": false, "secret-bin": false,
		"content-type": false, "content-length": false, "content-encoding": false, "transfer-encoding": false,
		"accept-encoding": false, "host": false, "connection": false, "te": false,
	} {
		headers := http.Header{}
		headersOf(metadata.NewIncomingContext(t.Context(), metadata.MD{name: {"said"}}), headers)
		if passes {
			require.Equal(t, http.Header{http.CanonicalHeaderKey(name): {"said"}}, headers, name)
		} else {
			require.Empty(t, headers, name)
		}
	}
	headers := http.Header{}
	headersOf(t.Context(), headers)
	require.Empty(t, headers, "a call with no metadata")
}

func TestTheAddressOfACallOverGRPC(t *testing.T) {
	_, proxies, err := net.ParseCIDR("10.0.0.0/8")
	require.NoError(t, err)
	var seen string
	bridge := newGRPCBridge(middleware.ClientIPMiddleware([]*net.IPNet{proxies})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Get(middleware.ClientIPHeader)
		served(profiles{}).ServeHTTP(w, r)
	})))
	for _, c := range []struct {
		name, from string
		sent       metadata.MD
		want       string
	}{
		{"straight to us", "198.51.100.4", nil, "198.51.100.4"},
		{"through our proxy", "10.1.2.3", metadata.Pairs("x-forwarded-for", "203.0.113.7"), "203.0.113.7"},
		{"a client that claims another address", "198.51.100.4", metadata.Pairs("x-forwarded-for", "203.0.113.7"), "198.51.100.4"},
		{"a client that writes our own header", "198.51.100.4", metadata.Pairs(middleware.ClientIPHeader, "203.0.113.7"), "198.51.100.4"},
	} {
		ctx := peer.NewContext(metadata.NewIncomingContext(t.Context(), c.sent), &peer.Peer{Addr: &net.TCPAddr{IP: net.ParseIP(c.from), Port: 5000}})
		_, err := bridge.answer(ctx, updateProfile, &identitypb.UpdateProfileRequest{})
		require.NoError(t, err, c.name)
		require.Equal(t, c.want, seen, c.name)
	}
}

// fromOneAddress says whose request it is, as the server does in front of its limits: a limit counts by the address.
func fromOneAddress(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set(middleware.ClientIPHeader, "203.0.113.7")
		next.ServeHTTP(w, r)
	})
}

func TestARefusalOverGRPC(t *testing.T) {
	limit := []middleware.PathLimit{{PathPrefix: updateProfile, Limiter: middleware.NewFixedWindowLimiter(time.Minute, 1, 100), Tag: "profile"}}
	refuses := func(err error) http.Handler {
		return served(profiles{update: func(context.Context, *connect.Request[identitypb.UpdateProfileRequest]) (*connect.Response[identitypb.UpdateProfileResponse], error) {
			return nil, err
		}})
	}
	detailed := connect.NewError(connect.CodeFailedPrecondition, errors.New("say when you were born"))
	detail, err := connect.NewErrorDetail(&identitypb.DOBRequiredDetails{CompletionToken: "ticket"})
	require.NoError(t, err)
	detailed.AddDetail(detail)
	late := connect.NewError(connect.CodeResourceExhausted, errors.New("too many codes"))
	late.Meta().Set("Retry-After", "42")

	for _, c := range []struct {
		name    string
		handler http.Handler
		calls   int
		code    codes.Code
		words   string
		after   []string
		details int
	}{
		{"with details", refuses(detailed), 1, codes.FailedPrecondition, "say when you were born", nil, 1},
		{"with a time", refuses(late), 1, codes.ResourceExhausted, "too many codes", []string{"42"}, 0},
		{"by a limit in front of the gate", fromOneAddress(middleware.RateLimitMiddleware(limit, time.Now, nil)(served(profiles{}))), 2, codes.ResourceExhausted, "rate limit exceeded", []string{"60"}, 0},
		{"of a handler that panics", middleware.RecoverMiddleware(nil)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("a secret") })), 1, codes.Internal, "internal error", nil, 0},
		{"of a panic nobody caught", http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("a secret") }), 1, codes.Internal, "internal error", nil, 0},
		{"of a call nobody serves", served(profiles{update: nil}), 0, codes.Unimplemented, "identity.v1.IdentityService.ListUsers is not implemented", nil, 0},
		{"of a handler that says nothing", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), 1, codes.Unknown, "", nil, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			client, sent := overGRPC(t, c.handler), metadata.MD{}
			var err error
			for range c.calls {
				_, err = client.UpdateProfile(t.Context(), &identitypb.UpdateProfileRequest{}, grpc.Header(&sent))
			}
			if c.calls == 0 {
				_, err = client.ListUsers(t.Context(), &identitypb.ListUsersRequest{})
			}
			said := status.Convert(err)
			require.Equal(t, c.code, said.Code(), said.Message())
			if c.words != "" {
				require.Equal(t, c.words, said.Message())
			}
			require.Equal(t, c.after, sent.Get("retry-after"))
			require.Len(t, said.Details(), c.details)
			if c.details > 0 {
				require.Equal(t, "ticket", said.Details()[0].(*identitypb.DOBRequiredDetails).CompletionToken)
			}
		})
	}
}

func TestACallOverGRPCEndsWithItsClient(t *testing.T) {
	ended := make(chan error, 1)
	client := overGRPC(t, served(profiles{update: func(ctx context.Context, _ *connect.Request[identitypb.UpdateProfileRequest]) (*connect.Response[identitypb.UpdateProfileResponse], error) {
		<-ctx.Done()
		ended <- ctx.Err()
		return nil, ctx.Err()
	}}))
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	_, err := client.UpdateProfile(ctx, &identitypb.UpdateProfileRequest{})
	require.Equal(t, codes.DeadlineExceeded, status.Code(err))
	require.Error(t, <-ended, "the handler heard that nobody waits any more")
}

func TestAnInterceptorOfTheHost(t *testing.T) {
	change := func(to any) grpc.ServerOption {
		return grpc.UnaryInterceptor(func(ctx context.Context, in any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
			if info.FullMethod != updateProfile {
				return nil, status.Error(codes.Aborted, info.FullMethod)
			}
			if to != nil {
				in = to
			}
			return handler(ctx, in)
		})
	}
	for _, c := range []struct {
		name string
		to   any
		code codes.Code
		want string
	}{
		{"lets the message through", nil, codes.OK, "Ada"},
		{"changes it", &identitypb.UpdateProfileRequest{Name: "Grace"}, codes.OK, "Grace"},
		{"makes something else of it", "no message", codes.Internal, ""},
	} {
		answer, err := overGRPC(t, served(profiles{}), change(c.to)).UpdateProfile(t.Context(), &identitypb.UpdateProfileRequest{Name: "Ada"})
		require.Equal(t, c.code, status.Code(err), c.name)
		require.Equal(t, c.want, answer.GetUser().GetName(), c.name)
	}
}

func TestAMessageOfATypeNobodyKnows(t *testing.T) {
	file, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{
		Name: new("nobody.proto"), Syntax: new("proto3"), MessageType: []*descriptorpb.DescriptorProto{{Name: new("Nobody")}},
	}, nil)
	require.NoError(t, err)
	err = (&anyMessage{}).make(file.Messages().Get(0))
	require.Equal(t, connect.CodeInternal, connect.CodeOf(err))
}
