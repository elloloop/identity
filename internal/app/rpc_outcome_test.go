package app

import (
	"context"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnectgen "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
)

// A call the handler refuses is counted under the code the client received,
// over every protocol the server speaks: gRPC and gRPC-Web answer a failed
// call with HTTP 200 and the code in a trailer, which used to be counted ok.
func TestRPCMetrics_CountTheCodeTheClientReceived(t *testing.T) {
	for name, protocol := range map[string][]connect.ClientOption{
		"connect":  nil,
		"grpc":     {connect.WithGRPC()},
		"grpc-web": {connect.WithGRPCWeb()},
	} {
		t.Run(name, func(t *testing.T) {
			handler, reg, stop := buildTestApp(t, newTestConfig())
			defer stop()
			srv := httptest.NewUnstartedServer(handler)
			srv.EnableHTTP2 = true
			srv.StartTLS()
			defer srv.Close()

			client := identityconnectgen.NewIdentityServiceClient(srv.Client(), srv.URL, protocol...)
			_, err := client.PasswordLogin(context.Background(), connect.NewRequest(&identitypb.PasswordLoginRequest{
				Email: "nobody@example.com", Password: "Password-12345678a",
			}))
			if err == nil {
				t.Fatal("PasswordLogin of an unknown account succeeded")
			}
			code := connect.CodeOf(err).String()

			if got := rpcRequests(t, reg, "PasswordLogin", code); got != 1 {
				t.Errorf("identity_rpc_requests_total{code=%q} = %v, want 1", code, got)
			}
			if ok := rpcRequests(t, reg, "PasswordLogin", "ok"); ok != 0 {
				t.Errorf("identity_rpc_requests_total{code=ok} = %v, want 0", ok)
			}
		})
	}
}

// rpcRequests is identity_rpc_requests_total for method and code, 0 when no
// such series exists.
func rpcRequests(t *testing.T, reg *prometheus.Registry, method, code string) float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() != "identity_rpc_requests_total" {
			continue
		}
		for _, m := range family.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}
			if labels["method"] == method && labels["code"] == code {
				return m.GetCounter().GetValue()
			}
		}
	}
	return 0
}
