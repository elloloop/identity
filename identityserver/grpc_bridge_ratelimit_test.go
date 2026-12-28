package identityserver_test

import (
	"context"
	"encoding/base64"
	"net"
	"net/http/httptest"
	"strconv"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnectgen "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/app"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/middleware"
)

// serveGRPC registers srv on a loopback *grpc.Server and returns a client.
func serveGRPC(t *testing.T, srv *identityserver.Server) identitypb.IdentityServiceClient {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	grpcSrv := grpc.NewServer()
	srv.RegisterGRPC(grpcSrv)
	serveErr := make(chan error, 1)
	go func() { serveErr <- grpcSrv.Serve(lis) }()
	t.Cleanup(func() {
		grpcSrv.GracefulStop()
		if err := <-serveErr; err != nil {
			t.Errorf("grpc Serve: %v", err)
		}
	})
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return identitypb.NewIdentityServiceClient(conn)
}

func lookupRequest() *identitypb.LookupUsersRequest {
	return &identitypb.LookupUsersRequest{Emails: []string{"a@example.com"}}
}

// These calls carry no credential, so an admitted LookupUsers is
// UNAUTHENTICATED; the throttle runs before anything asks who calls, so an
// over-quota call is RESOURCE_EXHAUSTED instead, carrying the configured
// window as its retry-after — the gRPC counterpart of the HTTP 429.
func TestRegisterGRPC_LookupUsersThrottled(t *testing.T) {
	t.Parallel()
	srv := newTestServerWith(t, func(c *config.Config) {
		c.RateLimitDirectoryPerIP = 2
		c.RateLimitWindowSeconds = 45
	}, nil)
	client := serveGRPC(t, srv)

	for i := range 2 {
		// A client cannot buy a fresh budget by claiming another address:
		// its peer is not a trusted proxy, so x-forwarded-for is ignored.
		ctx := metadata.AppendToOutgoingContext(context.Background(), "x-forwarded-for", "198.51.100."+strconv.Itoa(i+1))
		_, err := client.LookupUsers(ctx, lookupRequest())
		if got := status.Code(err); got != codes.Unauthenticated {
			t.Fatalf("call %d: code = %v (%v), want Unauthenticated, as it has no credential", i+1, got, err)
		}
	}

	var header metadata.MD
	_, err := client.LookupUsers(context.Background(), lookupRequest(), grpc.Header(&header))
	if got := status.Code(err); got != codes.ResourceExhausted {
		t.Fatalf("over quota: code = %v (%v), want ResourceExhausted", got, err)
	}
	if got := header.Get("retry-after"); len(got) != 1 || got[0] != "45" {
		t.Fatalf("retry-after = %v, want [45]", got)
	}

	// The limit is LookupUsers' alone: other RPCs on the bridge are untouched.
	if _, err := client.PasswordSignup(context.Background(), &identitypb.PasswordSignupRequest{
		Email: "after-throttle@example.com", Password: "Password-12345678a",
	}); err != nil {
		t.Fatalf("PasswordSignup after the directory throttle: %v", err)
	}
}

// MatchTenantMemberPhones is throttled on the bridge from its own per-IP
// budget, before anything asks who calls: an admitted call is told that it
// has no credential (UNAUTHENTICATED), an over-quota one is
// RESOURCE_EXHAUSTED, and LookupUsers keeps its own budget meanwhile.
func TestRegisterGRPC_MatchTenantMemberPhonesThrottled(t *testing.T) {
	t.Parallel()
	srv := newTestServerWith(t, func(c *config.Config) {
		c.RateLimitDirectoryPerIP = 1
		c.RateLimitWindowSeconds = 30
	}, nil)
	client := serveGRPC(t, srv)
	req := &identitypb.MatchTenantMemberPhonesRequest{TenantId: "t-acme", PhoneNumberHashes: [][]byte{make([]byte, 32)}}

	if _, err := client.MatchTenantMemberPhones(context.Background(), req); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("first call: %v, want Unauthenticated, as it has no credential", err)
	}
	var header metadata.MD
	_, err := client.MatchTenantMemberPhones(context.Background(), req, grpc.Header(&header))
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("over quota: %v, want ResourceExhausted", err)
	}
	if got := header.Get("retry-after"); len(got) != 1 || got[0] != "30" {
		t.Fatalf("retry-after = %v, want [30]", got)
	}
	if _, err := client.LookupUsers(context.Background(), lookupRequest()); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("LookupUsers after the phone match spent its budget: %v, want Unauthenticated, as it has no credential", err)
	}
}

// HTTP and native gRPC draw on one directory budget per client IP: calls on
// either surface count against the same limiter, so serving both does not
// double what one caller may spend.
func TestRegisterGRPC_LookupUsersSharesHTTPBudget(t *testing.T) {
	t.Parallel()
	srv := newTestServerWith(t, func(c *config.Config) {
		c.RateLimitDirectoryPerIP = 2
	}, nil)
	httpSrv := httptest.NewServer(srv.Handler())
	t.Cleanup(httpSrv.Close)
	httpClient := identityconnectgen.NewIdentityServiceClient(httpSrv.Client(), httpSrv.URL)
	grpcClient := serveGRPC(t, srv)

	if _, err := httpClient.LookupUsers(context.Background(), connect.NewRequest(lookupRequest())); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("HTTP call: %v, want Unauthenticated, as it has no credential", err)
	}
	if _, err := grpcClient.LookupUsers(context.Background(), lookupRequest()); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("gRPC call: %v, want Unauthenticated, as it has no credential", err)
	}
	_, err := grpcClient.LookupUsers(context.Background(), lookupRequest())
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("third call across surfaces: %v, want ResourceExhausted", err)
	}
	_, err = httpClient.LookupUsers(context.Background(), connect.NewRequest(lookupRequest()))
	// Over HTTP the call is refused before Connect runs, in the words of its protocol.
	if connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("HTTP call after the gRPC calls spent the budget: %v, want resource_exhausted", err)
	}
}

// Reading a tenant invitation by its token draws on one budget per client IP
// across HTTP and native gRPC, which is the read's own: an over-quota native
// call is RESOURCE_EXHAUSTED with the window as its retry-after, before the
// handler, which finds no such invitation, runs, and a lookup still
// spends its own budget afterwards.
func TestRegisterGRPC_TenantInvitationReadSharesHTTPBudget(t *testing.T) {
	t.Parallel()
	srv := newTestServerWith(t, func(c *config.Config) {
		c.RateLimitVerifyPerIP = 2
		c.RateLimitDirectoryPerIP = 1
		c.RateLimitWindowSeconds = 40
	}, nil)
	httpSrv := httptest.NewServer(srv.Handler())
	t.Cleanup(httpSrv.Close)
	httpClient := identityconnectgen.NewIdentityServiceClient(httpSrv.Client(), httpSrv.URL)
	grpcClient := serveGRPC(t, srv)
	req := &identitypb.GetTenantInvitationRequest{Token: "a-token"}

	if _, err := httpClient.GetTenantInvitation(context.Background(), connect.NewRequest(req)); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("HTTP: %v, want NotFound, as there is no such invitation", err)
	}
	if _, err := grpcClient.GetTenantInvitation(context.Background(), req); status.Code(err) != codes.NotFound {
		t.Fatalf("native: %v, want NotFound, as there is no such invitation", err)
	}
	var header metadata.MD
	if _, err := grpcClient.GetTenantInvitation(context.Background(), req, grpc.Header(&header)); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("native over quota: %v, want ResourceExhausted", err)
	}
	if got := header.Get("retry-after"); len(got) != 1 || got[0] != "40" {
		t.Fatalf("retry-after = %v, want [40]", got)
	}
	if _, err := httpClient.GetTenantInvitation(context.Background(), connect.NewRequest(req)); connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("HTTP over quota: %v, want resource_exhausted", err)
	}
	if _, err := grpcClient.LookupUsers(context.Background(), lookupRequest()); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("LookupUsers after the invitation read spent its budget: %v, want Unauthenticated, as it has no credential", err)
	}
}

// Signing up from a tenant invitation draws on the sign-up budget per client
// IP across HTTP and native gRPC, the one PasswordSignup spends: an
// over-quota native call is RESOURCE_EXHAUSTED with the window as its
// retry-after, before the handler, which finds no such invitation, runs,
// and a password sign-up over HTTP is then over quota too.
func TestRegisterGRPC_TenantInvitationSignUpSharesTheSignupBudget(t *testing.T) {
	t.Parallel()
	srv := newTestServerWith(t, func(c *config.Config) {
		c.RateLimitSignupPerIP = 2
		c.RateLimitWindowSeconds = 40
	}, nil)
	httpSrv := httptest.NewServer(srv.Handler())
	t.Cleanup(httpSrv.Close)
	httpClient := identityconnectgen.NewIdentityServiceClient(httpSrv.Client(), httpSrv.URL)
	grpcClient := serveGRPC(t, srv)
	req := &identitypb.SignUpWithTenantInvitationRequest{Token: "a-token", Name: "Ravi Kumar", Password: "Corr3ct!Horse"}

	if _, err := httpClient.SignUpWithTenantInvitation(context.Background(), connect.NewRequest(req)); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("HTTP: %v, want NotFound, as there is no such invitation", err)
	}
	if _, err := grpcClient.SignUpWithTenantInvitation(context.Background(), req); status.Code(err) != codes.NotFound {
		t.Fatalf("native: %v, want NotFound, as there is no such invitation", err)
	}
	var header metadata.MD
	if _, err := grpcClient.SignUpWithTenantInvitation(context.Background(), req, grpc.Header(&header)); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("native over quota: %v, want ResourceExhausted", err)
	}
	if got := header.Get("retry-after"); len(got) != 1 || got[0] != "40" {
		t.Fatalf("retry-after = %v, want [40]", got)
	}
	_, err := httpClient.PasswordSignup(context.Background(), connect.NewRequest(&identitypb.PasswordSignupRequest{
		Email: "ravi@example.com", Password: "Corr3ct!Horse",
	}))
	if connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("PasswordSignup over HTTP once the budget is spent: %v, want resource_exhausted", err)
	}
}

// tenantOperatorCalls calls each tenant operation over native gRPC, keyed by
// its procedure, so a test can drive every one app.TenantOperatorProcedures
// names.
var tenantOperatorCalls = map[string]func(ctx context.Context, c identitypb.IdentityServiceClient, opts ...grpc.CallOption) error{
	identityconnectgen.IdentityServiceAdminGetTenantProcedure: func(ctx context.Context, c identitypb.IdentityServiceClient, opts ...grpc.CallOption) error {
		_, err := c.AdminGetTenant(ctx, &identitypb.AdminGetTenantRequest{TenantId: "t"}, opts...)
		return err
	},
	identityconnectgen.IdentityServiceAdminListTenantsProcedure: func(ctx context.Context, c identitypb.IdentityServiceClient, opts ...grpc.CallOption) error {
		_, err := c.AdminListTenants(ctx, &identitypb.AdminListTenantsRequest{}, opts...)
		return err
	},
	identityconnectgen.IdentityServiceAdminSuspendTenantProcedure: func(ctx context.Context, c identitypb.IdentityServiceClient, opts ...grpc.CallOption) error {
		_, err := c.AdminSuspendTenant(ctx, &identitypb.AdminSuspendTenantRequest{TenantId: "t"}, opts...)
		return err
	},
	identityconnectgen.IdentityServiceAdminRestoreTenantProcedure: func(ctx context.Context, c identitypb.IdentityServiceClient, opts ...grpc.CallOption) error {
		_, err := c.AdminRestoreTenant(ctx, &identitypb.AdminRestoreTenantRequest{TenantId: "t"}, opts...)
		return err
	},
	identityconnectgen.IdentityServiceAdminRecoverTenantOwnershipProcedure: func(ctx context.Context, c identitypb.IdentityServiceClient, opts ...grpc.CallOption) error {
		_, err := c.AdminRecoverTenantOwnership(ctx, &identitypb.AdminRecoverTenantOwnershipRequest{TenantId: "t"}, opts...)
		return err
	},
	identityconnectgen.IdentityServiceAdminCreateTenantProcedure: func(ctx context.Context, c identitypb.IdentityServiceClient, opts ...grpc.CallOption) error {
		_, err := c.AdminCreateTenant(ctx, &identitypb.AdminCreateTenantRequest{}, opts...)
		return err
	},
	identityconnectgen.IdentityServiceAdminAddTenantAdminProcedure: func(ctx context.Context, c identitypb.IdentityServiceClient, opts ...grpc.CallOption) error {
		_, err := c.AdminAddTenantAdmin(ctx, &identitypb.AdminAddTenantAdminRequest{TenantId: "t"}, opts...)
		return err
	},
	identityconnectgen.IdentityServiceAdminAddTenantMemberProcedure: func(ctx context.Context, c identitypb.IdentityServiceClient, opts ...grpc.CallOption) error {
		_, err := c.AdminAddTenantMember(ctx, &identitypb.AdminAddTenantMemberRequest{TenantId: "t"}, opts...)
		return err
	},
}

// Every tenant operation spends the tenant-operator budget on native gRPC
// when it presents a key, because the bridge throttles each one by hand
// (the HTTP middleware does not run there). A procedure added to
// app.TenantOperatorProcedures fails this test until it has a case here.
func TestRegisterGRPC_EveryTenantOperationThrottled(t *testing.T) {
	t.Parallel()
	if len(tenantOperatorCalls) != len(app.TenantOperatorProcedures) {
		t.Fatalf("%d calls for %d tenant operator procedures", len(tenantOperatorCalls), len(app.TenantOperatorProcedures))
	}
	for _, procedure := range app.TenantOperatorProcedures {
		call, ok := tenantOperatorCalls[procedure]
		if !ok {
			t.Fatalf("no gRPC call for tenant operator procedure %s", procedure)
		}
		t.Run(procedure, func(t *testing.T) {
			t.Parallel()
			srv := newTestServerWith(t, func(c *config.Config) {
				c.RateLimitDirectoryPerIP = 1
				c.RateLimitWindowSeconds = 45
			}, nil)
			client := serveGRPC(t, srv)

			// Without a key the call is not counted, however often it is made.
			for i := range 2 {
				if got := status.Code(call(context.Background(), client)); got != codes.Unauthenticated {
					t.Fatalf("call %d without a key: code = %v, want Unauthenticated, as it has no credential", i+1, got)
				}
			}
			withKey := metadata.AppendToOutgoingContext(context.Background(), middleware.TenantOperatorKeyHeader, "ok_unknown.secret")
			if got := status.Code(call(withKey, client)); got != codes.Unauthenticated {
				t.Fatalf("first keyed call: code = %v, want Unauthenticated, as it has no credential", got)
			}
			var header metadata.MD
			err := call(withKey, client, grpc.Header(&header))
			if got := status.Code(err); got != codes.ResourceExhausted {
				t.Fatalf("second keyed call: code = %v (%v), want ResourceExhausted", got, err)
			}
			if got := header.Get("retry-after"); len(got) != 1 || got[0] != "45" {
				t.Fatalf("second keyed call: retry-after = %v, want [45], the window", got)
			}
		})
	}
}

// The tenant-operator budget is the HTTP surface's too: a call that presents
// a tenant_operator key spends it whichever transport carries it, across
// the tenant operations, and a call without one never does.
func TestRegisterGRPC_TenantOperatorSharesHTTPBudget(t *testing.T) {
	t.Parallel()
	srv := newTestServerWith(t, func(c *config.Config) {
		c.RateLimitDirectoryPerIP = 2
	}, nil)
	httpSrv := httptest.NewServer(srv.Handler())
	t.Cleanup(httpSrv.Close)
	httpClient := identityconnectgen.NewIdentityServiceClient(httpSrv.Client(), httpSrv.URL)
	grpcClient := serveGRPC(t, srv)

	const key = "ok_unknown.secret"
	for i := range 3 {
		_, err := grpcClient.AdminGetTenant(context.Background(), &identitypb.AdminGetTenantRequest{TenantId: "t"})
		if got := status.Code(err); got != codes.Unauthenticated {
			t.Fatalf("call %d without a key: code = %v, want Unauthenticated, as it has no credential", i+1, got)
		}
	}

	withKey := metadata.AppendToOutgoingContext(context.Background(), middleware.TenantOperatorKeyHeader, key)
	if _, err := grpcClient.AdminGetTenant(withKey, &identitypb.AdminGetTenantRequest{TenantId: "t"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("first keyed call: %v, want Unauthenticated, as it has no credential", err)
	}
	req := connect.NewRequest(&identitypb.AdminListTenantsRequest{})
	req.Header().Set(middleware.TenantOperatorKeyHeader, key)
	if _, err := httpClient.AdminListTenants(context.Background(), req); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("second keyed call, over HTTP: %v, want Unauthenticated, as it has no credential", err)
	}
	if _, err := grpcClient.AdminCreateTenant(withKey, &identitypb.AdminCreateTenantRequest{}); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("third keyed call across procedures and transports: %v, want ResourceExhausted", err)
	}
	if _, err := grpcClient.AdminGetTenant(context.Background(), &identitypb.AdminGetTenantRequest{TenantId: "t"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("a call without a key after the budget is spent: %v, want Unauthenticated, as it has no credential", err)
	}
}

func TestRegisterGRPC_ManagedChildAuthorizationSharesHTTPBudget(t *testing.T) {
	srv := newTestServerWith(t, func(c *config.Config) { c.RateLimitManagedChildAuthPerIP = 2; c.RateLimitDirectoryPerIP = 1 }, nil)
	httpSrv := httptest.NewServer(srv.Handler())
	t.Cleanup(httpSrv.Close)
	httpClient := identityconnectgen.NewIdentityServiceClient(httpSrv.Client(), httpSrv.URL)
	grpcClient := serveGRPC(t, srv)
	request := &identitypb.GetManagedChildAuthorizationRequest{ChildUserId: "child", GuardianUserId: "guardian"}
	if _, err := grpcClient.LookupUsers(context.Background(), lookupRequest()); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("directory: %v", err)
	}
	if _, err := grpcClient.LookupUsers(context.Background(), lookupRequest()); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("directory over quota: %v", err)
	}
	if _, err := httpClient.GetManagedChildAuthorization(context.Background(), connect.NewRequest(request)); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("HTTP: %v", err)
	}
	if _, err := grpcClient.GetManagedChildAuthorization(context.Background(), request); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("gRPC: %v", err)
	}
	if _, err := grpcClient.GetManagedChildAuthorization(context.Background(), request); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("gRPC over quota: %v", err)
	}
	if _, err := httpClient.GetManagedChildAuthorization(context.Background(), connect.NewRequest(request)); connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("HTTP over quota: %v", err)
	}
}

func TestAccountClassificationSharesHTTPAndNativeBudget(t *testing.T) {
	srv := newTestServerWith(t, func(c *config.Config) { c.RateLimitAccountClassificationPerIP = 2 }, nil)
	httpSrv := httptest.NewServer(srv.Handler())
	t.Cleanup(httpSrv.Close)
	httpClient := identityconnectgen.NewIdentityServiceClient(httpSrv.Client(), httpSrv.URL)
	grpcClient := serveGRPC(t, srv)
	req := &identitypb.ClassifyAccountsRequest{UserIds: []string{"user-1"}}
	if _, err := httpClient.ClassifyAccounts(context.Background(), connect.NewRequest(req)); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("HTTP: %v", err)
	}
	if _, err := grpcClient.ClassifyAccounts(context.Background(), req); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("native: %v", err)
	}
	if _, err := grpcClient.ClassifyAccounts(context.Background(), req); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("native over quota: %v", err)
	}
}

// RequestAdminHelp draws on one per-IP budget across HTTP and native gRPC,
// whether managed accounts are on or off: past it a native call is
// RESOURCE_EXHAUSTED with the window as its retry-after, and an HTTP call is
// over quota too. Managed accounts need the postgres stores, so the
// switched-on case has them on the test's own database.
func TestRegisterGRPC_RequestAdminHelpSharesHTTPBudget(t *testing.T) {
	t.Parallel()
	req := &identitypb.RequestAdminHelpRequest{Email: "ann@example.com"}
	for _, on := range []bool{true, false} {
		srv := newTestServerWith(t, func(c *config.Config) {
			c.RateLimitPasswordlessPerIP = 2
			c.RateLimitWindowSeconds = 40
			if on {
				c.DefaultProjectID = "help-budget"
				c.ProjectSecretsKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
				c.ManagedAccountsEnabled = true
				c.RevocationMode = config.RevocationModeSession
				c.SessionCacheTTLSeconds = 0
			}
		}, nil)
		httpSrv := httptest.NewServer(srv.Handler())
		t.Cleanup(httpSrv.Close)
		httpClient := identityconnectgen.NewIdentityServiceClient(httpSrv.Client(), httpSrv.URL)
		grpcClient := serveGRPC(t, srv)

		if _, err := httpClient.RequestAdminHelp(context.Background(), connect.NewRequest(req)); err != nil {
			t.Fatalf("on=%v HTTP: %v", on, err)
		}
		if _, err := grpcClient.RequestAdminHelp(context.Background(), req); err != nil {
			t.Fatalf("on=%v native: %v", on, err)
		}
		var header metadata.MD
		_, err := grpcClient.RequestAdminHelp(context.Background(), req, grpc.Header(&header))
		if status.Code(err) != codes.ResourceExhausted {
			t.Fatalf("on=%v native over quota: %v, want ResourceExhausted", on, err)
		}
		if got := header.Get("retry-after"); len(got) != 1 || got[0] != "40" {
			t.Fatalf("on=%v retry-after = %v, want [40]", on, got)
		}
		if _, err := httpClient.RequestAdminHelp(context.Background(), connect.NewRequest(req)); connect.CodeOf(err) != connect.CodeResourceExhausted {
			t.Fatalf("on=%v HTTP over quota: %v, want resource_exhausted", on, err)
		}
	}
}
