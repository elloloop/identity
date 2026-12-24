package connect

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnectgen "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
)

// setupProjects resolves the one project "proj", which admits managed
// accounts.
type setupProjects struct{}

func (setupProjects) ResolveByID(_ context.Context, projectID string) (*service.ResolvedProject, error) {
	if projectID != "proj" {
		return nil, nil
	}
	return &service.ResolvedProject{
		ID: "proj", Access: service.ProjectAccessConfig{Mode: service.AccessModeOpen, AdmitManagedAccounts: true},
		Links:         service.ProjectLinksConfig{Source: service.IntegrationSourceHostDefault},
		EmailDelivery: service.ProjectEmailDeliveryConfig{Source: service.IntegrationSourceHostDefault},
	}, nil
}

// setupLinks is a managed store holding the last set-up link asked of it,
// or refusing with err.
type setupLinks struct {
	service.ManagedSetupStore
	asked service.ManagedSetup
	err   error
}

func (s *setupLinks) CreateManagedSetup(_ context.Context, setup service.ManagedSetup) (*service.ManagedSetupIssued, error) {
	s.asked = setup
	if s.err != nil {
		return nil, s.err
	}
	return &service.ManagedSetupIssued{
		Created: true,
		User:    &service.User{ID: "u-1", Email: setup.Address, Status: service.StatusInvited},
		Invitation: &service.TenantInvitation{
			ID: "inv-1", ProjectID: setup.ProjectID, TenantID: setup.TenantID, Email: setup.Address, UserID: "u-1",
			DeliveryEmail: setup.DeliveryEmail, Role: setup.Role, InvitedBy: setup.InvitedBy,
			Status: service.InvitationStatusPending, ExpiresAtMs: setup.ExpiresAtMs,
		},
	}, nil
}

type tenantSetupServer struct {
	client  identityconnectgen.IdentityServiceClient
	tenants *connectTenantStore
	domains *connectDomainStore
	links   *setupLinks
	dns     *adminDNSResolver
}

// startTenantSetupServer serves the operator's set-up of the claimed tenant
// t-1 of "proj", which nobody governs, with a mailer that answers mailErr.
func startTenantSetupServer(t *testing.T, mailErr error) *tenantSetupServer {
	t.Helper()
	s := &tenantSetupServer{
		tenants: claimedTenantStore(), domains: newConnectDomainStore(), links: &setupLinks{},
		dns: &adminDNSResolver{txt: map[string][]string{}},
	}
	members, users := &connectMembershipStore{}, &connectUserDirectory{byID: map[string]*service.User{}}
	cfg := &config.Config{ManagedAccountsEnabled: true}
	svc := service.NewControlPlaneAdminService(handlerAdminSecret, false, handlerSecretsKey(), &adminControlStore{}, s.tenants, members, users,
		&adminLoginPolicyStore{}, &connectPlatformAdminStore{}, s.dns, nil, zap.NewNop()).WithTenantSetup(
		service.NewDomainService(s.domains, s.tenants, members, s.dns, cfg, zap.NewNop()),
		service.NewMembershipService(nil, members, s.tenants, users, fixedResultMailer{err: mailErr}, true, cfg, zap.NewNop()).WithManagedSetups(s.links),
		setupProjects{})
	s.client = startAdminServer(t, svc)
	return s
}

// tenantSetupCalls is each of the calls, made on t-1 with secret.
var tenantSetupCalls = map[string]func(ctx context.Context, c identityconnectgen.IdentityServiceClient, secret string) error{
	"register": func(ctx context.Context, c identityconnectgen.IdentityServiceClient, secret string) error {
		_, err := c.AdminRegisterTenantDomain(ctx, withAdminSecret(&identitypb.AdminRegisterTenantDomainRequest{ProjectId: "proj", TenantId: "t-1", Domain: "acme.example"}, secret))
		return err
	},
	"verify": func(ctx context.Context, c identityconnectgen.IdentityServiceClient, secret string) error {
		_, err := c.AdminVerifyTenantDomain(ctx, withAdminSecret(&identitypb.AdminVerifyTenantDomainRequest{ProjectId: "proj", TenantId: "t-1", DomainId: "dom-1"}, secret))
		return err
	},
	"list": func(ctx context.Context, c identityconnectgen.IdentityServiceClient, secret string) error {
		_, err := c.AdminListTenantDomains(ctx, withAdminSecret(&identitypb.AdminListTenantDomainsRequest{ProjectId: "proj", TenantId: "t-1"}, secret))
		return err
	},
	"invite": func(ctx context.Context, c identityconnectgen.IdentityServiceClient, secret string) error {
		_, err := c.AdminCreateTenantInvitation(ctx, withAdminSecret(annInvitation(), secret))
		return err
	},
}

func annInvitation() *identitypb.AdminCreateTenantInvitationRequest {
	return &identitypb.AdminCreateTenantInvitationRequest{
		ProjectId: "proj", TenantId: "t-1", Email: "ann@home.example", Role: "owner",
		AccountUsername: "ann", AccountDomain: "acme.example", DisplayName: "Ann Lee",
	}
}

func TestAdminTenantSetup_Unavailable(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	unwired, _, _ := newAdminControlSvc(handlerAdminSecret)
	for label, svc := range map[string]*service.ControlPlaneAdminService{"no control plane": nil, "not wired": unwired} {
		client := startAdminServer(t, svc)
		for name, call := range tenantSetupCalls {
			t.Run(label+" "+name, func(t *testing.T) {
				requireCode(t, call(ctx, client, handlerAdminSecret), connect.CodeUnimplemented)
			})
		}
	}
}

func TestAdminTenantSetup_BadSecret(t *testing.T) {
	t.Parallel()
	srv := startTenantSetupServer(t, nil)
	for _, secret := range []string{"", "wrong"} {
		for name, call := range tenantSetupCalls {
			err := call(context.Background(), srv.client, secret)
			requireCode(t, err, connect.CodePermissionDenied)
			requireNoDetail(t, name, err)
		}
	}
}

func TestAdminTenantDomains_Handler(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv := startTenantSetupServer(t, nil)

	registered, err := srv.client.AdminRegisterTenantDomain(ctx, withAdminSecret(&identitypb.AdminRegisterTenantDomainRequest{ProjectId: "proj", TenantId: "t-1", Domain: "Acme.example"}, handlerAdminSecret))
	if err != nil {
		t.Fatalf("AdminRegisterTenantDomain: %v", err)
	}
	got := registered.Msg.GetDomain()
	if d := got.GetDomain(); d.GetId() != "dom-1" || d.GetTenantId() != "t-1" || d.GetDomain() != "acme.example" || d.GetStatus() != service.DomainStatusPending {
		t.Fatalf("registered = %+v", d)
	}
	if got.GetDnsTxtName() == "" || got.GetDnsTxtValue() == "" {
		t.Fatalf("no record to publish: %+v", got)
	}

	srv.dns.txt[got.GetDnsTxtName()] = []string{got.GetDnsTxtValue()}
	verified, err := srv.client.AdminVerifyTenantDomain(ctx, withAdminSecret(&identitypb.AdminVerifyTenantDomainRequest{ProjectId: "proj", TenantId: "t-1", DomainId: "dom-1"}, handlerAdminSecret))
	if err != nil {
		t.Fatalf("AdminVerifyTenantDomain: %v", err)
	}
	if v := verified.Msg.GetDomain(); v.GetDomain().GetStatus() != service.DomainStatusVerified || v.GetDnsTxtValue() != got.GetDnsTxtValue() {
		t.Fatalf("verified = %+v", v)
	}

	srv.domains.listResp = []*service.Domain{srv.domains.byID["dom-1"], {ID: "dom-0", TenantID: "t-1", Domain: "old.example", VerificationMethod: "email", Status: service.DomainStatusPending}}
	listed, err := srv.client.AdminListTenantDomains(ctx, withAdminSecret(&identitypb.AdminListTenantDomainsRequest{ProjectId: "proj", TenantId: "t-1"}, handlerAdminSecret))
	if err != nil {
		t.Fatalf("AdminListTenantDomains: %v", err)
	}
	all := listed.Msg.GetDomains()
	if len(all) != 2 || all[0].GetDomain().GetId() != "dom-1" || all[0].GetDnsTxtName() != got.GetDnsTxtName() || all[1].GetDomain().GetId() != "dom-0" {
		t.Fatalf("listed = %+v", all)
	}
	if all[1].GetDnsTxtName() != "" || all[1].GetDnsTxtValue() != "" {
		t.Fatalf("a registration proved by email has no record to publish: %+v", all[1])
	}
}

func TestAdminCreateTenantInvitation_Handler(t *testing.T) {
	t.Parallel()
	for label, tc := range map[string]struct {
		mailErr error
		want    identitypb.EmailSendStatus
	}{
		"sent":     {nil, identitypb.EmailSendStatus_EMAIL_SEND_STATUS_SENT},
		"not sent": {errors.New("refused"), identitypb.EmailSendStatus_EMAIL_SEND_STATUS_FAILED},
	} {
		t.Run(label, func(t *testing.T) {
			srv := startTenantSetupServer(t, tc.mailErr)
			resp, err := srv.client.AdminCreateTenantInvitation(context.Background(), withAdminSecret(annInvitation(), handlerAdminSecret))
			if err != nil {
				t.Fatalf("AdminCreateTenantInvitation: %v", err)
			}
			if resp.Msg.GetEmailSendStatus() != tc.want {
				t.Fatalf("email_send_status = %v, want %v", resp.Msg.GetEmailSendStatus(), tc.want)
			}
			inv := resp.Msg.GetInvitation()
			if !inv.GetIsManagedSetup() || inv.GetEmail() != "ann@home.example" || inv.GetAccountAddress() != "ann@acme.example" ||
				inv.GetUserId() != "u-1" || inv.GetRole() != "owner" || inv.GetInvitedBy() != "operator" || inv.GetStatus() != service.InvitationStatusPending {
				t.Fatalf("invitation = %+v", inv)
			}
			if !inv.GetExpiresAt().AsTime().After(time.Now()) {
				t.Fatalf("expires_at = %v", inv.GetExpiresAt())
			}
			if asked := srv.links.asked; asked.DisplayName != "Ann Lee" || asked.ProjectID != "proj" || asked.TenantID != "t-1" {
				t.Fatalf("asked of the store = %+v", asked)
			}
		})
	}
}

// Each refusal only an operator setting a tenant up meets carries its
// reason, whether the service or the store refused.
func TestAdminTenantSetup_RefusalReasons(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const (
		governed = identitypb.TenantSetupRefusal_TENANT_SETUP_REFUSAL_STILL_GOVERNED
		status   = identitypb.TenantSetupRefusal_TENANT_SETUP_REFUSAL_NOT_CLAIMED
	)
	for label, tc := range map[string]struct {
		spoil func(s *tenantSetupServer)
		calls []string
		code  connect.Code
		want  identitypb.TenantSetupRefusal
	}{
		"governed": {func(s *tenantSetupServer) {
			s.domains.ungovernedErr, s.links.err = service.ErrTenantStillGoverned, service.ErrTenantStillGoverned
		}, []string{"register", "verify", "invite"}, connect.CodeFailedPrecondition, governed},
		"not claimed": {
			func(s *tenantSetupServer) { s.tenants.tenant.Status = service.TenantStatusSuspended },
			[]string{"register", "verify", "invite"},
			connect.CodeFailedPrecondition, status,
		},
		"no record": {
			func(*tenantSetupServer) {},
			[]string{"verify"},
			connect.CodeFailedPrecondition,
			identitypb.TenantSetupRefusal_TENANT_SETUP_REFUSAL_DOMAIN_RECORD_NOT_FOUND,
		},
		"another tenant's": {
			func(s *tenantSetupServer) { s.domains.ungovernedErr = service.ErrAlreadyExists },
			[]string{"register", "verify"},
			connect.CodeAlreadyExists, identitypb.TenantSetupRefusal_TENANT_SETUP_REFUSAL_DOMAIN_VERIFIED_ELSEWHERE,
		},
	} {
		for _, name := range tc.calls {
			t.Run(label+" "+name, func(t *testing.T) {
				srv := startTenantSetupServer(t, nil)
				srv.domains.byID["dom-1"] = &service.Domain{ID: "dom-1", ProjectID: "proj", TenantID: "t-1", Domain: "acme.example", VerificationMethod: service.DomainVerificationDNSTXT, Status: service.DomainStatusPending}
				tc.spoil(srv)
				err := tenantSetupCalls[name](ctx, srv.client, handlerAdminSecret)
				requireCode(t, err, tc.code)
				var ce *connect.Error
				if !errors.As(err, &ce) || len(ce.Details()) != 1 {
					t.Fatalf("details = %v, want one", ce)
				}
				value, err := ce.Details()[0].Value()
				if err != nil {
					t.Fatalf("detail: %v", err)
				}
				detail, ok := value.(*identitypb.TenantSetupRefusedDetails)
				if !ok || detail.GetReason() != tc.want {
					t.Fatalf("detail = %v, want %v", value, tc.want)
				}
			})
		}
	}
}

// A refusal any caller could meet carries no set-up reason: a managed
// account's keeps its own detail, and the rest have none.
func TestTenantSetupConnectError_OtherRefusals(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		err  error
		code connect.Code
	}{
		{fmt.Errorf("%w: domain", service.ErrNotFound), connect.CodeNotFound},
		{fmt.Errorf("%w: the tenant's members are being changed", service.ErrUnavailable), connect.CodeUnavailable},
		{service.ErrAlreadyExists, connect.CodeAlreadyExists},
		{service.ErrInvalidArgument, connect.CodeInvalidArgument},
	} {
		got := tenantSetupConnectError(tc.err)
		requireCode(t, got, tc.code)
		requireNoDetail(t, tc.err.Error(), got)
	}
	got := tenantSetupConnectError(service.ErrManagedDomainUnverified)
	if len(got.Details()) != 1 {
		t.Fatalf("details = %d, want the managed account's one", len(got.Details()))
	}
	value, err := got.Details()[0].Value()
	if err != nil {
		t.Fatalf("detail: %v", err)
	}
	if _, ok := value.(*identitypb.ManagedAccountRefusedDetails); !ok {
		t.Fatalf("detail = %T, want ManagedAccountRefusedDetails", value)
	}
}

func requireNoDetail(t *testing.T, label string, err error) {
	t.Helper()
	var ce *connect.Error
	if !errors.As(err, &ce) || len(ce.Details()) != 0 {
		t.Fatalf("%s: %v carries a detail, want none", label, err)
	}
}
