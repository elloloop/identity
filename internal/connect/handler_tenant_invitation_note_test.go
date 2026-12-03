package connect

import (
	"context"
	"strings"
	"testing"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

func noteServer(t *testing.T, tenants *connectTenantStore) *membershipServer {
	t.Helper()
	members := &connectMembershipStore{member: &service.TenantMembership{
		Role: service.RoleOwner, Status: service.MembershipStatusActive,
	}}
	users := &connectUserDirectory{byID: map[string]*service.User{
		"owner-1": {ID: "owner-1", Name: "Maya Chen", Email: "maya@acme.com"},
	}}
	return startMembershipServer(t, newMembershipSvc(newConnectInvitationStore(), members, tenants, users))
}

// A note travels with the invitation: back on the created invitation, and to
// whoever holds the token on the invitation page.
func TestCreateTenantInvitation_Handler_Note(t *testing.T) {
	t.Parallel()
	srv := noteServer(t, claimedTenantStore())
	ctx := context.Background()

	created, err := srv.client.CreateTenantInvitation(ctx, withAuth(&identitypb.CreateTenantInvitationRequest{
		TenantId: "tenant-1", Email: "invitee@acme.com", Note: " Welcome <b>aboard</b> ",
	}, "owner-1"))
	if err != nil {
		t.Fatalf("CreateTenantInvitation: %v", err)
	}
	const want = "Welcome <b>aboard</b>"
	if got := created.Msg.GetInvitation().GetNote(); got != want {
		t.Fatalf("invitation note = %q, want %q", got, want)
	}
	read, err := srv.client.GetTenantInvitation(ctx, connect.NewRequest(&identitypb.GetTenantInvitationRequest{Token: created.Msg.GetRawToken()}))
	if err != nil {
		t.Fatalf("GetTenantInvitation: %v", err)
	}
	if got := read.Msg.GetNote(); got != want {
		t.Fatalf("page note = %q, want %q", got, want)
	}
}

func TestCreateTenantInvitation_Handler_NoteRefusals(t *testing.T) {
	t.Parallel()
	selfService := func() *connectTenantStore {
		return &connectTenantStore{tenant: &service.Tenant{ID: "tenant-1", Status: service.TenantStatusClaimed, CreatedBy: "owner-1"}}
	}
	cases := []struct {
		name    string
		tenants *connectTenantStore
		req     *identitypb.CreateTenantInvitationRequest
		want    connect.Code
	}{
		{"line break", claimedTenantStore(), &identitypb.CreateTenantInvitationRequest{Email: "a@acme.com", Note: "one\ntwo"}, connect.CodeInvalidArgument},
		{"bidi override", claimedTenantStore(), &identitypb.CreateTenantInvitationRequest{Email: "a@acme.com", Note: "exe\u202etxt"}, connect.CodeInvalidArgument},
		{"too long", claimedTenantStore(), &identitypb.CreateTenantInvitationRequest{Email: "a@acme.com", Note: strings.Repeat("x", 281)}, connect.CodeInvalidArgument},
		{"self-service tenant", selfService(), &identitypb.CreateTenantInvitationRequest{Email: "a@acme.com", Note: "hello"}, connect.CodeFailedPrecondition},
		{"managed account set-up link", claimedTenantStore(), &identitypb.CreateTenantInvitationRequest{
			Email: "a@acme.com", AccountUsername: "ann", AccountDomain: "acme.com", DisplayName: "Ann", Note: "hello",
		}, connect.CodeInvalidArgument},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.req.TenantId = "tenant-1"
			_, err := noteServer(t, tc.tenants).client.CreateTenantInvitation(context.Background(), withAuth(tc.req, "owner-1"))
			requireCode(t, err, tc.want)
		})
	}
}
