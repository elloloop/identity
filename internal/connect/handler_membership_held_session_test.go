package connect

import (
	"context"
	"testing"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

// A recovery session's sign-in reaches the service on the two RPCs that make
// the caller a member: a session whose recovery email the account no longer
// holds is refused on both, and nothing is granted.
func TestMembershipHandlers_RefuseASessionWhoseRecoveryEmailIsGone(t *testing.T) {
	domains := newConnectDomainStore()
	tenants := &connectTenantStore{tenant: &service.Tenant{ID: "t-1", Name: "Acme", Status: service.TenantStatusClaimed}}
	users := &connectUserDirectory{byID: map[string]*service.User{
		"joiner": {ID: "joiner", Email: "joiner@acme.com", Status: service.StatusActive, EmailVerified: true},
	}}
	members := &connectMembershipStore{}
	svc := newMembershipSvc(newConnectInvitationStore(), members, tenants, users).
		WithDomains(domains).
		WithAccounts(newFakeRepo())
	srv := startMembershipServerInScope(t, svc, &service.ProjectScope{
		ProjectID:      testProjectID,
		EmailDelivery:  service.ProjectEmailDeliveryConfig{Source: service.IntegrationSourceHostDefault},
		RecoveryEmails: service.ProjectRecoveryEmailsConfig{Enabled: true, SignIn: true},
	})
	ctx := context.Background()

	_, err := srv.client.JoinTenantByDomain(ctx, signedInByRecoveryEmail(
		connect.NewRequest(&identitypb.JoinTenantByDomainRequest{TenantId: "t-1"}), "joiner", "removed-address"))
	requireCode(t, err, connect.CodeUnauthenticated)

	_, err = srv.client.AcceptTenantInvitation(ctx, signedInByRecoveryEmail(
		connect.NewRequest(&identitypb.AcceptTenantInvitationRequest{Token: "tok"}), "joiner", "removed-address"))
	requireCode(t, err, connect.CodeUnauthenticated)

	if members.upserted != nil {
		t.Fatalf("a refused session was granted a membership: %+v", members.upserted)
	}
}
