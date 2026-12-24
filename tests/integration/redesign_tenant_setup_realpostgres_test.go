//go:build integration && realpostgres

package integration

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnectgen "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
)

// requireSetupRefusal fails unless err is code with reason in its
// TenantSetupRefusedDetails.
func requireSetupRefusal(t *testing.T, what string, err error, code connect.Code, reason identitypb.TenantSetupRefusal) {
	t.Helper()
	requireConnectCode(t, what, err, code)
	var cerr *connect.Error
	_ = errors.As(err, &cerr)
	for _, d := range cerr.Details() {
		msg, derr := d.Value()
		if derr != nil {
			t.Fatalf("%s detail: %v", what, derr)
		}
		if details, ok := msg.(*identitypb.TenantSetupRefusedDetails); ok {
			if details.GetReason() != reason {
				t.Fatalf("%s reason = %v, want %v", what, details.GetReason(), reason)
			}
			return
		}
	}
	t.Fatalf("%s carries no TenantSetupRefusedDetails: %v", what, err)
}

// operatedTenant is a tenant a tenant_operator credential created and is
// setting up: nobody governs it yet.
type operatedTenant struct {
	h        *RedesignHarness
	operator identityconnectgen.IdentityServiceClient
	tenantID string
	actor    string
	credID   string
}

func newOperatedTenant(t *testing.T, h *RedesignHarness, name string) operatedTenant {
	t.Helper()
	ctx := context.Background()
	minted, err := h.adminClient(harnessAdminSecret).AdminCreateProjectCredential(ctx, connect.NewRequest(&identitypb.AdminCreateProjectCredentialRequest{
		ProjectId: h.ProjectID, Kind: service.CredentialKindTenantOperator,
	}))
	if err != nil {
		t.Fatalf("AdminCreateProjectCredential: %v", err)
	}
	o := operatedTenant{
		h: h, operator: h.tenantOperatorClient(minted.Msg.GetRawKey()),
		credID: minted.Msg.GetCredentialId(), actor: "credential:" + minted.Msg.GetCredentialId(),
	}
	created, err := o.operator.AdminCreateTenant(ctx, connect.NewRequest(&identitypb.AdminCreateTenantRequest{ProjectId: h.ProjectID, Name: name}))
	if err != nil {
		t.Fatalf("AdminCreateTenant: %v", err)
	}
	o.tenantID = created.Msg.GetTenantId()
	return o
}

func (o operatedTenant) register(domain string) (*identitypb.AdminTenantDomain, error) {
	resp, err := o.operator.AdminRegisterTenantDomain(context.Background(), connect.NewRequest(&identitypb.AdminRegisterTenantDomainRequest{
		ProjectId: o.h.ProjectID, TenantId: o.tenantID, Domain: domain,
	}))
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetDomain(), nil
}

func (o operatedTenant) verify(domainID string) (*identitypb.AdminTenantDomain, error) {
	resp, err := o.operator.AdminVerifyTenantDomain(context.Background(), connect.NewRequest(&identitypb.AdminVerifyTenantDomainRequest{
		ProjectId: o.h.ProjectID, TenantId: o.tenantID, DomainId: domainID,
	}))
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetDomain(), nil
}

func (o operatedTenant) list(t *testing.T) []*identitypb.AdminTenantDomain {
	t.Helper()
	resp, err := o.operator.AdminListTenantDomains(context.Background(), connect.NewRequest(&identitypb.AdminListTenantDomainsRequest{
		ProjectId: o.h.ProjectID, TenantId: o.tenantID,
	}))
	if err != nil {
		t.Fatalf("AdminListTenantDomains: %v", err)
	}
	return resp.Msg.GetDomains()
}

func (o operatedTenant) invite(username, domain, delivery, role string) (*identitypb.AdminCreateTenantInvitationResponse, error) {
	resp, err := o.operator.AdminCreateTenantInvitation(context.Background(), connect.NewRequest(&identitypb.AdminCreateTenantInvitationRequest{
		ProjectId: o.h.ProjectID, TenantId: o.tenantID, Email: delivery, Role: role,
		AccountUsername: username, AccountDomain: domain, DisplayName: "The " + username,
	}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// TestRedesign_OperatorSetsATenantUp drives a tenant_operator credential
// setting a new tenant up against a real Postgres: it registers and verifies
// the tenant's domain and sends set-up links to its first owner, an admin and
// a member. The owner chooses a password from the link and signs in, which
// ends the operator's part: its writes are refused, while the admin's link
// still works and the owner cancels the member's. Every change names the
// credential as its actor.
func TestRedesign_OperatorSetsATenantUp(t *testing.T) {
	h := startRedesignHarnessWith(t, enableManagedAccounts)
	setProjectConfig(t, h, managedAccountsConfig)
	ctx := context.Background()
	stamp := time.Now().UnixNano()
	o := newOperatedTenant(t, h, "Acme Set Up")
	domain := fmt.Sprintf("setup-%d.example.com", stamp)
	mailbox := func(name string) string { return fmt.Sprintf("%s-%d@example.net", name, stamp) }

	_, err := o.invite("ann", domain, mailbox("ann"), service.RoleOwner)
	requireManagedRefusal(t, "an account on a domain not registered", err,
		connect.CodeFailedPrecondition, identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_DOMAIN_UNVERIFIED)
	registered, err := o.register(domain)
	if err != nil {
		t.Fatalf("AdminRegisterTenantDomain: %v", err)
	}
	domainID := registered.GetDomain().GetId()
	if registered.GetDomain().GetStatus() != service.DomainStatusPending || registered.GetDomain().GetTenantId() != o.tenantID || registered.GetDnsTxtName() == "" {
		t.Fatalf("registered = %+v", registered)
	}
	if again, err := o.register(domain); err != nil || again.GetDomain().GetId() != domainID || again.GetDnsTxtValue() != registered.GetDnsTxtValue() {
		t.Fatalf("registered again = %+v (%v), want the same registration", again, err)
	}
	_, err = o.verify(domainID)
	requireSetupRefusal(t, "verifying before the record is published", err,
		connect.CodeFailedPrecondition, identitypb.TenantSetupRefusal_TENANT_SETUP_REFUSAL_DOMAIN_RECORD_NOT_FOUND)
	if listed := o.list(t); len(listed) != 1 || listed[0].GetDomain().GetStatus() != service.DomainStatusFailed || listed[0].GetDnsTxtValue() != registered.GetDnsTxtValue() {
		t.Fatalf("after a failed look-up = %+v", listed)
	}
	_, err = o.invite("ann", domain, mailbox("ann"), service.RoleOwner)
	requireManagedRefusal(t, "an account on an unverified domain", err,
		connect.CodeFailedPrecondition, identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_DOMAIN_UNVERIFIED)

	h.DNS.publish(registered.GetDnsTxtName(), registered.GetDnsTxtValue())
	if verified, err := o.verify(domainID); err != nil || verified.GetDomain().GetStatus() != service.DomainStatusVerified || verified.GetDomain().GetVerifiedAt() == nil {
		t.Fatalf("AdminVerifyTenantDomain = %+v (%v)", verified, err)
	}
	if members, err := h.Stores.memberships.ListMembershipsForTenant(ctx, h.ProjectID, o.tenantID); err != nil || len(members) != 0 {
		t.Fatalf("members after the verification = %+v (%v), want none", members, err)
	}

	for name, role := range map[string]string{"ann": service.RoleOwner, "bob": service.RoleAdmin, "cyd": service.RoleMember} {
		invited, err := o.invite(name, domain, mailbox(name), role)
		if err != nil {
			t.Fatalf("AdminCreateTenantInvitation(%s): %v", name, err)
		}
		inv := invited.GetInvitation()
		if inv.GetRole() != role || inv.GetInvitedBy() != "operator" || inv.GetAccountAddress() != name+"@"+domain ||
			inv.GetEmail() != mailbox(name) || invited.GetEmailSendStatus() != identitypb.EmailSendStatus_EMAIL_SEND_STATUS_SENT {
			t.Fatalf("invited %s = %+v", name, invited)
		}
	}
	annToken, bobToken, cydToken := extractMailedToken(t, h, mailbox("ann")), extractMailedToken(t, h, mailbox("bob")), extractMailedToken(t, h, mailbox("cyd"))
	if read := readBranded(t, h, annToken); read.GetAccountAddress() != "ann@"+domain || read.GetInviterName() != "" || read.GetInviterEmail() != "" || read.GetTenantName() != "Acme Set Up" {
		t.Fatalf("the owner's link reads = %+v", read)
	}

	done, err := setUp(h, annToken, validPassword)
	if err != nil {
		t.Fatalf("the first owner's set-up: %v", err)
	}
	if m, err := h.Stores.memberships.GetMembership(ctx, h.ProjectID, o.tenantID, done.GetUser().GetId()); err != nil || m == nil || m.Role != service.RoleOwner || m.Status != service.MembershipStatusActive {
		t.Fatalf("the first owner's membership = %+v (%v)", m, err)
	}

	_, registerErr := o.register(fmt.Sprintf("late-%d.example.com", stamp))
	_, verifyErr := o.verify(domainID)
	_, inviteErr := o.invite("dee", domain, mailbox("dee"), service.RoleOwner)
	_, resendErr := o.invite("cyd", domain, mailbox("cyd"), service.RoleOwner)
	for what, err := range map[string]error{"register": registerErr, "verify": verifyErr, "invite": inviteErr, "resend": resendErr} {
		requireSetupRefusal(t, what+" once an owner governs", err,
			connect.CodeFailedPrecondition, identitypb.TenantSetupRefusal_TENANT_SETUP_REFUSAL_STILL_GOVERNED)
	}
	if listed := o.list(t); len(listed) != 1 || listed[0].GetDomain().GetStatus() != service.DomainStatusVerified {
		t.Fatalf("domains of a governed tenant = %+v", listed)
	}
	if accountAt(t, h, "dee@"+domain) != nil {
		t.Fatal("a refused invitation created an account")
	}

	if _, err := setUp(h, bobToken, validPassword); err != nil {
		t.Fatalf("the admin's link after the first owner arrived: %v", err)
	}
	owner := brandedClient(h, done.GetAccessToken())
	listed, err := owner.ListTenantInvitations(ctx, connect.NewRequest(&identitypb.ListTenantInvitationsRequest{TenantId: o.tenantID}))
	if err != nil {
		t.Fatalf("ListTenantInvitations: %v", err)
	}
	pending := ""
	for _, inv := range listed.Msg.GetInvitations() {
		if inv.GetInvitedBy() != "operator" {
			t.Fatalf("the owner reads invited_by %q, want operator", inv.GetInvitedBy())
		}
		if inv.GetStatus() == service.InvitationStatusPending {
			pending = inv.GetId()
		}
	}
	if len(listed.Msg.GetInvitations()) != 3 || pending == "" {
		t.Fatalf("the owner lists %+v, want three links with the member's pending", listed.Msg.GetInvitations())
	}
	if _, err := owner.RevokeTenantInvitation(ctx, connect.NewRequest(&identitypb.RevokeTenantInvitationRequest{TenantId: o.tenantID, InvitationId: pending})); err != nil {
		t.Fatalf("RevokeTenantInvitation: %v", err)
	}
	if _, err := setUp(h, cydToken, validPassword); err == nil {
		t.Fatal("a link the owner cancelled set an account up")
	}

	for event, n := range map[audit.EventType]int{
		audit.EventTenantDomainRegistered: 1, audit.EventTenantDomainVerified: 1, audit.EventManagedAccountCreated: 3,
	} {
		actors := waitForAuditActors(t, h.ProjectID, event, o.tenantID, n)
		if len(actors) != n {
			t.Fatalf("%s records = %v, want %d", event, actors, n)
		}
		for _, a := range actors {
			if a != o.actor {
				t.Fatalf("%s actors = %v, want %s", event, actors, o.actor)
			}
		}
	}
}

// TestRedesign_OperatorSetUp_ItsOwnProjectAndTenantOnly: a tenant_operator
// credential registers, verifies and invites only for the tenant it names in
// its own project, a domain another tenant verified is refused, a suspended
// tenant is not set up, and a revoked credential does nothing.
func TestRedesign_OperatorSetUp_ItsOwnProjectAndTenantOnly(t *testing.T) {
	h := startRedesignHarnessWith(t, enableManagedAccounts)
	setProjectConfig(t, h, managedAccountsConfig)
	ctx := context.Background()
	o := newOperatedTenant(t, h, "Acme East")
	theirs := newManagedTenant(t, h, "setup-other")

	_, err := o.register(theirs.domain)
	requireSetupRefusal(t, "registering a domain another tenant verified", err,
		connect.CodeAlreadyExists, identitypb.TenantSetupRefusal_TENANT_SETUP_REFUSAL_DOMAIN_VERIFIED_ELSEWHERE)
	held, err := h.Stores.domains.ListDomainsByTenant(ctx, h.ProjectID, theirs.tenantID)
	if err != nil || len(held) != 1 {
		t.Fatalf("the other tenant's domains = %+v (%v)", held, err)
	}
	_, err = o.verify(held[0].ID)
	requireConnectCode(t, "verifying another tenant's domain", err, connect.CodeNotFound)

	elsewhere, err := h.adminClient(harnessAdminSecret).AdminCreateProject(ctx, connect.NewRequest(&identitypb.AdminCreateProjectRequest{
		Name: "Another Project", StorageScopeId: fmt.Sprintf("setup-other-%d", time.Now().UnixNano()),
	}))
	if err != nil {
		t.Fatalf("AdminCreateProject: %v", err)
	}
	other, err := h.adminClient(harnessAdminSecret).AdminCreateTenant(ctx, connect.NewRequest(&identitypb.AdminCreateTenantRequest{
		ProjectId: elsewhere.Msg.GetProjectId(), Name: "Other Tenant",
	}))
	if err != nil {
		t.Fatalf("AdminCreateTenant: %v", err)
	}
	for what, tc := range map[string]struct {
		project string
		code    connect.Code
	}{
		"in another project":              {elsewhere.Msg.GetProjectId(), connect.CodePermissionDenied},
		"naming another project's tenant": {h.ProjectID, connect.CodeNotFound},
	} {
		_, err := o.operator.AdminRegisterTenantDomain(ctx, connect.NewRequest(&identitypb.AdminRegisterTenantDomainRequest{ProjectId: tc.project, TenantId: other.Msg.GetTenantId(), Domain: "reach.example"}))
		requireConnectCode(t, "registering a domain "+what, err, tc.code)
		_, err = o.operator.AdminListTenantDomains(ctx, connect.NewRequest(&identitypb.AdminListTenantDomainsRequest{ProjectId: tc.project, TenantId: other.Msg.GetTenantId()}))
		requireConnectCode(t, "listing domains "+what, err, tc.code)
		_, err = o.operator.AdminCreateTenantInvitation(ctx, connect.NewRequest(&identitypb.AdminCreateTenantInvitationRequest{
			ProjectId: tc.project, TenantId: other.Msg.GetTenantId(), Email: "eve@example.net", Role: service.RoleOwner,
			AccountUsername: "eve", AccountDomain: "reach.example", DisplayName: "Eve",
		}))
		requireConnectCode(t, "inviting "+what, err, tc.code)
	}

	pending, err := o.register(fmt.Sprintf("east-%d.example.com", time.Now().UnixNano()))
	if err != nil {
		t.Fatalf("AdminRegisterTenantDomain: %v", err)
	}
	suspendTenant(t, h, o.tenantID)
	_, err = o.verify(pending.GetDomain().GetId())
	requireSetupRefusal(t, "verifying for a suspended tenant", err,
		connect.CodeFailedPrecondition, identitypb.TenantSetupRefusal_TENANT_SETUP_REFUSAL_NOT_CLAIMED)
	if listed := o.list(t); len(listed) != 1 || listed[0].GetDomain().GetStatus() != service.DomainStatusPending {
		t.Fatalf("a suspended tenant's domains = %+v", listed)
	}

	if _, err := h.adminClient(harnessAdminSecret).AdminRevokeProjectCredential(ctx, connect.NewRequest(&identitypb.AdminRevokeProjectCredentialRequest{
		ProjectId: h.ProjectID, CredentialId: o.credID,
	})); err != nil {
		t.Fatalf("AdminRevokeProjectCredential: %v", err)
	}
	_, registerErr := o.register("revoked.example")
	_, verifyErr := o.verify(pending.GetDomain().GetId())
	_, inviteErr := o.invite("eve", "revoked.example", "eve@example.net", service.RoleOwner)
	_, listErr := o.operator.AdminListTenantDomains(ctx, connect.NewRequest(&identitypb.AdminListTenantDomainsRequest{ProjectId: h.ProjectID, TenantId: o.tenantID}))
	for what, err := range map[string]error{"register": registerErr, "verify": verifyErr, "invite": inviteErr, "list": listErr} {
		requireConnectCode(t, what+" with a revoked credential", err, connect.CodePermissionDenied)
	}
	reasons := waitForTenantOperatorRefusals(t, h.ProjectID, o.actor, 7)
	if want := "[other_project other_project other_project revoked revoked revoked revoked]"; fmt.Sprint(reasons) != want {
		t.Fatalf("tenant_operator_refused reasons = %v, want %v", reasons, want)
	}
}
