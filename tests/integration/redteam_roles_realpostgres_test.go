//go:build integration && realpostgres

package integration

import (
	"context"
	"fmt"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

// Reproductions of the role and invitation defects found in the v6.0.0
// review. Each test states the rule of ADR-0025 §8 it holds the server to,
// drives the attack over the wire against the whole server on a real
// Postgres, and FAILS while the defect is present.

// membershipRole reads userID's role in tenantID straight from the store, ""
// for no membership.
func membershipRole(t *testing.T, h *RedesignHarness, tenantID, userID string) string {
	t.Helper()
	m, err := h.Stores.memberships.GetMembership(context.Background(), h.ProjectID, tenantID, userID)
	require.NoError(t, err)
	if m == nil {
		return ""
	}
	return m.Role
}

// invitedMember gets human into tenant by an invitation from inviter at role.
func invitedMember(t *testing.T, s *nonHumanIdentityStack, inviter interface {
	CreateTenantInvitation(context.Context, *connect.Request[identitypb.CreateTenantInvitationRequest]) (*connect.Response[identitypb.CreateTenantInvitationResponse], error)
}, tenant string, human *stackHuman, role string,
) {
	t.Helper()
	ctx := context.Background()
	_, err := inviter.CreateTenantInvitation(ctx, connect.NewRequest(&identitypb.CreateTenantInvitationRequest{TenantId: tenant, Email: human.email, Role: role}))
	require.NoError(t, err)
	_, err = human.client.AcceptTenantInvitation(ctx, connect.NewRequest(&identitypb.AcceptTenantInvitationRequest{Token: extractMailedToken(t, s.RedesignHarness, human.email)}))
	require.NoError(t, err)
}

// "Ownership moves only by transfer" (ADR-0025 §8; SetTenantMemberRole and
// normalizeInvitationRole say the same). A tenant admin registers a domain of
// their own, proves it, and VerifyDomain grants them the owner role. As a
// second owner they are no longer stopped by the last-owner rule and remove
// the tenant's real owner.
func TestRedTeamRoles_AdminBecomesOwnerByVerifyingADomain(t *testing.T) {
	for name, domainToVerify := range map[string]func(t *testing.T, s *nonHumanIdentityStack, mt managedTenant) string{
		// A domain the admin controls: they register it and publish its record.
		"a_domain_of_their_own": func(t *testing.T, s *nonHumanIdentityStack, mt managedTenant) string {
			domain := fmt.Sprintf("rt-admin-owned-%d.example.net", time.Now().UnixNano())
			claim, err := mt.admin.client.CreateDomain(context.Background(), connect.NewRequest(&identitypb.CreateDomainRequest{
				TenantId: mt.tenantID, Domain: domain, VerificationMethod: service.DomainVerificationDNSTXT,
			}))
			require.NoError(t, err)
			s.DNS.publish(claim.Msg.GetDnsTxtName(), claim.Msg.GetDnsTxtValue())
			return claim.Msg.GetDomain().GetId()
		},
		// No DNS at all: the domain the owner verified, whose record is still
		// published, verifies again for whoever asks.
		"the_tenants_verified_domain_again": func(t *testing.T, _ *nonHumanIdentityStack, mt managedTenant) string {
			listed, err := mt.admin.client.ListTenantDomains(context.Background(), connect.NewRequest(&identitypb.ListTenantDomainsRequest{TenantId: mt.tenantID}))
			require.NoError(t, err)
			require.NotEmpty(t, listed.Msg.GetDomains())
			return listed.Msg.GetDomains()[0].GetId()
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := startNonHumanIdentityStack(t)
			ctx := context.Background()
			mt := newManagedTenant(t, s.RedesignHarness, "rt-domain")
			require.Equal(t, service.RoleAdmin, membershipRole(t, s.RedesignHarness, mt.tenantID, mt.admin.userID))

			_, err := mt.admin.client.VerifyDomain(ctx, connect.NewRequest(&identitypb.VerifyDomainRequest{DomainId: domainToVerify(t, s, mt)}))
			require.NoError(t, err)

			assert.Equal(t, service.RoleAdmin, membershipRole(t, s.RedesignHarness, mt.tenantID, mt.admin.userID),
				"an admin became an owner of the tenant without a transfer")

			_, err = mt.admin.client.RemoveTenantMember(ctx, connect.NewRequest(&identitypb.RemoveTenantMemberRequest{TenantId: mt.tenantID, UserId: mt.owner.userID}))
			assert.Error(t, err, "the admin removed the tenant's owner")
			assert.Equal(t, service.RoleOwner, membershipRole(t, s.RedesignHarness, mt.tenantID, mt.owner.userID),
				"the tenant's owner lost the tenant to its admin")
		})
	}
}

// "It is handed no credential for another account" (ADR-0025 §8); the threat
// model's M10 lists a set-up link by name and says it is off the identity's
// allowlist and refused in the service. CreateTenantInvitation is on the
// allowlist, and with account_username it creates a managed account and
// mails its set-up link to an address the caller chooses. A non-human tenant
// admin so mints a human account on the tenant's verified domain and takes
// its password.
func TestRedTeamRoles_NonHumanTenantAdminIssuesAManagedAccountSetUpLink(t *testing.T) {
	s := startNonHumanIdentityStack(t, enableManagedAccounts)
	ctx := context.Background()
	s.projectConfig(t, map[string]any{
		"access":               map[string]any{"mode": "open", "admit_managed_accounts": true},
		"non_human_identities": map[string]any{"allow_admin_roles": true},
	})
	mt := newManagedTenant(t, s.RedesignHarness, "rt-setup")
	identityOwner := s.human(t, "identity-owner", "member", true)
	identity := s.identity(t, identityOwner)
	// The operator makes the identity the tenant's admin: a tenant owner with
	// no authority over the identity may not (ADR-0025 §8).
	_, err := s.adminClient(harnessAdminSecret).AdminAddTenantAdmin(ctx, connect.NewRequest(&identitypb.AdminAddTenantAdminRequest{ProjectId: s.ProjectID, TenantId: mt.tenantID, UserId: identity, Role: "admin"}))
	require.NoError(t, err)
	c := s.AuthedClient(s.signInToTenant(t, identity, s.enroll(t, identity, newKey(t)), mt.tenantID).GetAccessToken())

	delivery := fmt.Sprintf("rt-outside-%d@example.net", time.Now().UnixNano())
	address := "mole@" + mt.domain
	_, err = c.CreateTenantInvitation(ctx, connect.NewRequest(&identitypb.CreateTenantInvitationRequest{
		TenantId: mt.tenantID, Email: delivery, Role: "member",
		AccountUsername: "mole", AccountDomain: mt.domain, DisplayName: "Mole",
	}))
	if err == nil {
		// Carry the attack through: the link reached the address the identity
		// chose, and whoever reads that mailbox sets the account's password.
		done, setUpErr := setUp(s.RedesignHarness, extractMailedToken(t, s.RedesignHarness, delivery), validPassword)
		if setUpErr == nil {
			t.Errorf("a non-human identity created the human account %s (id %s) and its set-up link was redeemed from %s for a session",
				address, done.GetUser().GetId(), delivery)
		}
	}
	requireRefusedAs(t, "a non-human identity creating a managed account and its set-up link", err, connect.CodePermissionDenied)
	assert.Nil(t, accountAt(t, s.RedesignHarness, address), "the refused call left an account")
}

// The same call redirects a set-up link that is already pending: the
// tenant's owner creates an account for a human and mails them its link, and
// the non-human tenant admin has a new link for that account mailed to an
// address of its own choosing. The first link is revoked, so the human the
// account was made for is locked out of it and the identity's side sets its
// password.
func TestRedTeamRoles_NonHumanTenantAdminRedirectsAPendingSetUpLink(t *testing.T) {
	s := startNonHumanIdentityStack(t, enableManagedAccounts)
	ctx := context.Background()
	s.projectConfig(t, map[string]any{
		"access":               map[string]any{"mode": "open", "admit_managed_accounts": true},
		"non_human_identities": map[string]any{"allow_admin_roles": true},
	})
	mt := newManagedTenant(t, s.RedesignHarness, "rt-redirect")
	identityOwner := s.human(t, "identity-owner", "member", true)
	identity := s.identity(t, identityOwner)
	// The operator makes the identity the tenant's admin: a tenant owner with
	// no authority over the identity may not (ADR-0025 §8).
	_, err := s.adminClient(harnessAdminSecret).AdminAddTenantAdmin(ctx, connect.NewRequest(&identitypb.AdminAddTenantAdminRequest{ProjectId: s.ProjectID, TenantId: mt.tenantID, UserId: identity, Role: "admin"}))
	require.NoError(t, err)
	c := s.AuthedClient(s.signInToTenant(t, identity, s.enroll(t, identity, newKey(t)), mt.tenantID).GetAccessToken())

	home := fmt.Sprintf("ann-home-%d@example.net", time.Now().UnixNano())
	created, err := createManaged(mt.owner, "ann", mt.domain, "Ann Lee", home, service.RoleMember)
	require.NoError(t, err)
	annsToken := extractMailedToken(t, s.RedesignHarness, home)
	time.Sleep(1100 * time.Millisecond) // the stack's one-second resend cooldown

	elsewhere := fmt.Sprintf("rt-elsewhere-%d@example.net", time.Now().UnixNano())
	_, err = c.CreateTenantInvitation(ctx, connect.NewRequest(&identitypb.CreateTenantInvitationRequest{
		TenantId: mt.tenantID, Email: elsewhere, Role: "member",
		AccountUsername: "ann", AccountDomain: mt.domain, DisplayName: "Ann Lee",
	}))
	if err == nil {
		done, setUpErr := setUp(s.RedesignHarness, extractMailedToken(t, s.RedesignHarness, elsewhere), validPassword)
		if setUpErr == nil && done.GetUser().GetId() == created.GetInvitation().GetUserId() {
			t.Errorf("a non-human identity had the set-up link of %s mailed to %s, where it was redeemed for a session", "ann@"+mt.domain, elsewhere)
		}
		if _, annErr := setUp(s.RedesignHarness, annsToken, validPassword); annErr != nil {
			t.Errorf("the human the account was made for can no longer set it up: %v", annErr)
		}
	}
	requireRefusedAs(t, "a non-human identity re-issuing a managed account's set-up link", err, connect.CodePermissionDenied)
}

// "A non-human identity gives only the member role" (tenantAct.grant;
// threat model M9: an identity invites as member). The rule is held on the
// invitation alone: the identity invites a human as member and then sets
// that member's role to admin, so the human it brought in governs the
// tenant after the identity's key is revoked.
func TestRedTeamRoles_NonHumanTenantAdminMakesAHumanAnAdmin(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	ctx := context.Background()
	s.settings(t, map[string]any{"allow_admin_roles": true})
	owner := s.human(t, "owner", "member", true)
	tenant := tenantOf(t, owner, "acme-roles")
	identity := s.identity(t, owner)
	addToTenant(t, owner, tenant, identity)
	_, err := owner.client.SetTenantMemberRole(ctx, connect.NewRequest(&identitypb.SetTenantMemberRoleRequest{TenantId: tenant, UserId: identity, Role: "admin"}))
	require.NoError(t, err)
	c := s.AuthedClient(s.signInToTenant(t, identity, s.enroll(t, identity, newKey(t)), tenant).GetAccessToken())

	pawn := s.human(t, "pawn", "member", false)
	_, err = c.CreateTenantInvitation(ctx, connect.NewRequest(&identitypb.CreateTenantInvitationRequest{TenantId: tenant, Email: pawn.email, Role: "admin"}))
	requireRefusedAs(t, "an identity inviting an admin", err, connect.CodePermissionDenied, connect.CodeInvalidArgument)
	invitedMember(t, s, c, tenant, pawn, "member")
	require.Equal(t, service.RoleMember, membershipRole(t, s.RedesignHarness, tenant, pawn.id))

	_, err = c.SetTenantMemberRole(ctx, connect.NewRequest(&identitypb.SetTenantMemberRoleRequest{TenantId: tenant, UserId: pawn.id, Role: "admin"}))
	assert.Error(t, err, "an identity that may invite only as member made the member it invited an admin")
	assert.Equal(t, service.RoleMember, membershipRole(t, s.RedesignHarness, tenant, pawn.id),
		"a non-human identity gave the admin role")
}

// The project-level twin: InviteUser refuses an admin-role identity, and
// UpdateUser lets it make any human a project admin.
func TestRedTeamRoles_NonHumanProjectAdminMakesAHumanAnAdmin(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	ctx := context.Background()
	s.settings(t, map[string]any{"allow_admin_roles": true})
	admin := s.human(t, "admin", "admin", true)
	identity := s.identity(t, admin)
	require.NoError(t, setRole(admin, identity, "admin"))
	c := s.AuthedClient(s.mustSignIn(t, identity, s.enroll(t, identity, newKey(t))).GetAccessToken())
	pawn := s.human(t, "pawn", "member", false)

	_, err := c.InviteUser(ctx, connect.NewRequest(&identitypb.InviteUserRequest{Email: "invitee@example.com", Role: "admin"}))
	requireRefusedAs(t, "an admin identity inviting a project admin", err, connect.CodePermissionDenied, connect.CodeInvalidArgument)

	_, err = c.UpdateUser(ctx, connect.NewRequest(&identitypb.UpdateUserRequest{UserId: pawn.id, Role: "admin"}))
	assert.Error(t, err, "an admin identity made a human a project admin")
	stored, err := s.users.GetUser(ctx, pawn.id)
	require.NoError(t, err)
	assert.Equal(t, service.RoleMember, stored.Role, "a non-human identity gave the project admin role")
}

// "X's owner, a project admin and the operator may do to X everything"
// (ADR-0025 §8). The reach rule stops a caller at an identity that is an
// admin of a tenant the caller is not an admin of, and any tenant's owner
// may add any identity of the project to their tenant by its id and make it
// an admin there. So a human who is neither X's owner nor a project admin
// takes from X's owner, and from every project admin, the power to add a
// key to X, hand it on or reactivate it, and X's owner cannot take X out of
// that tenant.
func TestRedTeamRoles_AStrangersTenantLocksAnIdentityFromItsOwner(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	ctx := context.Background()
	s.settings(t, map[string]any{"allow_admin_roles": true})
	victim := s.human(t, "victim", "member", true)
	projectAdmin := s.human(t, "project-admin", "admin", true)
	identity := s.identity(t, victim)
	require.NoError(t, addKey(victim, addKeyRequest(identity, newKey(t))), "the owner enrolls a key before the attack")

	stranger := s.human(t, "stranger", "member", false)
	tenant := tenantOf(t, stranger, "acme-trap")
	// Adding an identity to a tenant takes authority over the identity as well
	// as over the tenant (ADR-0025 §8): the stranger has the one, not the other.
	_, err := stranger.client.AddNonHumanIdentityTenantMember(ctx, connect.NewRequest(&identitypb.AddNonHumanIdentityTenantMemberRequest{TenantId: tenant, NonHumanIdentityId: identity}))
	requireRefusedAs(t, "a stranger adding another's identity to their tenant", err, connect.CodePermissionDenied)

	assert.NoError(t, addKey(victim, addKeyRequest(identity, newKey(t))), "the owner can no longer add a key to its own identity")
	_, err = victim.client.DeactivateNonHumanIdentity(ctx, connect.NewRequest(&identitypb.DeactivateNonHumanIdentityRequest{NonHumanIdentityId: identity}))
	require.NoError(t, err)
	_, err = victim.client.ReactivateNonHumanIdentity(ctx, connect.NewRequest(&identitypb.ReactivateNonHumanIdentityRequest{NonHumanIdentityId: identity}))
	assert.NoError(t, err, "the owner can no longer reactivate its own identity")
	_, err = victim.client.DeactivateNonHumanIdentity(ctx, connect.NewRequest(&identitypb.DeactivateNonHumanIdentityRequest{NonHumanIdentityId: identity}))
	require.NoError(t, err)
	_, err = projectAdmin.client.ReactivateNonHumanIdentity(ctx, connect.NewRequest(&identitypb.ReactivateNonHumanIdentityRequest{NonHumanIdentityId: identity}))
	assert.NoError(t, err, "a project admin can no longer reactivate the identity")
}

// The project's own invitations have the same gap ("in the tenant and in the
// project alike"): an admin invites an admin, a second admin takes the
// first's role away, and the invitation still creates a project admin.
func TestRedTeamRoles_DemotedAdminsProjectInvitationStillGivesAdmin(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	ctx := context.Background()
	inviter := s.human(t, "inviter", "admin", false)
	other := s.human(t, "other-admin", "admin", false)
	address := fmt.Sprintf("rt-accomplice-%d@example.com", time.Now().UnixNano())
	invited, err := inviter.client.InviteUser(ctx, connect.NewRequest(&identitypb.InviteUserRequest{Email: address, Role: "admin"}))
	require.NoError(t, err)
	token := invited.Msg.GetInvitationToken()
	if token == "" {
		token = extractMailedToken(t, s.RedesignHarness, address)
	}

	_, err = other.client.UpdateUser(ctx, connect.NewRequest(&identitypb.UpdateUserRequest{UserId: inviter.id, Role: "member"}))
	require.NoError(t, err)
	_, err = inviter.client.InviteUser(ctx, connect.NewRequest(&identitypb.InviteUserRequest{Email: "late@example.com", Role: "member"}))
	requireRefusedAs(t, "the demoted admin inviting anyone", err, connect.CodePermissionDenied)

	accepted, err := s.Client.AcceptInvitation(ctx, connect.NewRequest(&identitypb.AcceptInvitationRequest{InvitationToken: token, Password: nonHumanIdentityStackPassword}))
	if err == nil {
		assert.NotEqual(t, service.RoleAdmin, accepted.Msg.GetUser().GetRole(), "an invitation gave a role its inviter does not hold")
	}
	assert.Error(t, err, "an invitation whose inviter no longer holds its role was accepted")
}

// "An invitation's role is at most the inviter's own" (ADR-0025 §8). The
// rule is read when the invitation is made and not when it is accepted: an
// admin invites an admin, is demoted to member (or removed), and the
// invitation still makes its redeemer an admin. A managed set-up link, and
// an invitation that admits a sign-up, are refused once their issuer may no
// longer invite (issuerStillMayIssue, OpenInvitationForToken); this one is
// not.
func TestRedTeamRoles_DemotedInvitersInvitationStillGivesAdmin(t *testing.T) {
	for name, strip := range map[string]func(owner, inviter *stackHuman, tenant string) error{
		"demoted": func(owner, inviter *stackHuman, tenant string) error {
			_, err := owner.client.SetTenantMemberRole(context.Background(), connect.NewRequest(&identitypb.SetTenantMemberRoleRequest{TenantId: tenant, UserId: inviter.id, Role: "member"}))
			return err
		},
		"removed": func(owner, inviter *stackHuman, tenant string) error {
			_, err := owner.client.RemoveTenantMember(context.Background(), connect.NewRequest(&identitypb.RemoveTenantMemberRequest{TenantId: tenant, UserId: inviter.id}))
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := startNonHumanIdentityStack(t)
			ctx := context.Background()
			owner := s.human(t, "owner", "member", false)
			tenant := tenantOf(t, owner, "acme-stale-"+name)
			inviter := s.human(t, "inviter", "member", false)
			invitedMember(t, s, owner.client, tenant, inviter, "admin")
			accomplice := s.human(t, "accomplice", "member", false)
			_, err := inviter.client.CreateTenantInvitation(ctx, connect.NewRequest(&identitypb.CreateTenantInvitationRequest{TenantId: tenant, Email: accomplice.email, Role: "admin"}))
			require.NoError(t, err)
			token := extractMailedToken(t, s.RedesignHarness, accomplice.email)

			require.NoError(t, strip(owner, inviter, tenant))

			_, err = accomplice.client.AcceptTenantInvitation(ctx, connect.NewRequest(&identitypb.AcceptTenantInvitationRequest{Token: token}))
			assert.Error(t, err, "an invitation whose inviter no longer holds its role was accepted")
			assert.NotEqual(t, service.RoleAdmin, membershipRole(t, s.RedesignHarness, tenant, accomplice.id),
				"an invitation gave a role its inviter does not hold")
		})
	}
}
