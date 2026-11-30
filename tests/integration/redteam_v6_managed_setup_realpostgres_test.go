//go:build integration && realpostgres

package integration

import (
	"context"
	"fmt"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
)

// A non-human identity is handed no credential for another account
// (ADR-0025 §8): it invites nobody, and the project-level way to make an
// account with a credential (CreateUsernameUser) refuses it. As a tenant's
// admin it may still ask for a managed account's set-up link, a credential
// that makes a human account, and have it sent to a mailbox it chooses; and
// it may re-send a human's pending set-up link to that mailbox, so whoever
// runs the identity sets the human's account up.
func TestRedTeam_NonHumanTenantAdminDirectsAHumansSetUpLink(t *testing.T) {
	s := startNonHumanIdentityStack(t, enableManagedAccounts, func(c *config.Config) { c.TenantInvitationResendCooldownSeconds = 1 })
	ctx := context.Background()
	s.projectConfig(t, map[string]any{
		"access":               map[string]any{"mode": "open", "admit_managed_accounts": true},
		"non_human_identities": map[string]any{"allow_admin_roles": true},
	})
	mt := newManagedTenant(t, s.RedesignHarness, "acme")
	owner := &stackHuman{id: mt.owner.userID, client: mt.owner.client}
	identity := s.identity(t, owner)
	addToTenant(t, owner, mt.tenantID, identity)
	_, err := owner.client.SetTenantMemberRole(ctx, connect.NewRequest(&identitypb.SetTenantMemberRoleRequest{TenantId: mt.tenantID, UserId: identity, Role: "admin"}))
	require.NoError(t, err)
	key := s.enroll(t, identity, newKey(t))
	bot := ownerCaller{client: s.AuthedClient(s.signInToTenant(t, identity, key, mt.tenantID).GetAccessToken()), userID: identity, tenantID: mt.tenantID}

	// The human owner asks for Ann's account; Ann has not set it up yet.
	_, err = createManaged(mt.owner, "ann", mt.domain, "Ann Lee", fmt.Sprintf("ann-%d@example.com", time.Now().UnixNano()), service.RoleMember)
	require.NoError(t, err)
	time.Sleep(1100 * time.Millisecond)

	botMailbox := fmt.Sprintf("bot-operator-%d@example.net", time.Now().UnixNano())
	_, err = createManaged(bot, "ann", mt.domain, "Ann Lee", botMailbox, service.RoleMember)
	if err == nil {
		// Whoever reads the identity's mailbox now sets Ann's account up.
		signedUp, setUpErr := setUp(s.RedesignHarness, extractMailedToken(t, s.RedesignHarness, botMailbox), validPassword)
		t.Fatalf("an identity re-sent a human's set-up link to its own mailbox; setting Ann's account up from it: account=%q err=%v",
			signedUp.GetUser().GetEmail(), setUpErr)
	}
	requireRefusedAs(t, "an identity re-sending a human's set-up link to its own mailbox", err, connect.CodePermissionDenied)
	_, err = createManaged(bot, "mallory", mt.domain, "Mallory", botMailbox, service.RoleMember)
	requireRefusedAs(t, "an identity making a human account whose set-up link it receives", err, connect.CodePermissionDenied)
}

// A non-human identity that is a tenant's admin grants the member role
// alone: an invitation or set-up link it asks for refuses admin
// (tenantAct.grant, "non_human_grant"). SetTenantMemberRole names no grant,
// so the same identity makes any human member of the tenant its admin.
func TestRedTeam_NonHumanTenantAdminMakesAHumanTenantAdmin(t *testing.T) {
	s := startNonHumanIdentityStack(t, enableManagedAccounts)
	ctx := context.Background()
	s.projectConfig(t, map[string]any{
		"access":               map[string]any{"mode": "open", "admit_managed_accounts": true},
		"non_human_identities": map[string]any{"allow_admin_roles": true},
	})
	mt := newManagedTenant(t, s.RedesignHarness, "acme")
	owner := &stackHuman{id: mt.owner.userID, client: mt.owner.client}
	identity := s.identity(t, owner)
	addToTenant(t, owner, mt.tenantID, identity)
	_, err := owner.client.SetTenantMemberRole(ctx, connect.NewRequest(&identitypb.SetTenantMemberRoleRequest{TenantId: mt.tenantID, UserId: identity, Role: "admin"}))
	require.NoError(t, err)
	key := s.enroll(t, identity, newKey(t))
	bot := s.AuthedClient(s.signInToTenant(t, identity, key, mt.tenantID).GetAccessToken())

	member := s.human(t, "member", "member", false).id
	_, err = s.Stores.memberships.UpsertMembership(ctx, &service.TenantMembership{
		ProjectID: s.ProjectID, TenantID: mt.tenantID, UserID: member,
		Source: service.MembershipSourceAdded, Role: service.RoleMember, Status: service.MembershipStatusActive,
	})
	require.NoError(t, err)

	_, err = bot.CreateTenantInvitation(ctx, connect.NewRequest(&identitypb.CreateTenantInvitationRequest{
		TenantId: mt.tenantID, Email: fmt.Sprintf("invitee-%d@example.net", time.Now().UnixNano()), Role: "admin",
	}))
	requireRefusedAs(t, "baseline: an identity inviting an admin", err, connect.CodePermissionDenied)
	_, err = bot.SetTenantMemberRole(ctx, connect.NewRequest(&identitypb.SetTenantMemberRoleRequest{TenantId: mt.tenantID, UserId: member, Role: "admin"}))
	requireRefusedAs(t, "an identity making a human member the tenant's admin", err, connect.CodePermissionDenied)
}
