package service

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/audit"
)

const (
	invOwnerID = "user-inviter-owner"
	invBotID   = "user-inviter-bot"
)

// invitationRoleFixture is a tenant with an owner, an admin and a non-human
// identity that holds the admin role, all able to invite.
type invitationRoleFixture struct {
	*membershipFixture
	audit   *recordingAuditWriter
	ctx     context.Context
	invited int
}

func newInvitationRoleFixture(t *testing.T) *invitationRoleFixture {
	t.Helper()
	f := newMembershipFixture()
	writer := newRecordingAuditWriter()
	f.svc.audit = audit.NewLogger(writer, mTestProject, zap.NewNop())
	f.seedMember(mTestProject, mTestTenant, invOwnerID, RoleOwner)
	f.seedMember(mTestProject, mTestTenant, mAdminID, RoleAdmin)
	f.seedMember(mTestProject, mTestTenant, invBotID, RoleAdmin)
	f.users.set(mTestProject, &User{ID: invOwnerID, Email: "owner@acme.com", Status: StatusActive})
	f.users.set(mTestProject, &User{ID: mAdminID, Email: "admin@acme.com", Status: StatusActive})
	f.users.set(mTestProject, &User{ID: invBotID, Kind: UserKindNonHuman, OwnerUserID: invOwnerID, Role: RoleAdmin, Status: StatusActive})
	ctx := WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{
		EmailDelivery:      testHostMail,
		ProjectID:          mTestProject,
		Access:             ProjectAccessConfig{Mode: AccessModeOpen},
		Links:              hostLinksChoice,
		NonHumanIdentities: ProjectNonHumanIdentitiesConfig{AllowAdminRoles: true},
	}))
	return &invitationRoleFixture{membershipFixture: f, audit: writer, ctx: ctx}
}

// invite invites a fresh address, since one invited recently is refused.
func (f *invitationRoleFixture) invite(caller, role string) (*CreatedInvitation, error) {
	f.invited++
	return f.svc.CreateTenantInvitation(f.ctx, caller, SessionSignIn{}, mTestTenant, fmt.Sprintf("invitee-%d@acme.com", f.invited), role, "")
}

// An invitation gives at most the role its inviter holds in the tenant: an
// admin cannot make an owner, an owner can.
func TestCreateTenantInvitation_RoleIsAtMostTheInviters(t *testing.T) {
	f := newInvitationRoleFixture(t)

	// No invitation gives ownership, whoever sends it: it moves only by
	// TransferTenantOwnership.
	for _, inviter := range []string{mAdminID, invOwnerID} {
		_, err := f.invite(inviter, RoleOwner)
		require.ErrorIs(t, err, ErrInvalidArgument, "%s inviting an owner", inviter)
	}
	assert.Zero(t, f.mailer.count(), "nothing was stored or sent")

	for _, role := range []string{"", RoleMember, RoleAdmin} {
		out, err := f.invite(mAdminID, role)
		require.NoError(t, err, "an admin inviting as %q", role)
		want := role
		if want == "" {
			want = RoleMember
		}
		assert.Equal(t, want, out.Invitation.Role)
	}

	out, err := f.invite(invOwnerID, RoleAdmin)
	require.NoError(t, err, "an owner inviting an admin")
	assert.Equal(t, RoleAdmin, out.Invitation.Role)
}

// A non-human inviter invites as a member only, however high its own role, and
// each refusal is audited.
func TestCreateTenantInvitation_NonHumanInviterInvitesMembersOnly(t *testing.T) {
	f := newInvitationRoleFixture(t)

	_, err := f.invite(invBotID, RoleAdmin)
	require.ErrorIs(t, err, ErrPermissionDenied, "a non-human identity inviting as an admin")
	_, err = f.invite(invBotID, RoleOwner)
	require.ErrorIs(t, err, ErrInvalidArgument, "a non-human identity inviting as an owner, as anyone would be")
	assert.Equal(t, 1, f.audit.countByEventTypeAndDetail(string(audit.EventTenantAdminRefused), "reason", "non_human_grant"))
	assert.Zero(t, f.mailer.count())

	out, err := f.invite(invBotID, RoleMember)
	require.NoError(t, err)
	assert.Equal(t, RoleMember, out.Invitation.Role)
	_, err = f.invite(invBotID, "")
	assert.NoError(t, err, "a blank role is a member's")
}
