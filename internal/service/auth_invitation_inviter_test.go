package service

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An account invitation is its inviter's act and takes effect when it is
// accepted, so it gives no more than the inviter still may: an admin of the
// project, at a role at least the invitation's.
func TestAcceptInvitation_NeedsTheInviterToStillMayInvite(t *testing.T) {
	for name, c := range map[string]struct {
		role     string
		inviter  func(repo *fakeRepo) string
		accepted bool
	}{
		"an admin invites an admin": {RoleAdmin, inviterWith(RoleAdmin, StatusActive), true},
		"an admin invites a member": {RoleMember, inviterWith(RoleAdmin, StatusActive), true},
		"a demoted admin's admin invitation": {
			RoleAdmin, inviterWith(RoleMember, StatusActive), false,
		},
		"a demoted admin's member invitation": {
			RoleMember, inviterWith(RoleMember, StatusActive), false,
		},
		"a deactivated admin's invitation": {
			RoleMember, inviterWith(RoleAdmin, StatusDeactivated), false,
		},
		"a deleted inviter's invitation": {
			RoleMember, func(*fakeRepo) string { return "user-gone" }, false,
		},
		"an invitation that names no inviter": {
			RoleMember, func(*fakeRepo) string { return "" }, false,
		},
	} {
		t.Run(name, func(t *testing.T) {
			repo := newFakeRepo()
			svc := newTestAuthService(t, repo)
			invitee := seedUser(repo, "invited@example.com", "", StatusInvited)
			repo.mu.Lock()
			invitee.Role = c.role
			repo.mu.Unlock()
			const token = "inviter-authority-token"
			// A named inviter is seeded even for an empty id, which seedInvitation
			// would otherwise default.
			inviterID := c.inviter(repo)
			inv := &InvitationRecord{
				TokenHash: hashInvitationToken(token), Email: invitee.Email, UserID: invitee.ID,
				InvitedBy: inviterID, Role: c.role,
				ExpiresAt: time.Now().Add(time.Hour).UnixMilli(), CreatedAt: time.Now().UnixMilli(),
			}
			if inviterID == "" {
				repo.mu.Lock()
				inv.NodeID = nextNodeID()
				cp := *inv
				repo.invitations[inv.NodeID] = &cp
				repo.mu.Unlock()
			} else {
				seedInvitation(repo, inv)
			}

			result, err := svc.AcceptInvitation(context.Background(), token, strongPW, "", "", "")

			if c.accepted {
				require.NoError(t, err)
				assert.Equal(t, c.role, result.User.Role)
				return
			}
			require.ErrorIs(t, err, ErrInviterMayNoLongerInvite)
			require.ErrorIs(t, err, ErrPermissionDenied)
			stored, getErr := repo.GetUser(context.Background(), invitee.ID)
			require.NoError(t, getErr)
			assert.Equal(t, StatusInvited, stored.Status, "a refused invitation set the account up")
			assert.Empty(t, stored.PasswordHash, "a refused invitation set a password")
			got, findErr := repo.FindInvitationByHash(context.Background(), hashInvitationToken(token))
			require.NoError(t, findErr)
			assert.Zero(t, got.AcceptedAt, "a refused invitation was spent")
		})
	}
}

// The rule a store applies to the inviter follows effectiveRole: a non-human
// identity acts as a member unless its project lets it hold an admin role, so
// its admin role invites only where that setting is on, and an account that is
// not active or is merged away holds nothing.
func TestInviterAuthority_FollowsTheRoleTheInviterActsWith(t *testing.T) {
	allowing := WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{
		EmailDelivery:      testHostMail,
		NonHumanIdentities: ProjectNonHumanIdentitiesConfig{AllowAdminRoles: true},
	}))
	for name, c := range map[string]struct {
		ctx     context.Context
		inviter *User
		invites string
		admits  bool
	}{
		"an active admin invites an admin": {
			context.Background(), &User{Role: RoleAdmin, Status: StatusActive}, RoleAdmin, true,
		},
		"an active admin cannot invite an owner": {
			context.Background(), &User{Role: RoleAdmin, Status: StatusActive}, RoleOwner, false,
		},
		"an active owner invites an admin": {
			context.Background(), &User{Role: RoleOwner, Status: StatusActive}, RoleAdmin, true,
		},
		"an active member invites no one": {
			context.Background(), &User{Role: RoleMember, Status: StatusActive}, RoleMember, false,
		},
		"a deactivated admin invites no one": {
			context.Background(), &User{Role: RoleAdmin, Status: StatusDeactivated}, RoleMember, false,
		},
		"a merged admin invites no one": {
			context.Background(), &User{Role: RoleAdmin, Status: StatusActive, MergedIntoUserID: "user-2"}, RoleMember, false,
		},
		"an anonymous admin invites no one": {
			context.Background(), &User{Role: RoleAdmin, Status: StatusActive, IsAnonymous: true}, RoleMember, false,
		},
		"an admin pending deletion still invites, as a sign-in cancels the deletion": {
			context.Background(), &User{Role: RoleAdmin, Status: StatusPendingDeletion}, RoleMember, true,
		},
		"a non-human admin where admin roles are off": {
			context.Background(), &User{Kind: UserKindNonHuman, Role: RoleAdmin, Status: StatusActive}, RoleMember, false,
		},
		"a non-human admin where admin roles are on": {
			allowing, &User{Kind: UserKindNonHuman, Role: RoleAdmin, Status: StatusActive}, RoleMember, true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			rule := inviterAuthority(c.ctx, &InvitationRecord{Role: c.invites})
			assert.Equal(t, c.admits, rule.Admits(c.inviter, ""))
		})
	}
	t.Run("a console role is read only for an inviter that is no account", func(t *testing.T) {
		rule := inviterAuthority(context.Background(), &InvitationRecord{Role: RoleAdmin})
		assert.True(t, rule.Admits(nil, ProjectRoleOwner))
		assert.True(t, rule.Admits(nil, ProjectRoleAdmin))
		assert.False(t, rule.Admits(nil, ""))
		assert.False(t, rule.Admits(&User{Role: RoleMember, Status: StatusActive}, ProjectRoleOwner),
			"an account of the project is judged by what it holds, not by a console role")
	})
}

// inviterWith seeds the account that sent an invitation, holding role in
// status, and returns its id.
func inviterWith(role, status string) func(repo *fakeRepo) string {
	return func(repo *fakeRepo) string {
		inviter := seedUser(repo, "sender@example.com", "", status)
		repo.mu.Lock()
		inviter.Role = role
		repo.mu.Unlock()
		return inviter.ID
	}
}
