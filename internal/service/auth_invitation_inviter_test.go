package service

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeConsoleMembers map[string]string

func (m fakeConsoleMembers) ConsoleMemberRole(_ context.Context, _, userID string) (string, error) {
	return m[userID], nil
}

// An account invitation is its inviter's act and takes effect when it is
// accepted, so it gives no more than the inviter still may: an admin of the
// project, at a role at least the invitation's.
func TestAcceptInvitation_NeedsTheInviterToStillMayInvite(t *testing.T) {
	const consoleInviter = "console-account-1"
	for name, c := range map[string]struct {
		role     string
		inviter  func(repo *fakeRepo) string
		members  ConsoleMemberRoles
		accepted bool
	}{
		"an admin invites an admin": {RoleAdmin, inviterWith(RoleAdmin, StatusActive), nil, true},
		"an admin invites a member": {RoleMember, inviterWith(RoleAdmin, StatusActive), nil, true},
		"a demoted admin's admin invitation": {
			RoleAdmin, inviterWith(RoleMember, StatusActive), nil, false,
		},
		"a demoted admin's member invitation": {
			RoleMember, inviterWith(RoleMember, StatusActive), nil, false,
		},
		"a deactivated admin's invitation": {
			RoleMember, inviterWith(RoleAdmin, StatusDeactivated), nil, false,
		},
		"a deleted inviter's invitation": {
			RoleMember, func(*fakeRepo) string { return "user-gone" }, nil, false,
		},
		"an invitation that names no inviter": {
			RoleMember, func(*fakeRepo) string { return "" }, nil, false,
		},
		"a console owner's admin invitation": {
			RoleAdmin, func(*fakeRepo) string { return consoleInviter }, fakeConsoleMembers{consoleInviter: ProjectRoleOwner}, true,
		},
		"a console admin's admin invitation": {
			RoleAdmin, func(*fakeRepo) string { return consoleInviter }, fakeConsoleMembers{consoleInviter: ProjectRoleAdmin}, true,
		},
		"a removed console member's invitation": {
			RoleMember, func(*fakeRepo) string { return consoleInviter }, fakeConsoleMembers{}, false,
		},
		"a console inviter on a server with no console": {
			RoleMember, func(*fakeRepo) string { return consoleInviter }, nil, false,
		},
	} {
		t.Run(name, func(t *testing.T) {
			repo := newFakeRepo()
			svc := newTestAuthService(t, repo)
			if c.members != nil {
				svc.WithConsoleMembers(c.members)
			}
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
