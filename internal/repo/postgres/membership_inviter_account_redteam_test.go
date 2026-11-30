package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// TestMembershipStore_GrantInvitedMembershipNeedsAnInviterWhoMayStillAct:
// an invitation is its inviter's act, so accepting it needs an inviter who
// may still invite. The open-invitation query that admits a sign-up already
// refuses an inviter whose account is no longer active, or is a non-human
// identity. Accepting must hold the inviter to the same rule; checking the
// membership row alone is not enough. Deactivating an account, through
// DeactivateUser, SCIM or a non-human identity's kill switch, leaves its
// tenant memberships active, so the membership row does not show it.
func TestMembershipStore_GrantInvitedMembershipNeedsAnInviterWhoMayStillAct(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping inviter account test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	require.NoError(t, truncateAll(ctx, dsn))
	ms, _, projectID, tenantID, _, invitee := newMembershipFixture(ctx, t, dsn)

	repo, err := New(ctx, Config{DSN: dsn, MaxConns: 2, ConnTimeout: 5 * time.Second, ProjectID: projectID})
	require.NoError(t, err)
	t.Cleanup(repo.Close)

	for name, c := range map[string]struct {
		kind, status, invited string
	}{
		"a deactivated human admin's admin invitation":  {service.UserKindHuman, service.StatusDeactivated, service.RoleAdmin},
		"a deactivated human admin's member invitation": {service.UserKindHuman, service.StatusDeactivated, service.RoleMember},
		"a deactivated non-human admin's invitation":    {service.UserKindNonHuman, service.StatusDeactivated, service.RoleMember},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ms.RemoveMembership(ctx, projectID, tenantID, invitee)
			require.NoError(t, err)
			now := time.Now()
			u := &service.User{
				Email: "", Status: service.StatusActive, Kind: c.kind, Name: "Inviter",
				CreatedAt: now, UpdatedAt: now,
			}
			if c.kind == service.UserKindNonHuman {
				owner, err := repo.CreateUser(ctx, &service.User{Email: "owner-" + now.Format("150405.000000000") + "@acme.com", Status: service.StatusActive, CreatedAt: now, UpdatedAt: now})
				require.NoError(t, err)
				u.OwnerUserID = owner
			} else {
				u.Email = "inviter-" + now.Format("150405.000000000") + "@acme.com"
			}
			inviter, err := repo.CreateUser(ctx, u)
			require.NoError(t, err)
			_, err = ms.UpsertMembership(ctx, &service.TenantMembership{
				ProjectID: projectID, TenantID: tenantID, UserID: inviter, Role: service.RoleAdmin,
				Source: service.MembershipSourceAdded, Status: service.MembershipStatusActive,
			})
			require.NoError(t, err)
			// The account loses its standing; its membership row is untouched,
			// as DeactivateUser and the non-human kill switches leave it.
			_, err = repo.pool.forProject(projectID).Exec(ctx,
				`UPDATE users SET status = $3 WHERE project_id = $1 AND id = $2`, projectID, inviter, c.status)
			require.NoError(t, err)

			_, _, err = ms.GrantInvitedMembership(ctx, &service.TenantInvitation{
				ProjectID: projectID, TenantID: tenantID, InvitedBy: inviter, Role: c.invited,
			}, invitee, adminsMayInvite(c.invited))

			require.ErrorIs(t, err, service.ErrInviterMayNoLongerInvite,
				"an invitation whose inviter's account is %s still granted %s", c.status, c.invited)
			got, getErr := ms.GetMembership(ctx, projectID, tenantID, invitee)
			require.NoError(t, getErr)
			require.Nil(t, got, "a refused invitation granted a membership")
		})
	}
}
