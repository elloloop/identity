package tenant

import (
	"strconv"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

// TestAGroupIsMadeAndUsed follows one group from the day it is made until it is deleted.
func TestAGroupIsMadeAndUsed(t *testing.T) {
	t.Parallel()
	b, ctx := newGroupsBench(t)
	ann, bob := groupsHuman(ctx, t, b.db, "ann"), groupsHuman(ctx, t, b.db, "bob")

	crew, err := b.CreateGroup(ctx, "Crew", "Who sails")
	require.NoError(t, err)
	_, err = b.CreateGroup(ctx, "Deck", "")
	require.NoError(t, err)

	sailors, err := b.ChangeGroup(ctx, crew.ID, "100% sailors", "")
	require.NoError(t, err)
	assert.Equal(t, "Who sails", sailors.Description)
	groups, next, err := b.ListGroups(ctx, "0% S", "", 0)
	require.NoError(t, err)
	assert.Empty(t, next)
	require.Len(t, groups, 1)
	assert.Equal(t, sailors, groups[0])

	_, err = b.CreateGroup(ctx, "100% sailors", "")
	groupsRefused(t, err, connect.CodeAlreadyExists, refusal.GroupNameTaken)
	_, err = b.ChangeGroup(ctx, crew.ID, "Deck", "")
	groupsRefused(t, err, connect.CodeAlreadyExists, refusal.GroupNameTaken)

	b.said()
	require.NoError(t, b.AddToGroup(ctx, crew.ID, ann))
	require.NoError(t, b.AddToGroup(ctx, crew.ID, bob))
	require.NoError(t, b.AddToGroup(ctx, crew.ID, bob))
	assert.Equal(t, []string{"group_member_added", "group_member_added"}, b.said(), "the second time wrote nothing")

	b.apps.asked = nil
	require.NoError(t, b.RemoveFromGroup(ctx, crew.ID, ann))
	assert.Equal(t, []string{ann}, b.apps.asked)
	require.NoError(t, b.AddToGroup(ctx, crew.ID, ann))

	_, err = b.db.Exec(ctx, `UPDATE users SET status = $3 WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, bob, identity.StatusDeactivated)
	require.NoError(t, err)
	members, _, err := b.GroupMembers(ctx, crew.ID, "", 0)
	require.NoError(t, err)
	require.Len(t, members, 2, "one who was closed is in it as before")
	assert.Equal(t, []string{ann, bob}, []string{members[0].ID, members[1].ID})
	assert.Equal(t, identity.StatusDeactivated, members[1].Status)

	other := identity.WithCaller(storetest.Project(t, b.db), identity.CallerOf(ctx))
	stranger := groupsHuman(other, t, b.db, "ann")
	_, err = b.ChangeGroup(other, crew.ID, "Ours", "")
	groupsRefused(t, err, connect.CodeNotFound, refusal.GroupUnknown)
	groupsRefused(t, b.AddToGroup(other, crew.ID, stranger), connect.CodeNotFound, refusal.GroupUnknown)
	groupsRefused(t, b.RemoveFromGroup(other, crew.ID, stranger), connect.CodeNotFound, refusal.GroupUnknown)
	groupsRefused(t, b.DeleteGroup(other, crew.ID), connect.CodeNotFound, refusal.GroupUnknown)
	_, _, err = b.GroupMembers(other, crew.ID, "", 0)
	groupsRefused(t, err, connect.CodeNotFound, refusal.GroupUnknown)
	groupsRefused(t, b.AddToGroup(ctx, crew.ID, stranger), connect.CodeNotFound, refusal.GroupAccountUnknown)

	robot := groupsNonHuman(ctx, t, b.db, "robot")
	byRobot := identity.WithCaller(ctx, identity.Caller{
		UserID: groupsNonHuman(ctx, t, b.db, "admin"), Claims: identity.Claims{Kind: identity.ClaimNonHuman},
	})
	groupsRefused(t, b.AddToGroup(byRobot, crew.ID, robot), connect.CodePermissionDenied, refusal.GroupAccountUnknown)

	b.apps.asked = nil
	require.NoError(t, b.DeleteGroup(ctx, crew.ID))
	assert.Equal(t, []string{ann, bob}, b.apps.asked)
	assert.Empty(t, b.in(ctx, t, crew.ID))
	groups, _, err = b.ListGroups(ctx, "", "", 0)
	require.NoError(t, err)
	require.Len(t, groups, 1)
	assert.Equal(t, "Deck", groups[0].Name)
}

// TestAHumanLeavesAGroupWhileAnAppAdmits lets the two meet, twenty times. Whoever comes first, nobody is left inside
// an app by a group they are not in.
func TestAHumanLeavesAGroupWhileAnAppAdmits(t *testing.T) {
	t.Parallel()
	const rounds = 20
	b, ctx := newGroupsBench(t, func(c *pgxpool.Config) { c.MaxConns = 4 })
	crew := b.made(ctx, t, "Crew")
	b.app(ctx, t, "books", crew.ID)

	for n := range rounds {
		ann := groupsHuman(ctx, t, b.db, "ann "+strconv.Itoa(n))
		require.NoError(t, b.AddToGroup(ctx, crew.ID, ann))

		var left, admitted error
		var opened bool
		begin := make(chan struct{})
		var both sync.WaitGroup
		both.Go(func() {
			<-begin
			left = b.RemoveFromGroup(ctx, crew.ID, ann)
		})
		both.Go(func() {
			<-begin
			opened, admitted = b.apps.open(ctx, "books", ann)
		})
		close(begin)
		both.Wait()

		require.NoError(t, left)
		require.NoError(t, admitted)
		assert.Empty(t, b.apps.inside(ctx, t, ann), "opened: %t", opened)
		again, err := b.apps.open(ctx, "books", ann)
		require.NoError(t, err)
		assert.False(t, again, "the group opens nothing to them any more")
	}
}
