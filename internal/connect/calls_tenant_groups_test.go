package connect

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/internal/tenant"
)

// tenantGroupCallsEvents runs every change, and keeps the requests that came with an id.
type tenantGroupCallsEvents struct {
	identity.Events
	db   *store.DB
	sent map[string]proto.Message
}

func (e tenantGroupCallsEvents) Audit(context.Context, ...identity.AuditEvent) error { return nil }

func (e tenantGroupCallsEvents) Once(ctx context.Context, requestID string, request proto.Message, _ any, do func(ctx context.Context) error) error {
	if requestID != "" {
		e.sent[requestID] = request
	}
	return e.db.InTx(ctx, do)
}

// tenantGroupCallsPeople has the accounts of the tables.
type tenantGroupCallsPeople struct {
	tenant.People
	users *store.Users
}

func (p tenantGroupCallsPeople) Lock(ctx context.Context, userIDs ...string) ([]identity.User, error) {
	return p.users.Lock(ctx, userIDs...)
}

// newTenantGroupCalls returns the calls on the real tables, in a project that has the companies Acme and Beta, with
// alice, who owns Acme and calls, and bob, who is a member there.
func newTenantGroupCalls(t *testing.T) (c tenantCalls, ctx context.Context, sent map[string]proto.Message) {
	t.Helper()
	db, ctx := storetest.New(t)
	projectID, tenants, places := identity.ProjectOf(ctx).ID, store.NewTenants(db), store.NewMemberships(db)
	for _, name := range []string{"acme", "beta"} {
		require.NoError(t, tenants.Add(ctx, identity.Tenant{
			ID: projectID + "-" + name, ProjectID: projectID, Name: name, Status: "claimed", CreatedAtMs: 1, UpdatedAtMs: 1,
		}))
	}
	for name, role := range map[string]string{"alice": identity.RoleOwner, "bob": identity.RoleMember} {
		_, err := db.Exec(ctx, `
			INSERT INTO users (id, project_id, name, status, created_at_ms, updated_at_ms)
			VALUES ($1, $2, $3, 'active', 1, 1)`, projectID+"-"+name, projectID, name)
		require.NoError(t, err)
		address := storetest.Address(ctx, t, db, projectID+"-"+name, name+"@acme.example", 1)
		added, err := places.Insert(ctx, identity.TenantMembership{
			ID: identity.NewID(), ProjectID: projectID, TenantID: projectID + "-acme", UserID: projectID + "-" + name, IdentifierID: address,
			Source: identity.ByAdding, Role: role, Status: identity.PlaceActive, CreatedAtMs: 1, UpdatedAtMs: 1,
		})
		require.NoError(t, err)
		require.True(t, added)
	}
	sent = map[string]proto.Message{}
	c = tenantCalls{tenants: tenant.New(tenant.Deps{
		DB: db, Tenants: tenants, Rules: store.NewTenantRules(db), Groups: store.NewGroups(db), Places: places,
		Events: tenantGroupCallsEvents{db: db, sent: sent}, People: tenantGroupCallsPeople{users: store.NewUsers(db)},
		Now: func() int64 { return 5000 }, Log: zap.NewNop(),
	})}
	return c, identity.WithCaller(ctx, identity.Caller{
		UserID: projectID + "-alice", Claims: identity.Claims{Kind: identity.ClaimPerson},
	}), sent
}

func TestTenantGroupCalls(t *testing.T) {
	t.Parallel()
	c, ctx, sent := newTenantGroupCalls(t)
	projectID := identity.ProjectOf(ctx).ID
	acme, alice, bob := projectID+"-acme", projectID+"-alice", projectID+"-bob"

	request := &identitypb.SetTenantGroupRequest{TenantId: acme, Name: "Crew", Description: "Who sails", ClientRequestId: "request-1"}
	made, err := c.SetTenantGroup(ctx, connect.NewRequest(request))
	require.NoError(t, err)
	crew := made.Msg.GetGroup()
	require.NotEmpty(t, crew.GetGroupId())
	want := &identitypb.TenantGroup{
		GroupId: crew.GetGroupId(), TenantId: acme, Name: "Crew", Description: "Who sails",
		CreatedAt: &timestamppb.Timestamp{Seconds: 5}, UpdatedAt: &timestamppb.Timestamp{Seconds: 5},
	}
	callsSame(t, want, crew)
	require.Contains(t, sent, "request-1")
	callsSame(t, request, sent["request-1"])

	changed, err := c.SetTenantGroup(ctx, connect.NewRequest(&identitypb.SetTenantGroupRequest{
		TenantId: acme, GroupId: crew.GetGroupId(), Name: "Sailors",
	}))
	require.NoError(t, err)
	want.Name, want.Description = "Sailors", ""
	callsSame(t, want, changed.Msg.GetGroup())

	moved, err := c.ChangeTenantGroupMembers(ctx, connect.NewRequest(&identitypb.ChangeTenantGroupMembersRequest{
		TenantId: acme, GroupId: crew.GetGroupId(), AddUserIds: []string{alice, bob},
	}))
	require.NoError(t, err)
	want.People = 2
	callsSame(t, want, moved.Msg.GetGroup())

	members, err := c.ListTenantGroupMembers(ctx, connect.NewRequest(&identitypb.ListTenantGroupMembersRequest{
		TenantId: acme, GroupId: crew.GetGroupId(), Limit: 1,
	}))
	require.NoError(t, err)
	require.Len(t, members.Msg.GetMembers(), 1)
	assert.Equal(t, alice, members.Msg.GetMembers()[0].GetUserId())
	assert.Equal(t, identity.RoleOwner, members.Msg.GetMembers()[0].GetRole())
	require.NotEmpty(t, members.Msg.GetNextCursor())
	members, err = c.ListTenantGroupMembers(ctx, connect.NewRequest(&identitypb.ListTenantGroupMembersRequest{
		TenantId: acme, GroupId: crew.GetGroupId(), Limit: 1, Cursor: members.Msg.GetNextCursor(),
	}))
	require.NoError(t, err)
	require.Len(t, members.Msg.GetMembers(), 1)
	assert.Equal(t, bob, members.Msg.GetMembers()[0].GetUserId())
	assert.Empty(t, members.Msg.GetNextCursor())

	moved, err = c.ChangeTenantGroupMembers(ctx, connect.NewRequest(&identitypb.ChangeTenantGroupMembersRequest{
		TenantId: acme, GroupId: crew.GetGroupId(), RemoveUserIds: []string{alice},
	}))
	require.NoError(t, err)
	want.People = 1
	callsSame(t, want, moved.Msg.GetGroup())

	deck, err := c.SetTenantGroup(ctx, connect.NewRequest(&identitypb.SetTenantGroupRequest{TenantId: acme, Name: "Deck"}))
	require.NoError(t, err)
	listed, err := c.ListTenantGroups(ctx, connect.NewRequest(&identitypb.ListTenantGroupsRequest{TenantId: acme, Limit: 1}))
	require.NoError(t, err)
	require.Len(t, listed.Msg.GetGroups(), 1)
	callsSame(t, deck.Msg.GetGroup(), listed.Msg.GetGroups()[0])
	require.NotEmpty(t, listed.Msg.GetNextCursor())
	listed, err = c.ListTenantGroups(ctx, connect.NewRequest(&identitypb.ListTenantGroupsRequest{
		TenantId: acme, Limit: 1, Cursor: listed.Msg.GetNextCursor(),
	}))
	require.NoError(t, err)
	require.Len(t, listed.Msg.GetGroups(), 1)
	callsSame(t, want, listed.Msg.GetGroups()[0])
	assert.Empty(t, listed.Msg.GetNextCursor())
	listed, err = c.ListTenantGroups(ctx, connect.NewRequest(&identitypb.ListTenantGroupsRequest{TenantId: acme, UserId: bob}))
	require.NoError(t, err)
	require.Len(t, listed.Msg.GetGroups(), 1)
	callsSame(t, want, listed.Msg.GetGroups()[0])

	_, err = c.RemoveTenantGroup(ctx, connect.NewRequest(&identitypb.RemoveTenantGroupRequest{
		TenantId: acme, GroupId: crew.GetGroupId(),
	}))
	require.NoError(t, err)
	listed, err = c.ListTenantGroups(ctx, connect.NewRequest(&identitypb.ListTenantGroupsRequest{TenantId: acme, UserId: bob}))
	require.NoError(t, err)
	assert.Empty(t, listed.Msg.GetGroups())
}

// TestTenantGroupCallsRefuse holds that a refusal arrives as one, and that the company a call names is the one it is
// about: the gate asked whether the caller governs that.
func TestTenantGroupCallsRefuse(t *testing.T) {
	t.Parallel()
	c, ctx, _ := newTenantGroupCalls(t)
	projectID := identity.ProjectOf(ctx).ID
	acme, beta, alice := projectID+"-acme", projectID+"-beta", projectID+"-alice"
	made, err := c.SetTenantGroup(ctx, connect.NewRequest(&identitypb.SetTenantGroupRequest{TenantId: acme, Name: "Crew"}))
	require.NoError(t, err)
	crew := made.Msg.GetGroup().GetGroupId()

	for name, test := range map[string]struct {
		call   func() error
		reason refusal.Reason
	}{
		"a group is set": {func() error {
			_, err := c.SetTenantGroup(ctx, connect.NewRequest(&identitypb.SetTenantGroupRequest{TenantId: beta, GroupId: crew, Name: "Deck"}))
			return err
		}, refusal.GroupUnknown},
		"people are moved": {func() error {
			_, err := c.ChangeTenantGroupMembers(ctx, connect.NewRequest(&identitypb.ChangeTenantGroupMembersRequest{
				TenantId: beta, GroupId: crew, AddUserIds: []string{alice},
			}))
			return err
		}, refusal.GroupUnknown},
		"people are listed": {func() error {
			_, err := c.ListTenantGroupMembers(ctx, connect.NewRequest(&identitypb.ListTenantGroupMembersRequest{TenantId: beta, GroupId: crew}))
			return err
		}, refusal.GroupUnknown},
		"groups are listed on from nowhere": {func() error {
			_, err := c.ListTenantGroups(ctx, connect.NewRequest(&identitypb.ListTenantGroupsRequest{TenantId: acme, Cursor: "%"}))
			return err
		}, refusal.TenantCursorInvalid},
		"no group is removed": {func() error {
			_, err := c.RemoveTenantGroup(ctx, connect.NewRequest(&identitypb.RemoveTenantGroupRequest{TenantId: acme}))
			return err
		}, refusal.GroupInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			var refused *identity.Refusal
			require.ErrorAs(t, test.call(), &refused)
			assert.Equal(t, test.reason, refused.Reason)
		})
	}

	_, err = c.RemoveTenantGroup(ctx, connect.NewRequest(&identitypb.RemoveTenantGroupRequest{TenantId: beta, GroupId: crew}))
	require.NoError(t, err)
	listed, err := c.ListTenantGroups(ctx, connect.NewRequest(&identitypb.ListTenantGroupsRequest{TenantId: acme}))
	require.NoError(t, err)
	require.Len(t, listed.Msg.GetGroups(), 1, "another company's admin removes nothing here")
	callsSame(t, made.Msg.GetGroup(), listed.Msg.GetGroups()[0])
}

func TestTenantGroupProto(t *testing.T) {
	t.Parallel()
	filled := callsFilled[store.TenantGroup]()
	callsAllSet(t, tenantGroupProto(filled))
	callsAllArrive(t, filled, func(group store.TenantGroup) proto.Message { return tenantGroupProto(group) },
		"ProjectID", "ExternalID", "CreatedBy", "SortedBy")
	callsSame(t, &identitypb.TenantGroup{
		GroupId: "g1", TenantId: "acme", Name: "Editors", ByDirectory: true, People: 3,
		CreatedAt: &timestamppb.Timestamp{Seconds: 1}, UpdatedAt: &timestamppb.Timestamp{Seconds: 2},
	}, tenantGroupProto(store.TenantGroup{People: 3, SortedBy: "editors", Group: store.Group{
		ID: "g1", ProjectID: "the project", TenantID: "acme", Name: "Editors", ByDirectory: true, ExternalID: "ext-1",
		CreatedBy: "alice", CreatedAtMs: 1000, UpdatedAtMs: 2000,
	}}))
}
