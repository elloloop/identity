package connect

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// TestWhatAnOwnerIsSentOfAnAccount names every field an owner of a project is sent of an account of it. None holds a
// password or a token, or says how old somebody is or who answers for them. One added later is a decision to make here.
func TestWhatAnOwnerIsSentOfAnAccount(t *testing.T) {
	t.Parallel()
	fields := (&identitypb.ProjectUser{}).ProtoReflect().Descriptor().Fields()
	var names []string
	for i := range fields.Len() {
		names = append(names, string(fields.Get(i).Name()))
	}
	assert.ElementsMatch(t, []string{
		"user_id", "email", "username", "name", "role", "status", "email_verified",
		"non_human_identity", "child", "created_at", "last_login_at",
	}, names)
}

func TestListProjectUsersCall(t *testing.T) {
	t.Parallel()
	c, call := newAdminCalls(t, "deactivate", "send_password_reset")
	ada := identity.CallerOf(call).UserID
	alice := c.person(call, t, func(u *identity.User) { u.LastLoginAtMs = adminCallsNowMs })
	c.known(call, t, alice.ID, identity.KindEmail, "alice@example.com")
	child := c.person(call, t)
	c.known(call, t, child.ID, identity.KindUsername, "kiddo")
	c.children[child.ID] = true
	c.nonHuman(call, t)
	list := func(t *testing.T, ask *identitypb.ListProjectUsersRequest) *identitypb.ListProjectUsersResponse {
		t.Helper()
		answer, err := c.ListProjectUsers(call, connect.NewRequest(ask))
		require.NoError(t, err)
		return answer.Msg
	}

	t.Run("a page", func(t *testing.T) {
		first := list(t, &identitypb.ListProjectUsersRequest{Limit: 2})
		assert.Equal(t, int32(3), first.GetTotalCount())
		require.Len(t, first.GetUsers(), 2)
		want := &identitypb.ProjectUser{
			UserId: alice.ID, Email: "alice@example.com", EmailVerified: true, Name: "Alice", Role: "member",
			Status:      identitypb.UserStatus_USER_STATUS_ACTIVE,
			LastLoginAt: msToTimestamp(adminCallsNowMs), CreatedAt: msToTimestamp(alice.CreatedAt.UnixMilli()),
		}
		assert.True(t, proto.Equal(want, first.GetUsers()[1]), "%s", first.GetUsers()[1])

		second := list(t, &identitypb.ListProjectUsersRequest{Limit: 2, Cursor: first.GetNextCursor()})
		require.Len(t, second.GetUsers(), 1)
		assert.Equal(t, ada, second.GetUsers()[0].GetUserId())
		assert.Empty(t, second.GetNextCursor())

		found := list(t, &identitypb.ListProjectUsersRequest{Search: "alice@"})
		require.Len(t, found.GetUsers(), 1)
		assert.Equal(t, alice.ID, found.GetUsers()[0].GetUserId())
	})

	t.Run("a child", func(t *testing.T) {
		page := list(t, &identitypb.ListProjectUsersRequest{Search: "kid"})
		require.Len(t, page.GetUsers(), 1)
		want := &identitypb.ProjectUser{
			UserId: child.ID, Username: "kiddo", Role: "member", Child: true,
			Status: identitypb.UserStatus_USER_STATUS_ACTIVE, CreatedAt: msToTimestamp(child.CreatedAt.UnixMilli()),
		}
		assert.True(t, proto.Equal(want, page.GetUsers()[0]), "%s", page.GetUsers()[0])
	})

	t.Run("what is allowed", func(t *testing.T) {
		page := list(t, &identitypb.ListProjectUsersRequest{})
		assert.Equal(t, []string{"deactivate", "send_password_reset"}, page.GetAllowedActions())
	})
}

func TestGetProjectUserCall(t *testing.T) {
	t.Parallel()
	c, call := newAdminCalls(t)
	get := func(userID string) (*identitypb.ProjectUser, error) {
		answer, err := c.GetProjectUser(call, connect.NewRequest(&identitypb.GetProjectUserRequest{UserId: userID}))
		if err != nil {
			return nil, err
		}
		return answer.Msg.GetUser(), nil
	}

	t.Run("a person", func(t *testing.T) {
		alice := c.person(call, t)
		c.known(call, t, alice.ID, identity.KindEmail, "alice@example.com")
		u, err := get(alice.ID)
		require.NoError(t, err)
		assert.Equal(t, alice.ID, u.GetUserId())
		assert.Equal(t, "Alice", u.GetName())
		assert.Equal(t, "alice@example.com", u.GetEmail())
		assert.False(t, u.GetChild())
	})

	t.Run("a child", func(t *testing.T) {
		child := c.person(call, t)
		c.known(call, t, child.ID, identity.KindUsername, "kiddo")
		c.children[child.ID] = true
		u, err := get(child.ID)
		require.NoError(t, err)
		assert.Equal(t, "kiddo", u.GetUsername())
		assert.True(t, u.GetChild())
		assert.Empty(t, u.GetName())
	})

	t.Run("another project's is NOT_FOUND", func(t *testing.T) {
		_, err := get(c.elsewhere(t).ID)
		authenticatorCallsRefused(t, err, connect.CodeNotFound, refusal.AccountUnknown)
	})
}

func TestDeactivateProjectUserCall(t *testing.T) {
	t.Parallel()
	c, call := newAdminCalls(t, "deactivate")
	alice := c.person(call, t)
	deactivate := func() error {
		_, err := c.DeactivateProjectUser(call, connect.NewRequest(&identitypb.DeactivateProjectUserRequest{
			UserId: alice.ID, Reason: "left",
		}))
		return err
	}

	t.Run("the console does not let owners do it", func(t *testing.T) {
		allowed := c.policy
		c.policy.OwnersMay = nil
		defer func() { c.policy = allowed }()
		authenticatorCallsRefused(t, deactivate(), connect.CodeFailedPrecondition, refusal.AccountActionOff)
		assert.Equal(t, identity.StatusActive, c.now(call, t, alice.ID).Status)
	})

	t.Run("out", func(t *testing.T) {
		require.NoError(t, deactivate())
		assert.Equal(t, identity.StatusDeactivated, c.now(call, t, alice.ID).Status)
		require.Len(t, c.lines, 1)
		assert.JSONEq(t, `{"reason":"left"}`, string(c.lines[0].Details))
	})
}

func TestReactivateProjectUserCall(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		ownersMay []string
		refused   bool
		status    string
	}{
		"back":        {[]string{"reactivate"}, false, identity.StatusActive},
		"not allowed": {[]string{"deactivate"}, true, identity.StatusDeactivated},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c, call := newAdminCalls(t, test.ownersMay...)
			alice := c.person(call, t, func(u *identity.User) { u.Status = identity.StatusDeactivated })
			_, err := c.ReactivateProjectUser(call, connect.NewRequest(&identitypb.ReactivateProjectUserRequest{UserId: alice.ID}))
			if test.refused {
				authenticatorCallsRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountActionOff)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, test.status, c.now(call, t, alice.ID).Status)
		})
	}
}

func TestDeleteProjectUserCall(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		ownersMay []string
		gone      bool
	}{
		"gone":        {[]string{"delete"}, true},
		"not allowed": {[]string{"deactivate", "reactivate", "send_password_reset", "set_role"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c, call := newAdminCalls(t, test.ownersMay...)
			alice := c.person(call, t)
			_, err := c.DeleteProjectUser(call, connect.NewRequest(&identitypb.DeleteProjectUserRequest{UserId: alice.ID}))
			if test.gone {
				require.NoError(t, err)
			} else {
				authenticatorCallsRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountActionOff)
			}
			assert.Equal(t, test.gone, c.now(call, t, alice.ID) == nil)
		})
	}
}

func TestSetProjectUserRoleCall(t *testing.T) {
	t.Parallel()
	c, call := newAdminCalls(t, "set_role")
	set := func(userID, role string) (*identitypb.ProjectUser, error) {
		answer, err := c.SetProjectUserRole(call, connect.NewRequest(&identitypb.SetProjectUserRoleRequest{UserId: userID, Role: role}))
		if err != nil {
			return nil, err
		}
		return answer.Msg.GetUser(), nil
	}
	alice := c.person(call, t)

	t.Run("up", func(t *testing.T) {
		u, err := set(alice.ID, "admin")
		require.NoError(t, err)
		assert.Equal(t, "admin", u.GetRole())
		assert.Equal(t, "Alice", u.GetName())
		assert.Equal(t, identity.RoleAdmin, c.now(call, t, alice.ID).Role)
	})

	t.Run("empty", func(t *testing.T) {
		_, err := set(alice.ID, "")
		authenticatorCallsRefused(t, err, connect.CodeInvalidArgument, refusal.AccountRoleInvalid)
		assert.Equal(t, identity.RoleAdmin, c.now(call, t, alice.ID).Role)
	})

	t.Run("a non-human identity", func(t *testing.T) {
		_, err := set(c.nonHuman(call, t).ID, "admin")
		authenticatorCallsRefused(t, err, connect.CodeInvalidArgument, refusal.AccountNotHuman)
	})
}
