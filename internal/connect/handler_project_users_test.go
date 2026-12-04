package connect

import (
	"context"
	"fmt"
	"strconv"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/service"
)

const (
	usersTestProject = "acme-files"
	usersTestUser    = "user-alice"
)

// newProjectUsersFixture is a console whose owner is a member of
// usersTestProject, which has one user.
func newProjectUsersFixture(console string) *consoleHandlerFixture {
	f := newConsoleHandlerFixture(console)
	f.store.addProject(usersTestProject, consoleTestOwner)
	f.db.addUser(usersTestUser, "alice@example.com", "Alice", "member", "active")
	return f
}

// projectUserCalls are the eight console RPCs on a project's users, each as a
// call on usersTestUser of projectID from the caller usersRequest names.
func projectUserCalls(ctx context.Context, h *IdentityHandler, projectID string) map[string]func() error {
	calls := map[string]func() error{}
	add := func(name string, run func() error) { calls[name] = run }
	add("ListProjectUsers", func() error {
		_, err := h.ListProjectUsers(ctx, usersRequest(&identitypb.ListProjectUsersRequest{ProjectId: projectID}))
		return err
	})
	add("GetProjectUser", func() error {
		_, err := h.GetProjectUser(ctx, usersRequest(&identitypb.GetProjectUserRequest{ProjectId: projectID, UserId: usersTestUser}))
		return err
	})
	add("InviteProjectUser", func() error {
		_, err := h.InviteProjectUser(ctx, usersRequest(&identitypb.InviteProjectUserRequest{ProjectId: projectID, Email: "new@example.com"}))
		return err
	})
	add("DeactivateProjectUser", func() error {
		_, err := h.DeactivateProjectUser(ctx, usersRequest(&identitypb.DeactivateProjectUserRequest{ProjectId: projectID, UserId: usersTestUser}))
		return err
	})
	add("ReactivateProjectUser", func() error {
		_, err := h.ReactivateProjectUser(ctx, usersRequest(&identitypb.ReactivateProjectUserRequest{ProjectId: projectID, UserId: usersTestUser}))
		return err
	})
	add("DeleteProjectUser", func() error {
		_, err := h.DeleteProjectUser(ctx, usersRequest(&identitypb.DeleteProjectUserRequest{ProjectId: projectID, UserId: usersTestUser}))
		return err
	})
	add("SendProjectUserPasswordReset", func() error {
		_, err := h.SendProjectUserPasswordReset(ctx, usersRequest(&identitypb.SendProjectUserPasswordResetRequest{ProjectId: projectID, UserId: usersTestUser}))
		return err
	})
	add("SetProjectUserRole", func() error {
		_, err := h.SetProjectUserRole(ctx, usersRequest(&identitypb.SetProjectUserRoleRequest{ProjectId: projectID, UserId: usersTestUser, Role: "admin"}))
		return err
	})
	return calls
}

// usersCaller is the account, and the age of the sign-in, the next
// usersRequest is made with. Tests that change it do not run in parallel.
var usersCaller = struct {
	userID   string
	signedIn time.Duration
}{userID: consoleTestOwner}

func usersRequest[T any](msg *T) *connect.Request[T] {
	if usersCaller.userID == "" {
		return connect.NewRequest(msg)
	}
	req := consoleRequest(msg, usersCaller.userID)
	req.Header().Set(middleware.AuthenticatedAuthTimeHeader, strconv.FormatInt(time.Now().Add(-usersCaller.signedIn).Unix(), 10))
	return req
}

// as runs fn with usersRequest made by userID, whose sign-in is signedIn old.
func as(userID string, signedIn time.Duration, fn func()) {
	previous := usersCaller
	usersCaller.userID, usersCaller.signedIn = userID, signedIn
	defer func() { usersCaller = previous }()
	fn()
}

// readsOnly are the project-user RPCs that change nothing.
var readsOnly = map[string]bool{"ListProjectUsers": true, "GetProjectUser": true}

func TestProjectUserRPCs_RefusalCodes(t *testing.T) {
	ctx := consoleContext()
	everything := `{"owner_user_actions": ["invite", "deactivate", "reactivate", "send_password_reset", "set_role", "delete"]}`

	t.Run("no console", func(t *testing.T) {
		h := NewIdentityHandler(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, testConfig())
		for _, call := range projectUserCalls(ctx, h, usersTestProject) {
			requireCode(t, call(), connect.CodeUnimplemented)
		}
	})
	t.Run("no session", func(t *testing.T) {
		f := newProjectUsersFixture(everything)
		as("", 0, func() {
			for _, call := range projectUserCalls(ctx, f.h, usersTestProject) {
				requireCode(t, call(), connect.CodeUnauthenticated)
			}
		})
	})
	t.Run("a token of another project", func(t *testing.T) {
		f := newProjectUsersFixture(everything)
		elsewhere := service.WithProjectScope(context.Background(), &service.ProjectScope{ProjectID: usersTestProject})
		for _, call := range projectUserCalls(elsewhere, f.h, usersTestProject) {
			requireCode(t, call(), connect.CodePermissionDenied)
		}
	})
	t.Run("not a member", func(t *testing.T) {
		f := newProjectUsersFixture(everything)
		as("user-other", 0, func() {
			for _, call := range projectUserCalls(ctx, f.h, usersTestProject) {
				requireCode(t, call(), connect.CodePermissionDenied)
			}
		})
		for _, call := range projectUserCalls(ctx, f.h, "no-such-project") {
			requireCode(t, call(), connect.CodePermissionDenied)
		}
	})
	t.Run("an unverified account", func(t *testing.T) {
		f := newProjectUsersFixture(everything)
		as("user-unverified", 0, func() {
			for _, call := range projectUserCalls(ctx, f.h, usersTestProject) {
				requireCode(t, call(), connect.CodeFailedPrecondition)
			}
		})
	})
	t.Run("an action the server does not list", func(t *testing.T) {
		f := newProjectUsersFixture(`{"owner_user_actions": []}`)
		for name, call := range projectUserCalls(ctx, f.h, usersTestProject) {
			if readsOnly[name] {
				require.NoError(t, call(), name)
				continue
			}
			err := call()
			requireCode(t, err, connect.CodeFailedPrecondition)
			assert.Contains(t, err.Error(), "owner_action_disabled", name)
		}
	})
	t.Run("a stale sign-in", func(t *testing.T) {
		f := newProjectUsersFixture(everything)
		as(consoleTestOwner, time.Hour, func() {
			for name, call := range projectUserCalls(ctx, f.h, usersTestProject) {
				if readsOnly[name] {
					require.NoError(t, call(), name)
					continue
				}
				err := call()
				requireCode(t, err, connect.CodeFailedPrecondition)
				assert.Contains(t, err.Error(), "reauthentication_required", name)
			}
		})
	})
	t.Run("an account the project does not have", func(t *testing.T) {
		f := newProjectUsersFixture(everything)
		for name, run := range map[string]func() error{
			"GetProjectUser": func() error {
				_, err := f.h.GetProjectUser(ctx, usersRequest(&identitypb.GetProjectUserRequest{ProjectId: usersTestProject, UserId: "user-nobody"}))
				return err
			},
			"DeactivateProjectUser": func() error {
				_, err := f.h.DeactivateProjectUser(ctx, usersRequest(&identitypb.DeactivateProjectUserRequest{ProjectId: usersTestProject, UserId: "user-nobody"}))
				return err
			},
			"SendProjectUserPasswordReset": func() error {
				_, err := f.h.SendProjectUserPasswordReset(ctx, usersRequest(&identitypb.SendProjectUserPasswordResetRequest{ProjectId: usersTestProject, UserId: "user-nobody"}))
				return err
			},
			"DeleteProjectUser": func() error {
				_, err := f.h.DeleteProjectUser(ctx, usersRequest(&identitypb.DeleteProjectUserRequest{ProjectId: usersTestProject, UserId: "user-nobody"}))
				return err
			},
		} {
			err := run()
			require.Error(t, err, name)
			assert.Equal(t, connect.CodeNotFound, connect.CodeOf(err), name)
		}
	})
	t.Run("what the caller sent", func(t *testing.T) {
		f := newProjectUsersFixture(everything)
		_, err := f.h.SetProjectUserRole(ctx, usersRequest(&identitypb.SetProjectUserRoleRequest{ProjectId: usersTestProject, UserId: usersTestUser, Role: "owner"}))
		requireCode(t, err, connect.CodeInvalidArgument)
		_, err = f.h.InviteProjectUser(ctx, usersRequest(&identitypb.InviteProjectUserRequest{ProjectId: usersTestProject, Email: "not-an-address"}))
		requireCode(t, err, connect.CodeInvalidArgument)
		_, err = f.h.InviteProjectUser(ctx, usersRequest(&identitypb.InviteProjectUserRequest{ProjectId: usersTestProject, Email: "alice@example.com"}))
		requireCode(t, err, connect.CodeAlreadyExists)
		_, err = f.h.ListProjectUsers(ctx, usersRequest(&identitypb.ListProjectUsersRequest{}))
		requireCode(t, err, connect.CodeInvalidArgument)
	})
}

// A member reads and changes a project's users, and the answers carry
// nothing that signs an account in.
func TestProjectUserRPCs_MemberManagesUsers(t *testing.T) {
	ctx := consoleContext()
	f := newProjectUsersFixture(`{}`)

	listed, err := f.h.ListProjectUsers(ctx, usersRequest(&identitypb.ListProjectUsersRequest{ProjectId: usersTestProject, Search: "alice"}))
	require.NoError(t, err)
	require.Len(t, listed.Msg.GetUsers(), 1)
	user := listed.Msg.GetUsers()[0]
	assert.Equal(t, usersTestUser, user.GetUserId())
	assert.Equal(t, "alice@example.com", user.GetEmail())
	assert.Equal(t, identitypb.UserStatus_USER_STATUS_ACTIVE, user.GetStatus())
	assert.EqualValues(t, 1, listed.Msg.GetTotalCount())
	assert.Equal(t, []string{"invite", "deactivate", "reactivate", "send_password_reset", "set_role"}, listed.Msg.GetAllowedActions())

	updated, err := f.h.SetProjectUserRole(ctx, usersRequest(&identitypb.SetProjectUserRoleRequest{ProjectId: usersTestProject, UserId: usersTestUser, Role: "admin"}))
	require.NoError(t, err)
	assert.Equal(t, "admin", updated.Msg.GetUser().GetRole())

	_, err = f.h.DeactivateProjectUser(ctx, usersRequest(&identitypb.DeactivateProjectUserRequest{ProjectId: usersTestProject, UserId: usersTestUser, Reason: "left"}))
	require.NoError(t, err)
	read, err := f.h.GetProjectUser(ctx, usersRequest(&identitypb.GetProjectUserRequest{ProjectId: usersTestProject, UserId: usersTestUser}))
	require.NoError(t, err)
	assert.Equal(t, identitypb.UserStatus_USER_STATUS_DEACTIVATED, read.Msg.GetUser().GetStatus())
	_, err = f.h.ReactivateProjectUser(ctx, usersRequest(&identitypb.ReactivateProjectUserRequest{ProjectId: usersTestProject, UserId: usersTestUser}))
	require.NoError(t, err)

	invited, err := f.h.InviteProjectUser(ctx, usersRequest(&identitypb.InviteProjectUserRequest{ProjectId: usersTestProject, Email: "new@example.com", Role: "guest"}))
	require.NoError(t, err)
	assert.Equal(t, identitypb.UserStatus_USER_STATUS_INVITED, invited.Msg.GetUser().GetStatus())
	assert.Equal(t, "guest", invited.Msg.GetUser().GetRole())

	// The message an owner is sent has no field for a credential or for a
	// human's age or guardian: every field it has is named here, so one
	// added later is a decision somebody made.
	fields := (&identitypb.ProjectUser{}).ProtoReflect().Descriptor().Fields()
	var names []string
	for i := range fields.Len() {
		names = append(names, string(fields.Get(i).Name()))
	}
	assert.ElementsMatch(t, []string{
		"user_id", "email", "username", "name", "role", "status", "email_verified",
		"non_human_identity", "child", "created_at", "last_login_at",
	}, names)
	for _, response := range []fmt.Stringer{invited.Msg, updated.Msg, read.Msg} {
		assert.NotContains(t, response.String(), "token")
	}
}

func adminMembersRequest[T any](msg *T, secret string) *connect.Request[T] {
	req := connect.NewRequest(msg)
	if secret != "" {
		req.Header().Set(middleware.AdminAPISecretHeader, secret)
	}
	return req
}

func TestAdminProjectMemberRPCs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	appoint := func(h *IdentityHandler, secret string, msg *identitypb.AdminAppointProjectOwnerRequest) (*identitypb.AdminAppointProjectOwnerResponse, error) {
		res, err := h.AdminAppointProjectOwner(ctx, adminMembersRequest(msg, secret))
		if err != nil {
			return nil, err
		}
		return res.Msg, nil
	}
	existing := &identitypb.AdminAppointProjectOwnerRequest{ProjectId: usersTestProject, Method: "existing_account", UserId: consoleTestOwner}

	t.Run("no control plane", func(t *testing.T) {
		t.Parallel()
		h := NewIdentityHandler(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, testConfig())
		_, err := appoint(h, consoleTestSecret, existing)
		requireCode(t, err, connect.CodeUnimplemented)
		_, err = h.AdminListProjectMembers(ctx, adminMembersRequest(&identitypb.AdminListProjectMembersRequest{ProjectId: usersTestProject}, consoleTestSecret))
		requireCode(t, err, connect.CodeUnimplemented)
		_, err = h.AdminRemoveProjectMember(ctx, adminMembersRequest(&identitypb.AdminRemoveProjectMemberRequest{ProjectId: usersTestProject, UserId: consoleTestOwner}, consoleTestSecret))
		requireCode(t, err, connect.CodeUnimplemented)
	})

	t.Run("the admin secret", func(t *testing.T) {
		t.Parallel()
		f := newConsoleHandlerFixture(`{}`)
		f.store.addProject(usersTestProject, "")
		for _, secret := range []string{"", "guess"} {
			_, err := appoint(f.h, secret, existing)
			requireCode(t, err, connect.CodePermissionDenied)
			_, err = f.h.AdminListProjectMembers(ctx, adminMembersRequest(&identitypb.AdminListProjectMembersRequest{ProjectId: usersTestProject}, secret))
			requireCode(t, err, connect.CodePermissionDenied)
			_, err = f.h.AdminRemoveProjectMember(ctx, adminMembersRequest(&identitypb.AdminRemoveProjectMemberRequest{ProjectId: usersTestProject, UserId: consoleTestOwner}, secret))
			requireCode(t, err, connect.CodePermissionDenied)
		}
		// A signed-in console account is not an operator.
		_, err := f.h.AdminAppointProjectOwner(ctx, consoleRequest(existing, consoleTestOwner))
		requireCode(t, err, connect.CodePermissionDenied)
		assert.Empty(t, f.store.owners, "a refused call appointed nobody")
	})

	t.Run("refusals", func(t *testing.T) {
		t.Parallel()
		f := newConsoleHandlerFixture(`{"owner_admission": ["existing_account"]}`)
		f.store.addProject(usersTestProject, "")
		for name, tc := range map[string]struct {
			msg  *identitypb.AdminAppointProjectOwnerRequest
			want connect.Code
		}{
			"a method that is off":   {&identitypb.AdminAppointProjectOwnerRequest{ProjectId: usersTestProject, Method: "verified_email", Email: "owner@example.com"}, connect.CodeFailedPrecondition},
			"an unknown method":      {&identitypb.AdminAppointProjectOwnerRequest{ProjectId: usersTestProject, Method: "sso", Email: "owner@example.com"}, connect.CodeInvalidArgument},
			"an unknown project":     {&identitypb.AdminAppointProjectOwnerRequest{ProjectId: "no-such-project", Method: "existing_account", UserId: consoleTestOwner}, connect.CodeNotFound},
			"the developer project":  {&identitypb.AdminAppointProjectOwnerRequest{ProjectId: consoleTestProject, Method: "existing_account", UserId: consoleTestOwner}, connect.CodeInvalidArgument},
			"no project":             {&identitypb.AdminAppointProjectOwnerRequest{Method: "existing_account", UserId: consoleTestOwner}, connect.CodeInvalidArgument},
			"an unknown account":     {&identitypb.AdminAppointProjectOwnerRequest{ProjectId: usersTestProject, Method: "existing_account", UserId: "user-nobody"}, connect.CodeNotFound},
			"an unverified account":  {&identitypb.AdminAppointProjectOwnerRequest{ProjectId: usersTestProject, Method: "existing_account", UserId: "user-unverified"}, connect.CodeFailedPrecondition},
			"an account named twice": {&identitypb.AdminAppointProjectOwnerRequest{ProjectId: usersTestProject, Method: "existing_account", UserId: consoleTestOwner, Email: "owner@example.com"}, connect.CodeInvalidArgument},
		} {
			_, err := appoint(f.h, consoleTestSecret, tc.msg)
			require.Error(t, err, name)
			assert.Equal(t, tc.want, connect.CodeOf(err), name)
		}
		_, err := f.h.AdminRemoveProjectMember(ctx, adminMembersRequest(&identitypb.AdminRemoveProjectMemberRequest{ProjectId: usersTestProject, UserId: "user-nobody"}, consoleTestSecret))
		requireCode(t, err, connect.CodeNotFound)
		_, err = f.h.AdminRemoveProjectMember(ctx, adminMembersRequest(&identitypb.AdminRemoveProjectMemberRequest{ProjectId: usersTestProject}, consoleTestSecret))
		requireCode(t, err, connect.CodeInvalidArgument)
		_, err = f.h.AdminListProjectMembers(ctx, adminMembersRequest(&identitypb.AdminListProjectMembersRequest{ProjectId: "no-such-project"}, consoleTestSecret))
		requireCode(t, err, connect.CodeNotFound)
	})

	t.Run("appoint, list and remove", func(t *testing.T) {
		t.Parallel()
		f := newConsoleHandlerFixture(`{"owner_admission": ["existing_account", "verified_email"]}`)
		f.store.addProject(usersTestProject, "")

		appointed, err := appoint(f.h, consoleTestSecret, existing)
		require.NoError(t, err)
		require.NotNil(t, appointed.GetMember())
		assert.Nil(t, appointed.GetPending())
		assert.Equal(t, consoleTestOwner, appointed.GetMember().GetUserId())
		assert.Equal(t, service.ProjectRoleOwner, appointed.GetMember().GetRole())
		assert.Equal(t, "owner@example.com", appointed.GetMember().GetEmail())

		claimed, err := appoint(f.h, consoleTestSecret, &identitypb.AdminAppointProjectOwnerRequest{ProjectId: usersTestProject, Method: "verified_email", Email: "Claimant@Example.com"})
		require.NoError(t, err)
		require.NotNil(t, claimed.GetPending())
		assert.Nil(t, claimed.GetMember())
		assert.Equal(t, "claimant@example.com", claimed.GetPending().GetEmail())
		assert.Equal(t, "verified_email", claimed.GetPending().GetMethod())
		assert.Nil(t, claimed.GetPending().GetExpiresAt(), "a claim does not expire")
		assert.False(t, claimed.GetEmailSent(), "a claim sends nothing")

		listed, err := f.h.AdminListProjectMembers(ctx, adminMembersRequest(&identitypb.AdminListProjectMembersRequest{ProjectId: usersTestProject}, consoleTestSecret))
		require.NoError(t, err)
		require.Len(t, listed.Msg.GetMembers(), 1)
		assert.Equal(t, "owner@example.com", listed.Msg.GetMembers()[0].GetEmail())
		assert.NotNil(t, listed.Msg.GetMembers()[0].GetCreatedAt())
		require.Len(t, listed.Msg.GetPending(), 1)
		admissionID := listed.Msg.GetPending()[0].GetAdmissionId()
		require.NotEmpty(t, admissionID)

		_, err = f.h.AdminRemoveProjectMember(ctx, adminMembersRequest(&identitypb.AdminRemoveProjectMemberRequest{ProjectId: usersTestProject, AdmissionId: admissionID}, consoleTestSecret))
		require.NoError(t, err)
		_, err = f.h.AdminRemoveProjectMember(ctx, adminMembersRequest(&identitypb.AdminRemoveProjectMemberRequest{ProjectId: usersTestProject, UserId: consoleTestOwner}, consoleTestSecret))
		require.NoError(t, err)
		listed, err = f.h.AdminListProjectMembers(ctx, adminMembersRequest(&identitypb.AdminListProjectMembersRequest{ProjectId: usersTestProject}, consoleTestSecret))
		require.NoError(t, err)
		assert.Empty(t, listed.Msg.GetMembers())
		assert.Empty(t, listed.Msg.GetPending())
	})
}

// The console's refusals keep their codes.
func TestConsoleErrors_Codes(t *testing.T) {
	t.Parallel()
	for err, want := range map[error]connect.Code{
		service.ErrOwnerAdmissionDisabled:              connect.CodeFailedPrecondition,
		service.ErrOwnerActionDisabled:                 connect.CodeFailedPrecondition,
		service.ErrOwnerNonHumanIdentityActionDisabled: connect.CodeFailedPrecondition,
		service.ErrIneligibleProjectOwner:              connect.CodeFailedPrecondition,
		service.ErrOwnerHasAccount:                     connect.CodeFailedPrecondition,
		service.ErrConsoleReauthenticationRequired:     connect.CodeFailedPrecondition,
		service.ErrPasswordResetUnavailable:            connect.CodeFailedPrecondition,
		service.ErrLinkBaseUnavailable:                 connect.CodeFailedPrecondition,
		service.ErrSelfServiceProjectsDisabled:         connect.CodeFailedPrecondition,
		service.ErrProjectCreationLimited:              connect.CodeResourceExhausted,
	} {
		assert.Equal(t, want, toConnectError(fmt.Errorf("wrapped: %w", err)).Code(), err.Error())
	}
}
