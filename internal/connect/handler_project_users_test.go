package connect

import (
	"context"
	"fmt"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

const (
	usersTestProject = "acme-files"
)

func TestAdminProjectMemberRPCs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	appoint := func(ctx context.Context, h *IdentityHandler, msg *identitypb.AdminAppointProjectOwnerRequest) (*identitypb.AdminAppointProjectOwnerResponse, error) {
		res, err := h.AdminAppointProjectOwner(ctx, connect.NewRequest(msg))
		if err != nil {
			return nil, err
		}
		return res.Msg, nil
	}
	existing := &identitypb.AdminAppointProjectOwnerRequest{ProjectId: usersTestProject, Method: "existing_account", UserId: consoleTestOwner}

	t.Run("no control plane", func(t *testing.T) {
		t.Parallel()
		h := NewIdentityHandler(nil, nil, testConfig())
		_, err := appoint(asOperator(ctx), h, existing)
		requireCode(t, err, connect.CodeUnimplemented)
		_, err = h.AdminListProjectMembers(asOperator(ctx), connect.NewRequest(&identitypb.AdminListProjectMembersRequest{ProjectId: usersTestProject}))
		requireCode(t, err, connect.CodeUnimplemented)
		_, err = h.AdminRemoveProjectMember(asOperator(ctx), connect.NewRequest(&identitypb.AdminRemoveProjectMemberRequest{ProjectId: usersTestProject, UserId: consoleTestOwner}))
		requireCode(t, err, connect.CodeUnimplemented)
	})

	t.Run("somebody who is not the operator", func(t *testing.T) {
		t.Parallel()
		f := newConsoleHandlerFixture(`{}`)
		f.store.addProject(usersTestProject, "")
		for _, nobody := range []context.Context{ctx, somebody(ctx)} {
			_, err := appoint(nobody, f.h, existing)
			requireCode(t, err, connect.CodePermissionDenied)
			_, err = f.h.AdminListProjectMembers(nobody, connect.NewRequest(&identitypb.AdminListProjectMembersRequest{ProjectId: usersTestProject}))
			requireCode(t, err, connect.CodePermissionDenied)
			_, err = f.h.AdminRemoveProjectMember(nobody, connect.NewRequest(&identitypb.AdminRemoveProjectMemberRequest{ProjectId: usersTestProject, UserId: consoleTestOwner}))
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
			_, err := appoint(asOperator(ctx), f.h, tc.msg)
			require.Error(t, err, name)
			assert.Equal(t, tc.want, connect.CodeOf(err), name)
		}
		_, err := f.h.AdminRemoveProjectMember(asOperator(ctx), connect.NewRequest(&identitypb.AdminRemoveProjectMemberRequest{ProjectId: usersTestProject, UserId: "user-nobody"}))
		requireCode(t, err, connect.CodeNotFound)
		_, err = f.h.AdminRemoveProjectMember(asOperator(ctx), connect.NewRequest(&identitypb.AdminRemoveProjectMemberRequest{ProjectId: usersTestProject}))
		requireCode(t, err, connect.CodeInvalidArgument)
		_, err = f.h.AdminListProjectMembers(asOperator(ctx), connect.NewRequest(&identitypb.AdminListProjectMembersRequest{ProjectId: "no-such-project"}))
		requireCode(t, err, connect.CodeNotFound)
	})

	t.Run("appoint, list and remove", func(t *testing.T) {
		t.Parallel()
		f := newConsoleHandlerFixture(`{"owner_admission": ["existing_account", "verified_email"]}`)
		f.store.addProject(usersTestProject, "")

		appointed, err := appoint(asOperator(ctx), f.h, existing)
		require.NoError(t, err)
		require.NotNil(t, appointed.GetMember())
		assert.Nil(t, appointed.GetPending())
		assert.Equal(t, consoleTestOwner, appointed.GetMember().GetUserId())
		assert.Equal(t, service.ProjectRoleOwner, appointed.GetMember().GetRole())
		assert.Equal(t, "owner@example.com", appointed.GetMember().GetEmail())

		claimed, err := appoint(asOperator(ctx), f.h, &identitypb.AdminAppointProjectOwnerRequest{ProjectId: usersTestProject, Method: "verified_email", Email: "Claimant@Example.com"})
		require.NoError(t, err)
		require.NotNil(t, claimed.GetPending())
		assert.Nil(t, claimed.GetMember())
		assert.Equal(t, "claimant@example.com", claimed.GetPending().GetEmail())
		assert.Equal(t, "verified_email", claimed.GetPending().GetMethod())
		assert.Nil(t, claimed.GetPending().GetExpiresAt(), "a claim does not expire")
		assert.False(t, claimed.GetEmailSent(), "a claim sends nothing")

		listed, err := f.h.AdminListProjectMembers(asOperator(ctx), connect.NewRequest(&identitypb.AdminListProjectMembersRequest{ProjectId: usersTestProject}))
		require.NoError(t, err)
		require.Len(t, listed.Msg.GetMembers(), 1)
		assert.Equal(t, "owner@example.com", listed.Msg.GetMembers()[0].GetEmail())
		assert.NotNil(t, listed.Msg.GetMembers()[0].GetCreatedAt())
		require.Len(t, listed.Msg.GetPending(), 1)
		admissionID := listed.Msg.GetPending()[0].GetAdmissionId()
		require.NotEmpty(t, admissionID)

		_, err = f.h.AdminRemoveProjectMember(asOperator(ctx), connect.NewRequest(&identitypb.AdminRemoveProjectMemberRequest{ProjectId: usersTestProject, AdmissionId: admissionID}))
		require.NoError(t, err)
		_, err = f.h.AdminRemoveProjectMember(asOperator(ctx), connect.NewRequest(&identitypb.AdminRemoveProjectMemberRequest{ProjectId: usersTestProject, UserId: consoleTestOwner}))
		require.NoError(t, err)
		listed, err = f.h.AdminListProjectMembers(asOperator(ctx), connect.NewRequest(&identitypb.AdminListProjectMembersRequest{ProjectId: usersTestProject}))
		require.NoError(t, err)
		assert.Empty(t, listed.Msg.GetMembers())
		assert.Empty(t, listed.Msg.GetPending())
	})
}

// The console's refusals keep their codes.
func TestConsoleErrors_Codes(t *testing.T) {
	t.Parallel()
	for err, want := range map[error]connect.Code{
		service.ErrOwnerAdmissionDisabled:      connect.CodeFailedPrecondition,
		service.ErrIneligibleProjectOwner:      connect.CodeFailedPrecondition,
		service.ErrOwnerHasAccount:             connect.CodeFailedPrecondition,
		service.ErrSelfServiceProjectsDisabled: connect.CodeFailedPrecondition,
		service.ErrProjectCreationLimited:      connect.CodeResourceExhausted,
	} {
		assert.Equal(t, want, toConnectError(fmt.Errorf("wrapped: %w", err)).Code(), err.Error())
	}
}
