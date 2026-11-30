package identityserver

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

const otherProject = "other-project"

func verifiedCallerContext(userID string, extra ...string) context.Context {
	return metadata.NewOutgoingContext(context.Background(), metadata.Pairs(append([]string{"x-authenticated-user-id", userID}, extra...)...))
}

// The host verified the token, so the bridge reads the caller from the
// project the call runs in. A token issued for another project is refused as
// the HTTP project guard refuses it, and an account the project does not
// hold is refused, never answered as a human.
func TestGRPCBridge_VerifiedCallerIsHeldToItsProject(t *testing.T) {
	client, repo, family := nativeChildFixture(t)
	now := time.Now()
	const foreign = "foreign-account"
	_, err := repo.WithProject(otherProject).CreateUser(context.Background(), &service.User{
		ID: foreign, Email: "foreign@example.test", Role: service.RoleAdmin, Status: service.StatusActive, Kind: service.UserKindHuman,
		CreatedAt: now, UpdatedAt: now,
	})
	require.NoError(t, err)

	tests := []struct {
		name string
		ctx  context.Context
		want codes.Code
	}{
		{"a token from another project, subject unknown here", verifiedCallerContext(foreign, "x-authenticated-project", otherProject), codes.PermissionDenied},
		{"a token from another project, even for a subject this project holds", verifiedCallerContext(family.GuardianUserId, "x-authenticated-project", otherProject), codes.PermissionDenied},
		{"another project's token beside this project's key", verifiedCallerContext(foreign, "x-authenticated-project", otherProject, "x-project-key", "pk_native"), codes.PermissionDenied},
		{"a subject only another project holds, no claim", verifiedCallerContext(foreign), codes.Unauthenticated},
		{"a subject no project holds", verifiedCallerContext("no-such-account", "x-authenticated-project", nativeChildProject), codes.Unauthenticated},
		{"a subject no project holds, no claim", verifiedCallerContext("no-such-account"), codes.Unauthenticated},
		{"a project key that does not resolve", verifiedCallerContext(family.GuardianUserId, "x-project-key", "pk_unknown"), codes.Unauthenticated},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := client.GetCurrentUser(tc.ctx, &identitypb.GetCurrentUserRequest{})
			require.Equal(t, tc.want, status.Code(err), "GetCurrentUser: %v", err)
			_, err = client.ListUsers(tc.ctx, &identitypb.ListUsersRequest{})
			require.Equal(t, tc.want, status.Code(err), "ListUsers: %v", err)
		})
	}

	t.Run("a token for this project is admitted", func(t *testing.T) {
		current, err := client.GetCurrentUser(verifiedCallerContext(family.GuardianUserId, "x-authenticated-project", nativeChildProject), &identitypb.GetCurrentUserRequest{})
		require.NoError(t, err)
		require.Equal(t, family.GuardianUserId, current.GetUser().GetId())
	})
	t.Run("a token for the project its key names is admitted", func(t *testing.T) {
		current, err := client.GetCurrentUser(verifiedCallerContext(foreign, "x-authenticated-project", otherProject, "x-project-key", "pk_other"), &identitypb.GetCurrentUserRequest{})
		require.NoError(t, err)
		require.Equal(t, foreign, current.GetUser().GetId())
	})
}
