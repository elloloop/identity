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

// Over native gRPC the bridge reads the caller's kind and role from its
// account, never from what the client sends: a non-human identity claiming
// to be a human is refused on a call it may not make, exempt or not, and a
// human claiming to be a non-human identity is not.
func TestGRPCBridge_NonHumanIdentityKindIsNeverTakenFromTheClient(t *testing.T) {
	client, repo, family := nativeChildFixture(t)
	now := time.Now()
	identity, err := repo.CreateUser(context.Background(), &service.User{
		Name: "Runner", Role: service.RoleMember, Status: service.StatusActive, Kind: service.UserKindNonHuman,
		OwnerUserID: family.GuardianUserId, CreatedAt: now, UpdatedAt: now,
	})
	require.NoError(t, err)
	as := func(userID, kind string) context.Context {
		return metadata.NewOutgoingContext(context.Background(), metadata.Pairs(
			"x-project-key", "pk_native", "x-authenticated-user-id", userID,
			"x-authenticated-kind", kind, "x-authenticated-role", service.RoleAdmin))
	}

	_, err = client.ChangePassword(as(identity, service.UserKindHuman), &identitypb.ChangePasswordRequest{CurrentPassword: "a", NewPassword: "b"})
	requireBridgeRefusal(t, err, "a guarded call")
	_, err = client.PasswordLogin(as(identity, service.UserKindHuman), &identitypb.PasswordLoginRequest{Email: "nobody@example.test", Password: "x"})
	requireBridgeRefusal(t, err, "an exempt call")
	_, err = client.ListUsers(as(identity, service.UserKindHuman), &identitypb.ListUsersRequest{})
	requireBridgeRefusal(t, err, "an admin call, the claimed admin role ignored")
	current, err := client.GetCurrentUser(as(family.GuardianUserId, service.UserKindNonHuman), &identitypb.GetCurrentUserRequest{})
	require.NoError(t, err, "a human's call, whatever kind it claims")
	require.Equal(t, family.GuardianUserId, current.GetUser().GetId())
}

// requireBridgeRefusal asserts err is the bridge's own refusal, made before
// any handler ran, not a handler's permission error.
func requireBridgeRefusal(t *testing.T, err error, msg string) {
	t.Helper()
	st, _ := status.FromError(err)
	require.Equal(t, codes.PermissionDenied, st.Code(), msg)
	require.Equal(t, nonHumanIdentityCallRefusedMessage, st.Message(), msg)
}
