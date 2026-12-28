package identityserver

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/pkg/jwt"
)

const otherProject = "other-project"

// A native call is made by whom its own token names, in the project the call is of. A token of another project is refused
// as it is over HTTP, and so is an account that the project does not hold.
func TestGRPCBridge_VerifiedCallerIsHeldToItsProject(t *testing.T) {
	client, deps, family := nativeChildFixture(t)
	born := time.Now().AddDate(-35, 0, 0).UnixMilli()
	foreign := humanIn(t, deps.Repo, otherProject, "foreign-account", "foreign@example.test", born)
	here := sessionOf(t, deps, nativeChildProject, family.GuardianUserId, identity.UserKindHuman)
	elsewhere := sessionOf(t, deps, otherProject, foreign, identity.UserKindHuman)
	// signs is a token of a session nobody holds that says it is an admin's. A role counts only as the project keeps it,
	// so a call that asks for one is refused for that, before anybody looks for the account.
	signs := func(userID, projectID string) string {
		token, err := deps.Signer.SignAccessToken(t.Context(), jwt.Claims{
			Sub: userID, SID: "no-such-session", Project: projectID, Tenant: deps.Config.DefaultTenantID,
			Role: identity.RoleAdmin, Kind: identity.UserKindHuman, Opens: jwt.OpensAccount,
		}, time.Hour)
		require.NoError(t, err)
		return token
	}

	for _, tc := range []struct {
		name string
		ctx  context.Context
		want codes.Code // of GetCurrentUser, which any account may call
		list codes.Code // of ListUsers, which only an admin may
	}{
		{"a token of another project", signedIn(elsewhere), codes.PermissionDenied, codes.PermissionDenied},
		{"a token of another project beside this project's key", signedIn(elsewhere, "x-project-key", "pk_native"), codes.PermissionDenied, codes.PermissionDenied},
		{"a token of another project that names an account of this one", signedIn(signs(family.GuardianUserId, otherProject), "x-project-key", "pk_native"), codes.PermissionDenied, codes.PermissionDenied},
		{"a token of this project beside another project's key", signedIn(here, "x-project-key", "pk_other"), codes.PermissionDenied, codes.PermissionDenied},
		{"an account that only another project holds", signedIn(signs(foreign, nativeChildProject)), codes.Unauthenticated, codes.PermissionDenied},
		{"an account that no project holds", signedIn(signs("no-such-account", nativeChildProject)), codes.Unauthenticated, codes.PermissionDenied},
		{"a project's key that nobody knows", signedIn(here, "x-project-key", "pk_unknown"), codes.Unauthenticated, codes.Unauthenticated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := client.GetCurrentUser(tc.ctx, &identitypb.GetCurrentUserRequest{})
			require.Equal(t, tc.want, status.Code(err), "GetCurrentUser: %v", err)
			_, err = client.ListUsers(tc.ctx, &identitypb.ListUsersRequest{})
			require.Equal(t, tc.list, status.Code(err), "ListUsers: %v", err)
		})
	}

	for name, tc := range map[string]struct {
		ctx  context.Context
		want string
	}{
		"a token of the server's own project, without a key":   {signedIn(here), family.GuardianUserId},
		"a token of the project whose key is beside it":        {signedIn(elsewhere, "x-project-key", "pk_other"), foreign},
		"whatever else the client says of who is calling here": {signedIn(here, "x-authenticated-user-id", foreign, "x-authenticated-project", otherProject), family.GuardianUserId},
	} {
		t.Run(name, func(t *testing.T) {
			current, err := client.GetCurrentUser(tc.ctx, &identitypb.GetCurrentUserRequest{})
			require.NoError(t, err)
			require.Equal(t, tc.want, current.GetUser().GetId())
		})
	}
}
