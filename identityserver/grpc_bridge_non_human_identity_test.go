package identityserver

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
)

// Over native gRPC the kind and the role of a caller come from its token and its account, never from what the client sends
// beside them: a non-human identity that claims to be a human is refused on a call it may not make, one that takes a
// token or one that takes none, and a human who claims to be a non-human identity is served.
func TestGRPCBridge_NonHumanIdentityKindIsNeverTakenFromTheClient(t *testing.T) {
	client, deps, family := nativeChildFixture(t)
	db, kept := databaseOf(t, deps.Repo, nativeChildProject)
	const runner = "runner"
	for _, sql := range []string{
		`INSERT INTO users (id, project_id, name, role, identity_kind, owner_user_id, created_at_ms, updated_at_ms)
		 VALUES ('runner', $1, 'Runner', 'member', 'non_human', 'guardian', 1, 1)`,
		`INSERT INTO non_human_identity_states (project_id, identity_id, owner_tenant_id, suspended_authority)
		 VALUES ($1, 'runner', '', 0)`,
	} {
		_, err := db.Exec(kept, sql, nativeChildProject)
		require.NoError(t, err)
	}
	as := func(userID, kind, claimed string) context.Context {
		return signedIn(sessionOf(t, deps, nativeChildProject, userID, kind), "x-project-key", "pk_native",
			"x-authenticated-user-id", family.GuardianUserId, "x-authenticated-kind", claimed, "x-authenticated-role", identity.RoleAdmin)
	}
	robot := as(runner, identity.UserKindNonHuman, identity.UserKindHuman)

	_, err := client.ChangePassword(robot, &identitypb.ChangePasswordRequest{CurrentPassword: "a", NewPassword: "b"})
	requireBridgeRefusal(t, err, nonHumanMayNot, "a call that takes a token")
	_, err = client.PasswordLogin(robot, &identitypb.PasswordLoginRequest{Email: "nobody@example.test", Password: "x"})
	requireBridgeRefusal(t, err, "A non-human identity signs in by its key alone.", "a sign-in")
	_, err = client.ListUsers(robot, &identitypb.ListUsersRequest{})
	requireBridgeRefusal(t, err, "this call takes at least the role admin in the project", "a call of an admin, whatever role is claimed")
	current, err := client.GetCurrentUser(as(family.GuardianUserId, identity.UserKindHuman, identity.UserKindNonHuman), &identitypb.GetCurrentUserRequest{})
	require.NoError(t, err, "a human's call, whatever kind is claimed")
	require.Equal(t, family.GuardianUserId, current.GetUser().GetId())
}

// nonHumanMayNot is what the gate says before any handler runs.
const nonHumanMayNot = "a non-human identity may not make this call"

// requireBridgeRefusal asserts that a call was refused with the words says.
func requireBridgeRefusal(t *testing.T, err error, says, msg string) {
	t.Helper()
	st, _ := status.FromError(err)
	require.Equal(t, codes.PermissionDenied, st.Code(), msg)
	require.Equal(t, says, st.Message(), msg)
}
