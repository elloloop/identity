package service

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// oidcScopes resolves the projects it holds, by id.
type oidcScopes map[string]*ResolvedProject

func (s oidcScopes) ResolveByID(_ context.Context, id string) (*ResolvedProject, error) {
	return s[id], nil
}

// The operator's calls on a project's clients admit the admin secret, and
// never a tenant_operator credential: such a key answers for a tenant, and a
// client's secret signs every human of the project in to an application.
func TestAdminOIDCClients_AdmitTheOperatorAndNoTenantCredential(t *testing.T) {
	f := newTenantOperatorFixture(t, testAdminSecret)
	ctx := context.Background()
	call := OperatorCall{Credentials: asAdmin(testAdminSecret), ProjectID: "proj"}

	_, _, err := f.svc.operatorOIDCCall(ctx, call, operatorWrite)
	require.ErrorIs(t, err, ErrOIDCProviderDisabled, "unwired, the calls are off")

	f.svc.WithOIDCProvider(&OIDCProviderService{}, oidcScopes{"proj": {ID: "proj"}})
	scoped, actor, err := f.svc.operatorOIDCCall(ctx, call, operatorWrite)
	require.NoError(t, err)
	require.Equal(t, OperatorActorID, actor)
	require.Equal(t, "proj", ProjectScopeFromContext(scoped).ProjectID, "the call runs in the project it names")

	_, _, err = f.svc.operatorOIDCCall(ctx, OperatorCall{Credentials: asTenantOperator(f.key.RawKey), ProjectID: "proj"}, operatorRead)
	require.ErrorIs(t, err, ErrPermissionDenied, "a tenant_operator key manages no client")
	_, _, err = f.svc.operatorOIDCCall(ctx, OperatorCall{Credentials: asAdmin("wrong"), ProjectID: "proj"}, operatorRead)
	require.ErrorIs(t, err, ErrPermissionDenied)
	_, _, err = f.svc.operatorOIDCCall(ctx, OperatorCall{ProjectID: "proj"}, operatorRead)
	require.ErrorIs(t, err, ErrPermissionDenied)
	_, _, err = f.svc.operatorOIDCCall(ctx, OperatorCall{Credentials: asAdmin(testAdminSecret), ProjectID: "missing"}, operatorRead)
	require.ErrorIs(t, err, ErrNotFound)
	_, _, err = f.svc.operatorOIDCCall(ctx, OperatorCall{Credentials: asAdmin(testAdminSecret)}, operatorRead)
	require.ErrorIs(t, err, ErrInvalidArgument)
}

// The console's calls admit an owner or admin of the project, and a change
// needs a recent sign-in in a session no recovery hold binds; the console
// account is recorded as the actor of what the call writes.
func TestProjectConsoleOIDCClients_AdmitOnlyARecentMember(t *testing.T) {
	f := newUsersFixture(t)
	ctx := consoleCtx()
	call := ConsoleCall{CallerID: testConsoleOwner, SignIn: f.recentSignIn(), ProjectID: testUsersProject}

	_, err := f.svc.admitOIDCClients(ctx, call, true)
	require.ErrorIs(t, err, ErrOIDCProviderDisabled, "unwired, the calls are off")
	f.svc.WithOIDCProvider(&OIDCProviderService{})

	scoped, err := f.svc.admitOIDCClients(ctx, call, true)
	require.NoError(t, err)
	require.Equal(t, testUsersProject, ProjectScopeFromContext(scoped).ProjectID)

	stale := call
	stale.SignIn.AuthTimeSec = f.now.Add(-24 * time.Hour).Unix()
	_, err = f.svc.admitOIDCClients(ctx, stale, true)
	require.ErrorIs(t, err, ErrConsoleReauthenticationRequired, "a change needs a recent sign-in")
	_, err = f.svc.admitOIDCClients(ctx, stale, false)
	require.NoError(t, err, "a read does not")

	foreign := call
	foreign.ProjectID = testOtherProject
	_, err = f.svc.admitOIDCClients(ctx, foreign, false)
	require.ErrorIs(t, err, ErrPermissionDenied, "a project the account is no member of")

	anonymous := call
	anonymous.CallerID = ""
	_, err = f.svc.admitOIDCClients(ctx, anonymous, false)
	require.ErrorIs(t, err, ErrUnauthenticated)
}

// A client secret is a credential that signs a project's humans in to an
// application: no non-human identity creates or rotates one, even one the
// developer project's store holds as a member of the project.
func TestProjectConsoleOIDCClients_RefuseANonHumanCaller(t *testing.T) {
	f := newUsersFixture(t)
	f.svc.WithOIDCProvider(&OIDCProviderService{})
	f.users.set(testConsoleProject, &User{ID: "user-agent", Kind: UserKindNonHuman, Status: StatusActive, EmailVerified: true})
	f.members.add(testUsersProject, "user-agent", ProjectRoleOwner)
	call := ConsoleCall{CallerID: "user-agent", SignIn: f.recentSignIn(), ProjectID: testUsersProject}
	for _, change := range []bool{true, false} {
		_, err := f.svc.admitOIDCClients(consoleCtx(), call, change)
		require.ErrorIs(t, err, ErrPermissionDenied, "change=%v", change)
	}
}
