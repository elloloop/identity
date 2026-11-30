//go:build integration && realpostgres

package integration

import (
	"context"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/middleware"
)

// A non-human identity's own access token is an ordinary access token
// (ADR-0025 §1), so every RPC that serves "the signed-in account" would serve
// it too unless something refuses it. These tests walk the descriptor, so an
// RPC added later is held to the rule without anyone listing it.

// nonHumanIdentityOwnRPCs are what a non-human identity may call on its own
// token whatever its role: its own account and sessions (ADR-0025 §7) and
// the tenants it belongs to. This is the allowlist of the default-deny
// refusal, exactly.
var nonHumanIdentityOwnRPCs = map[string]bool{
	"GetCurrentUser":    true,
	"ListMySessions":    true,
	"Logout":            true,
	"RevokeSession":     true,
	"RevokeAllSessions": true,
	"ListMyTenants":     true,
}

// roleGatedRPCs are the calls a role in the project or a tenant decides,
// which an identity may make only while it holds that role, an admin one
// only under allow_admin_roles. For the member identity these tests sign
// in, each must refuse, by whatever check comes first. Every RPC not listed
// here, not the identity's own and not exempt from the Bearer check is
// refused to a non-human identity outright, before it reads the request: a
// new RPC lands in that strict set until someone decides otherwise here.
var roleGatedRPCs = map[string]bool{
	"CreateOAuthClient": true, "GetOAuthClient": true, "UpdateOAuthClient": true, "ListOAuthClients": true,
	"ListHelpRequests": true, "ResolveHelpRequest": true, "ListAuditEvents": true,
	"CreateUser": true, "GetUser": true, "UpdateUser": true, "DeleteUser": true, "ListUsers": true,
	"CreateGroup": true, "UpdateGroup": true, "DeleteGroup": true, "ListGroups": true,
	"AddGroupMember": true, "RemoveGroupMember": true, "ListGroupMembers": true,
	"CreateDomain": true, "VerifyDomain": true, "ListTenantDomains": true, "SetDomainJoin": true,
	"CreateTenantInvitation": true, "ListTenantInvitations": true, "RevokeTenantInvitation": true,
	"ListTenantMembers": true, "RemoveTenantMember": true, "SuspendTenantMember": true, "RestoreTenantMember": true,
	"TransferTenantOwnership": true, "SetTenantMemberRole": true, "CheckManagedAddresses": true, "ResetManagedAccount": true,
	"InviteUser": true, "MergeUsers": true, "DeactivateUser": true, "ReactivateUser": true, "ResetUserPassword": true, "SetUserQuota": true,
	"AddProjectAuthDomain": true, "VerifyProjectAuthDomain": true, "ListProjectAuthDomains": true, "SetPrimaryAuthDomain": true,
	"UpsertLoginPolicy": true, "GetLoginPolicy": true, "DeleteLoginPolicy": true,
	"GetProjectSettings": true, "UpdateProjectSettings": true, "ListProjectUsers": true, "GetProjectUser": true,
	"InviteProjectUser": true, "DeactivateProjectUser": true, "ReactivateProjectUser": true, "DeleteProjectUser": true,
	"SendProjectUserPasswordReset": true, "SetProjectUserRole": true,
}

// nonHumanIdentityCredentialRefusal is the message of the refusal a human's
// own call gives a non-human identity (service.ErrNonHumanIdentityCredential),
// which is a FAILED_PRECONDITION.
const nonHumanIdentityCredentialRefusal = "hold no sign-in credentials"

// refusesNonHumanIdentity reports whether a call refused the caller for
// what it is, rather than for what it asked: a permission or
// authentication refusal, or the credential refusal.
func refusesNonHumanIdentity(got rawResult) bool {
	switch got.code {
	case "permission_denied", "unauthenticated":
		return true
	case "failed_precondition":
		return strings.Contains(got.body, nonHumanIdentityCredentialRefusal)
	}
	return false
}

func identityServiceMethods(t *testing.T) []string {
	t.Helper()
	service := identitypb.File_identity_v1_identity_proto.Services().ByName("IdentityService")
	require.NotNil(t, service)
	methods := service.Methods()
	names := make([]string, 0, methods.Len())
	for i := range methods.Len() {
		names = append(names, string(methods.Get(i).Name()))
	}
	return names
}

func TestNonHumanIdentityToken_RefusedOnHumanSelfService(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	owner := s.human(t, "owner", "member", false)
	identity := s.identity(t, owner)
	key := s.enroll(t, identity, newKey(t))
	token := s.mustSignIn(t, identity, key).GetAccessToken()

	for _, name := range identityServiceMethods(t) {
		procedure := "/identity.v1.IdentityService/" + name
		if middleware.AuthExemptPaths[procedure] || nonHumanIdentityOwnRPCs[name] {
			continue
		}
		t.Run(name, func(t *testing.T) {
			got := s.rawCall(t, procedure, map[string]any{}, bearer(token))
			require.NotEqual(t, 200, got.status, "a non-human identity's token was served: %s", got.body)
			if roleGatedRPCs[name] {
				return
			}
			require.True(t, refusesNonHumanIdentity(got),
				"human self-service must refuse a non-human identity before reading the request; got %d %s", got.status, got.body)
		})
	}

	// Its own account, sessions and tenants are served.
	me, err := s.AuthedClient(token).GetCurrentUser(context.Background(), connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
	require.NoError(t, err)
	assert.Equal(t, identity, me.Msg.GetUser().GetId())
	for _, name := range []string{"ListMySessions", "ListMyTenants"} {
		got := s.rawCall(t, "/identity.v1.IdentityService/"+name, map[string]any{}, bearer(token))
		assert.Equal(t, 200, got.status, "%s refused the identity its own: %s", name, got.body)
	}
}

// A role-gated RPC a member identity reaches must not succeed, and the
// strict set must not shrink by accident: every name listed here must still
// exist, so a renamed RPC falls back into the strict set rather than out of
// the test.
func TestNonHumanIdentityToken_RoleGatedListIsCurrent(t *testing.T) {
	names := identityServiceMethods(t)
	for name := range roleGatedRPCs {
		require.True(t, slices.Contains(names, name), "%s is listed as role-gated but is not an IdentityService RPC", name)
	}
	for name := range nonHumanIdentityOwnRPCs {
		require.True(t, slices.Contains(names, name), "%s is listed as the identity's own but is not an IdentityService RPC", name)
	}
}

// ListMySessions, RevokeSession and Logout serve a non-human identity's own
// sessions and nothing else.
func TestNonHumanIdentitySessions_OwnSessionRPCsTouchOnlyItsOwn(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	ctx := context.Background()
	owner := s.human(t, "owner", "member", false)
	identity := s.identity(t, owner)
	key := s.enroll(t, identity, newKey(t))
	first := s.mustSignIn(t, identity, key)
	second := s.mustSignIn(t, identity, key)
	client := s.AuthedClient(first.GetAccessToken())

	listed, err := client.ListMySessions(ctx, connect.NewRequest(&identitypb.ListMySessionsRequest{}))
	require.NoError(t, err)
	var sids []string
	for _, session := range listed.Msg.GetSessions() {
		sids = append(sids, session.GetSessionId())
	}
	require.ElementsMatch(t, []string{first.GetSessionId(), second.GetSessionId()}, sids, "ListMySessions lists the identity's sessions, only")

	ownerSessions, err := owner.client.ListMySessions(ctx, connect.NewRequest(&identitypb.ListMySessionsRequest{}))
	require.NoError(t, err)
	require.NotEmpty(t, ownerSessions.Msg.GetSessions())
	for _, session := range ownerSessions.Msg.GetSessions() {
		require.NotContains(t, sids, session.GetSessionId(), "the owner's listing shows the identity's sessions")
		_, err := client.RevokeSession(ctx, connect.NewRequest(&identitypb.RevokeSessionRequest{SessionId: session.GetSessionId()}))
		requireRefusedAs(t, "the identity revoking its owner's session", err, connect.CodeNotFound, connect.CodePermissionDenied, connect.CodeInvalidArgument)
	}
	_, err = owner.client.GetCurrentUser(ctx, connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
	require.NoError(t, err, "the owner's session survived")

	_, err = client.RevokeSession(ctx, connect.NewRequest(&identitypb.RevokeSessionRequest{SessionId: second.GetSessionId()}))
	require.NoError(t, err)
	_, err = s.AuthedClient(second.GetAccessToken()).GetCurrentUser(ctx, connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
	requireRefusedAs(t, "a revoked session's token", err, connect.CodeUnauthenticated)
	_, err = s.renew(t, identity, key, second.GetSessionId())
	requireRefusedAs(t, "renewing a revoked session", err, connect.CodeUnauthenticated)

	_, err = client.Logout(ctx, connect.NewRequest(&identitypb.LogoutRequest{}))
	require.NoError(t, err)
	_, err = client.GetCurrentUser(ctx, connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
	requireRefusedAs(t, "a token after Logout", err, connect.CodeUnauthenticated)
	_, err = s.renew(t, identity, key, first.GetSessionId())
	requireRefusedAs(t, "renewing a session after Logout", err, connect.CodeUnauthenticated)
	_, err = owner.client.GetCurrentUser(ctx, connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
	require.NoError(t, err, "the identity's Logout ended its owner's session")
}

// Every access token says what it belongs to (D1, G10).
func TestAccessTokens_CarryTheirKind(t *testing.T) {
	s := startNonHumanIdentityStack(t)
	owner := s.human(t, "owner", "member", false)
	identity := s.identity(t, owner)
	key := s.enroll(t, identity, newKey(t))
	nonHuman := tokenClaims(t, s.mustSignIn(t, identity, key).GetAccessToken())
	human := tokenClaims(t, owner.token)
	assert.Equal(t, "non_human", nonHuman["kind"])
	assert.Equal(t, s.ProjectID, nonHuman["project"], "the project guard passes a token that names no project")
	assert.Equal(t, "human", human["kind"])
	assert.NotContains(t, nonHuman, "act", "a non-human identity's own token acts for nobody")
	assert.False(t, strings.Contains(nonHuman["sub"].(string), owner.id))
}
