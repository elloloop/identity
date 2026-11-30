package connect

import (
	"crypto/sha256"
	"encoding/base64"
	"net/url"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

const (
	delegationRedirect = "http://127.0.0.1/callback"
	delegationState    = "state-1"
	delegationProduct  = "acme-files"
)

// registerClient has the project's administrator register a native client
// bound to runtimeResource and returns it.
func (r *nonHumanIdentityRuntime) registerClient(t *testing.T) *identitypb.OAuthClient {
	t.Helper()
	created, err := r.h.CreateOAuthClient(r.ctx, marked(&identitypb.CreateOAuthClientRequest{Registration: r.registration("Acme CLI")}, r.signIn(t, r.admin.ID)))
	require.NoError(t, err)
	return created.Msg.GetClient()
}

func (r *nonHumanIdentityRuntime) registration(name string) *identitypb.OAuthClientRegistration {
	return &identitypb.OAuthClientRegistration{
		Name:         name,
		RedirectUris: []string{delegationRedirect},
		GrantTypes:   []string{service.OAuthGrantAuthorizationCode, service.OAuthGrantRefreshToken},
		Resources:    []*identitypb.OAuthResourceBounds{{Resource: runtimeResource, Product: delegationProduct, Scopes: []string{runtimeScope}}},
	}
}

// startAuthorization is what the authorization endpoint does when a native
// client arrives: it records a pending request for the human to decide.
func (r *nonHumanIdentityRuntime) startAuthorization(t *testing.T, clientID string) string {
	t.Helper()
	verifier := make([]byte, 32)
	digest := sha256.Sum256(verifier)
	request, err := r.delegation.Start(r.ctx, service.NonHumanIdentityDelegationStart{
		ClientID: clientID, RedirectURI: delegationRedirect, Resource: runtimeResource, Scopes: []string{runtimeScope},
		Challenge: base64.RawURLEncoding.EncodeToString(digest[:]), State: delegationState,
	})
	require.NoError(t, err)
	return request.ID
}

// With delegated access off, each of its four calls says so.
func TestNonHumanIdentityDelegationRPCs_DisabledAreRefused(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	h := NewIdentityHandler(r.auth, nil, nil, nil, nil, nil, nil, nil, nil, nil, testConfig())
	marks := r.signIn(t, r.owner.ID)

	_, err := h.GetNonHumanIdentityAuthorization(r.ctx, marked(&identitypb.GetNonHumanIdentityAuthorizationRequest{RequestId: "x"}, marks))
	requireCode(t, err, connect.CodeFailedPrecondition)
	_, err = h.DecideNonHumanIdentityAuthorization(r.ctx, marked(&identitypb.DecideNonHumanIdentityAuthorizationRequest{RequestId: "x"}, marks))
	requireCode(t, err, connect.CodeFailedPrecondition)
	_, err = h.ListNonHumanIdentityDelegations(r.ctx, marked(&identitypb.ListNonHumanIdentityDelegationsRequest{}, marks))
	requireCode(t, err, connect.CodeFailedPrecondition)
	_, err = h.RevokeNonHumanIdentityDelegation(r.ctx, marked(&identitypb.RevokeNonHumanIdentityDelegationRequest{DelegationId: "x"}, marks))
	requireCode(t, err, connect.CodeFailedPrecondition)
}

// The consent a human is shown names the client and the grant it asks for,
// and offers the identities the human owns; approving it hands back the
// client's redirect with a code, and the grant is then the human's to list
// and withdraw.
func TestNonHumanIdentityDelegationRPCs_ConsentApproveListRevoke(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	client := r.registerClient(t)
	owner := r.signIn(t, r.owner.ID)
	identityID := r.create(t, owner)
	requestID := r.startAuthorization(t, client.GetClientId())

	view, err := r.h.GetNonHumanIdentityAuthorization(r.ctx, marked(&identitypb.GetNonHumanIdentityAuthorizationRequest{RequestId: requestID}, owner))
	require.NoError(t, err)
	assert.Equal(t, requestID, view.Msg.GetRequestId())
	assert.Equal(t, client.GetClientId(), view.Msg.GetClientId())
	assert.Equal(t, "Acme CLI", view.Msg.GetClientName())
	assert.Equal(t, runtimeResource, view.Msg.GetResource())
	assert.Equal(t, []string{runtimeScope}, view.Msg.GetScopes())
	assert.Equal(t, delegationProduct, view.Msg.GetProduct())
	assert.EqualValues(t, 1, view.Msg.GetRevision())
	assert.Positive(t, view.Msg.GetRequestExpiresAtMs())
	assert.Greater(t, view.Msg.GetGrantExpiresAtMs(), view.Msg.GetRequestExpiresAtMs())
	require.Len(t, view.Msg.GetNonHumanIdentities(), 1)
	assert.Equal(t, identityID, view.Msg.GetNonHumanIdentities()[0].GetId())
	assert.EqualValues(t, -1, view.Msg.GetNextNonHumanIdentityOffset(), "one page holds them all")

	_, err = r.h.DecideNonHumanIdentityAuthorization(r.ctx, marked(&identitypb.DecideNonHumanIdentityAuthorizationRequest{RequestId: requestID, ExpectedRevision: 1, NonHumanIdentityId: identityID}, owner))
	requireCode(t, err, connect.CodeInvalidArgument)

	decided, err := r.h.DecideNonHumanIdentityAuthorization(r.ctx, marked(&identitypb.DecideNonHumanIdentityAuthorizationRequest{
		RequestId: requestID, ExpectedRevision: 1, NonHumanIdentityId: identityID,
		Decision: identitypb.NonHumanIdentityAuthorizationDecision_NON_HUMAN_IDENTITY_AUTHORIZATION_DECISION_APPROVE,
	}, owner))
	require.NoError(t, err)
	redirect, err := url.Parse(decided.Msg.GetRedirectUri())
	require.NoError(t, err)
	assert.Equal(t, "127.0.0.1", redirect.Hostname())
	assert.Equal(t, delegationState, redirect.Query().Get("state"))
	assert.Equal(t, runtimeIssuer, redirect.Query().Get("iss"))
	assert.NotEmpty(t, redirect.Query().Get("code"))
	assert.Empty(t, redirect.Query().Get("error"))

	listed, err := r.h.ListNonHumanIdentityDelegations(r.ctx, marked(&identitypb.ListNonHumanIdentityDelegationsRequest{}, owner))
	require.NoError(t, err)
	require.Len(t, listed.Msg.GetDelegations(), 1)
	grant := listed.Msg.GetDelegations()[0]
	assert.Equal(t, requestID, grant.GetDelegationId())
	assert.Equal(t, identityID, grant.GetNonHumanIdentityId())
	assert.Equal(t, client.GetClientId(), grant.GetClientId())
	assert.Equal(t, runtimeResource, grant.GetResource())
	assert.Equal(t, []string{runtimeScope}, grant.GetScopes())
	assert.Equal(t, delegationProduct, grant.GetProduct())
	assert.Positive(t, grant.GetConsentedAtMs())
	assert.Positive(t, grant.GetExpiresAtMs())
	assert.Zero(t, grant.GetRevokedAtMs())
	assert.Equal(t, requestID, listed.Msg.GetNextCursor())

	_, err = r.h.RevokeNonHumanIdentityDelegation(r.ctx, marked(&identitypb.RevokeNonHumanIdentityDelegationRequest{DelegationId: requestID}, owner))
	require.NoError(t, err)
	after, err := r.h.ListNonHumanIdentityDelegations(r.ctx, marked(&identitypb.ListNonHumanIdentityDelegationsRequest{}, owner))
	require.NoError(t, err)
	require.Len(t, after.Msg.GetDelegations(), 1)
	assert.Positive(t, after.Msg.GetDelegations()[0].GetRevokedAtMs(), "a withdrawn grant is still listed, with when it was withdrawn")
}

// Refusing hands the client back to its redirect with access_denied and no
// code, and grants nothing: the human's list stays empty.
func TestDecideNonHumanIdentityAuthorization_DenyGrantsNothing(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	client := r.registerClient(t)
	owner := r.signIn(t, r.owner.ID)
	requestID := r.startAuthorization(t, client.GetClientId())

	decided, err := r.h.DecideNonHumanIdentityAuthorization(r.ctx, marked(&identitypb.DecideNonHumanIdentityAuthorizationRequest{
		RequestId: requestID, ExpectedRevision: 1,
		Decision: identitypb.NonHumanIdentityAuthorizationDecision_NON_HUMAN_IDENTITY_AUTHORIZATION_DECISION_DENY,
	}, owner))
	require.NoError(t, err)
	redirect, err := url.Parse(decided.Msg.GetRedirectUri())
	require.NoError(t, err)
	assert.Equal(t, "access_denied", redirect.Query().Get("error"))
	assert.Empty(t, redirect.Query().Get("code"))

	listed, err := r.h.ListNonHumanIdentityDelegations(r.ctx, marked(&identitypb.ListNonHumanIdentityDelegationsRequest{}, owner))
	require.NoError(t, err)
	assert.Empty(t, listed.Msg.GetDelegations())
	assert.NotEmpty(t, listed.Msg.GetNextCursor(), "the denied request is still paged past")
}

// A human with no session of their own decides nothing, and a request that
// was never started is not found by the human it was never for.
func TestNonHumanIdentityDelegationRPCs_RefuseWhatTheServiceRefuses(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	_, err := r.h.GetNonHumanIdentityAuthorization(r.ctx, marked(&identitypb.GetNonHumanIdentityAuthorizationRequest{RequestId: "unknown"}, nil))
	assert.Equal(t, connect.CodeFailedPrecondition, connect.CodeOf(err), "a call with no session asks the human to sign in again")
	_, err = r.h.ListNonHumanIdentityDelegations(r.ctx, marked(&identitypb.ListNonHumanIdentityDelegationsRequest{Limit: 1000}, r.signIn(t, r.owner.ID)))
	requireCode(t, err, connect.CodeInvalidArgument)
	_, err = r.h.RevokeNonHumanIdentityDelegation(r.ctx, marked(&identitypb.RevokeNonHumanIdentityDelegationRequest{DelegationId: ""}, r.signIn(t, r.owner.ID)))
	requireCode(t, err, connect.CodeInvalidArgument)
}

// An administrator registers, reads, changes and lists the project's OAuth
// clients; each answer carries the registration and its revision.
func TestOAuthClientRPCs_AdministratorManagesClients(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	admin := r.signIn(t, r.admin.ID)
	client := r.registerClient(t)
	assert.Equal(t, identitypb.OAuthClientKind_O_AUTH_CLIENT_KIND_NATIVE_PUBLIC, client.GetKind())
	assert.EqualValues(t, 1, client.GetRevision())
	assert.Equal(t, "Acme CLI", client.GetRegistration().GetName())
	assert.Equal(t, []string{delegationRedirect}, client.GetRegistration().GetRedirectUris())
	require.Len(t, client.GetRegistration().GetResources(), 1)
	assert.Equal(t, runtimeResource, client.GetRegistration().GetResources()[0].GetResource())
	assert.Equal(t, delegationProduct, client.GetRegistration().GetResources()[0].GetProduct())

	got, err := r.h.GetOAuthClient(r.ctx, marked(&identitypb.GetOAuthClientRequest{ClientId: client.GetClientId()}, admin))
	require.NoError(t, err)
	assert.Equal(t, client.GetClientId(), got.Msg.GetClient().GetClientId())

	disabled := r.registration("Acme CLI")
	disabled.Disabled = true
	updated, err := r.h.UpdateOAuthClient(r.ctx, marked(&identitypb.UpdateOAuthClientRequest{ClientId: client.GetClientId(), ExpectedRevision: 1, Registration: disabled}, admin))
	require.NoError(t, err)
	assert.EqualValues(t, 2, updated.Msg.GetClient().GetRevision())
	assert.True(t, updated.Msg.GetClient().GetRegistration().GetDisabled())

	_, err = r.h.UpdateOAuthClient(r.ctx, marked(&identitypb.UpdateOAuthClientRequest{ClientId: client.GetClientId(), ExpectedRevision: 1, Registration: disabled}, admin))
	assert.Error(t, err, "a stale revision changes nothing")

	listed, err := r.h.ListOAuthClients(r.ctx, marked(&identitypb.ListOAuthClientsRequest{}, admin))
	require.NoError(t, err)
	require.Len(t, listed.Msg.GetClients(), 1)
	assert.EqualValues(t, 2, listed.Msg.GetClients()[0].GetRevision())

	for name, call := range map[string]func() error{
		"create": func() error {
			_, err := r.h.CreateOAuthClient(r.ctx, marked(&identitypb.CreateOAuthClientRequest{Registration: r.registration("x")}, r.signIn(t, r.owner.ID)))
			return err
		},
		"get": func() error {
			_, err := r.h.GetOAuthClient(r.ctx, marked(&identitypb.GetOAuthClientRequest{ClientId: client.GetClientId()}, r.signIn(t, r.owner.ID)))
			return err
		},
		"update": func() error {
			_, err := r.h.UpdateOAuthClient(r.ctx, marked(&identitypb.UpdateOAuthClientRequest{ClientId: client.GetClientId(), ExpectedRevision: 2, Registration: r.registration("x")}, r.signIn(t, r.owner.ID)))
			return err
		},
		"list": func() error {
			_, err := r.h.ListOAuthClients(r.ctx, marked(&identitypb.ListOAuthClientsRequest{}, r.signIn(t, r.owner.ID)))
			return err
		},
	} {
		assert.Equal(t, connect.CodePermissionDenied, connect.CodeOf(call()), "%s: a member is not an administrator", name)
	}
}
