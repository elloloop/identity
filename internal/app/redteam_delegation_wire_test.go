package app

// Red-team checks of delegated access over the wire: the three token profiles
// (a human's access token, a non-human identity's own, a delegated one) must
// never stand for one another, and the OAuth endpoints must serve nothing but
// the two grants the feature has. Every test fails when its rule does not hold.

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/stretchr/testify/require"
)

// redTeamDelegatedTokens runs the whole journey and returns the tokens.
func redTeamDelegatedTokens(t *testing.T, f *nonHumanIdentityDelegationHTTPFixture) (id, access, refresh string) {
	t.Helper()
	id, verifier := f.start(t)
	code := f.approve(t, id, f.consent(t, id).Revision)
	status, tokens := f.post(t, nonHumanIdentityDelegationTokenPath, f.exchangeForm(code, verifier), false)
	require.Equal(t, http.StatusOK, status)
	return id, tokens["access_token"].(string), tokens["refresh_token"].(string)
}

// refusedCodes are how the server refuses a caller it does not accept.
var refusedCodes = []connect.Code{connect.CodeUnauthenticated, connect.CodePermissionDenied, connect.CodeFailedPrecondition}

// A delegated access token is for a resource server. It authenticates no call
// of identity's own API: not as the identity it names, not as the human.
func TestRedTeamWire_DelegatedTokenAuthenticatesNoIdentityCall(t *testing.T) {
	f := newNonHumanIdentityDelegationHTTPFixture(t)
	ctx := context.Background()
	id, access, refresh := redTeamDelegatedTokens(t, f)
	pending, _ := f.start(t)

	for _, bearer := range []string{access, refresh} {
		authorized := func(header http.Header) { header.Set("Authorization", "Bearer "+bearer) }

		sessions := connect.NewRequest(&identitypb.ListMySessionsRequest{})
		authorized(sessions.Header())
		_, err := f.client.ListMySessions(ctx, sessions)
		require.Contains(t, refusedCodes, connect.CodeOf(err), "ListMySessions")

		identities := connect.NewRequest(&identitypb.ListNonHumanIdentitiesRequest{})
		authorized(identities.Header())
		_, err = f.client.ListNonHumanIdentities(ctx, identities)
		require.Contains(t, refusedCodes, connect.CodeOf(err), "ListNonHumanIdentities")

		grants := connect.NewRequest(&identitypb.ListNonHumanIdentityDelegationsRequest{})
		authorized(grants.Header())
		_, err = f.client.ListNonHumanIdentityDelegations(ctx, grants)
		require.Contains(t, refusedCodes, connect.CodeOf(err), "ListNonHumanIdentityDelegations")

		decide := connect.NewRequest(&identitypb.DecideNonHumanIdentityAuthorizationRequest{RequestId: pending, ExpectedRevision: 1, Decision: identitypb.NonHumanIdentityAuthorizationDecision_NON_HUMAN_IDENTITY_AUTHORIZATION_DECISION_APPROVE, NonHumanIdentityId: f.nonHumanIdentity})
		authorized(decide.Header())
		_, err = f.client.DecideNonHumanIdentityAuthorization(ctx, decide)
		require.Contains(t, refusedCodes, connect.CodeOf(err), "DecideNonHumanIdentityAuthorization")

		// GetCurrentUser is served without a token, so the token must simply
		// not name anybody.
		me := connect.NewRequest(&identitypb.GetCurrentUserRequest{})
		authorized(me.Header())
		current, err := f.client.GetCurrentUser(ctx, me)
		if err == nil {
			require.Empty(t, current.Msg.GetUser().GetId(), "a delegated credential named a current user")
		}
	}

	stored, err := f.repo.(service.NonHumanIdentityDelegationRepository).GetNonHumanIdentityAuthorization(ctx, pending)
	require.NoError(t, err)
	require.Equal(t, service.NonHumanIdentityAuthorizationPending, stored.Decision)
	_ = id
}

// A non-human identity's own session token is not a human's: it neither
// reads nor decides a consent, lists or revokes a grant, and a resource
// server is not told it is a live delegated token. The same holds for the
// human's own access token at introspection.
func TestRedTeamWire_SessionTokensAreNotDelegatedTokens(t *testing.T) {
	f := newNonHumanIdentityDelegationHTTPFixture(t)
	ctx := context.Background()
	id, _, _ := redTeamDelegatedTokens(t, f)
	pending, _ := f.start(t)

	now := time.Now()
	sid := "redteam-identity-session"
	_, err := f.repo.CreateSession(ctx, &service.SessionRecord{SID: sid, UserID: f.nonHumanIdentity, CreatedAtMs: now.UnixMilli(), SecondFactor: true})
	require.NoError(t, err)
	for _, role := range []string{service.RoleMember, service.RoleAdmin} {
		own, err := f.signer.SignAccessToken(ctx, jwt.Claims{
			Sub: f.nonHumanIdentity, Kind: service.UserKindNonHuman, Role: role, Tenant: f.cfg.DefaultTenantID, Project: f.cfg.DefaultProjectID,
			SID: sid, AuthTime: now.Unix(), Audience: []string{testNonHumanIdentityResource}, Issuer: f.cfg.JWTIssuer,
		}, time.Minute)
		require.NoError(t, err)
		authorized := func(header http.Header) {
			header.Set("Authorization", "Bearer "+own)
			// What a caller might add to pass for the owner.
			header.Set(middleware.AuthenticatedUserIDHeader, f.owner)
			header.Set("X-Authenticated-Kind", service.UserKindHuman)
			header.Set("X-Authenticated-Role", service.RoleAdmin)
		}

		view := connect.NewRequest(&identitypb.GetNonHumanIdentityAuthorizationRequest{RequestId: pending})
		authorized(view.Header())
		_, err = f.client.GetNonHumanIdentityAuthorization(ctx, view)
		require.Contains(t, refusedCodes, connect.CodeOf(err), "GetNonHumanIdentityAuthorization as %s", role)

		decide := connect.NewRequest(&identitypb.DecideNonHumanIdentityAuthorizationRequest{RequestId: pending, ExpectedRevision: 1, Decision: identitypb.NonHumanIdentityAuthorizationDecision_NON_HUMAN_IDENTITY_AUTHORIZATION_DECISION_APPROVE, NonHumanIdentityId: f.nonHumanIdentity})
		authorized(decide.Header())
		_, err = f.client.DecideNonHumanIdentityAuthorization(ctx, decide)
		require.Contains(t, refusedCodes, connect.CodeOf(err), "DecideNonHumanIdentityAuthorization as %s", role)

		list := connect.NewRequest(&identitypb.ListNonHumanIdentityDelegationsRequest{})
		authorized(list.Header())
		_, err = f.client.ListNonHumanIdentityDelegations(ctx, list)
		require.Contains(t, refusedCodes, connect.CodeOf(err), "ListNonHumanIdentityDelegations as %s", role)

		revoke := connect.NewRequest(&identitypb.RevokeNonHumanIdentityDelegationRequest{DelegationId: id})
		authorized(revoke.Header())
		_, err = f.client.RevokeNonHumanIdentityDelegation(ctx, revoke)
		require.Contains(t, refusedCodes, connect.CodeOf(err), "RevokeNonHumanIdentityDelegation as %s", role)

		clients := connect.NewRequest(&identitypb.ListOAuthClientsRequest{})
		authorized(clients.Header())
		_, err = f.client.ListOAuthClients(ctx, clients)
		require.Contains(t, refusedCodes, connect.CodeOf(err), "ListOAuthClients as %s", role)

		status, body := f.post(t, nonHumanIdentityDelegationIntrospectPath, url.Values{"token": {own}}, true)
		require.Equal(t, http.StatusOK, status)
		require.Equal(t, false, body["active"], "an identity's session token was introspected as a delegated token")
	}

	status, body := f.post(t, nonHumanIdentityDelegationIntrospectPath, url.Values{"token": {f.token}}, true)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, false, body["active"], "a human's access token was introspected as a delegated token")

	stored, err := f.repo.(service.NonHumanIdentityDelegationRepository).GetNonHumanIdentityAuthorization(ctx, pending)
	require.NoError(t, err)
	require.Equal(t, service.NonHumanIdentityAuthorizationPending, stored.Decision)
	stored, err = f.repo.(service.NonHumanIdentityDelegationRepository).GetNonHumanIdentityAuthorization(ctx, id)
	require.NoError(t, err)
	require.Zero(t, stored.RevokedAtMs, "an identity revoked its owner's grant")
}

// The token endpoint serves the code and refresh grants of a public client
// and nothing else: no grant that needs no human, and no credential that is
// not the one it issued.
func TestRedTeamWire_TokenEndpointServesOnlyItsTwoGrants(t *testing.T) {
	f := newNonHumanIdentityDelegationHTTPFixture(t)
	_, access, refresh := redTeamDelegatedTokens(t, f)

	for name, form := range map[string]url.Values{
		"client credentials":           {"grant_type": {"client_credentials"}, "client_id": {f.clientID}, "resource": {testNonHumanIdentityResource}, "scope": {"files:read"}},
		"token exchange":               {"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "client_id": {f.clientID}, "resource": {testNonHumanIdentityResource}},
		"jwt bearer":                   {"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "client_id": {f.clientID}},
		"device code":                  {"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "client_id": {f.clientID}},
		"password":                     {"grant_type": {"password"}, "client_id": {f.clientID}},
		"human token as code":          f.exchangeForm(f.token, strings.Repeat("v", 64)),
		"access token as code":         f.exchangeForm(access, strings.Repeat("v", 64)),
		"refresh token as code":        f.exchangeForm(refresh, strings.Repeat("v", 64)),
		"human token as refresh":       {"grant_type": {"refresh_token"}, "client_id": {f.clientID}, "resource": {testNonHumanIdentityResource}, "refresh_token": {f.token}},
		"access token as refresh":      {"grant_type": {"refresh_token"}, "client_id": {f.clientID}, "resource": {testNonHumanIdentityResource}, "refresh_token": {access}},
		"refresh by another client":    {"grant_type": {"refresh_token"}, "client_id": {"another-client"}, "resource": {testNonHumanIdentityResource}, "refresh_token": {refresh}},
		"refresh for another resource": {"grant_type": {"refresh_token"}, "client_id": {f.clientID}, "resource": {"https://other.example.test"}, "refresh_token": {refresh}},
		"refresh with a wider scope":   {"grant_type": {"refresh_token"}, "client_id": {f.clientID}, "resource": {testNonHumanIdentityResource}, "refresh_token": {refresh}, "scope": {"files:read files:write"}},
	} {
		req, err := http.NewRequest(http.MethodPost, f.server.URL+nonHumanIdentityDelegationTokenPath, strings.NewReader(form.Encode()))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response, err := f.server.Client().Do(req)
		require.NoError(t, err)
		_ = response.Body.Close()
		require.GreaterOrEqual(t, response.StatusCode, http.StatusBadRequest, name)
	}

	// None of the refusals above spent or revoked the real refresh token.
	status, rotated := f.post(t, nonHumanIdentityDelegationTokenPath, url.Values{"grant_type": {"refresh_token"}, "client_id": {f.clientID}, "resource": {testNonHumanIdentityResource}, "refresh_token": {refresh}}, false)
	require.Equal(t, http.StatusOK, status)
	require.NotEmpty(t, rotated["refresh_token"])
}
