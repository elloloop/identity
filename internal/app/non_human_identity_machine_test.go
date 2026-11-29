package app

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/elloloop/identity/internal/graph"
	"github.com/elloloop/identity/internal/repo/memory"

	"github.com/elloloop/identity/pkg/audit"

	"connectrpc.com/connect"
	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/stretchr/testify/require"
)

// observedDB records every audit write the app makes while forwarding nothing:
// the memory store's ExecuteAtomic keeps no graph state.
type observedDB struct {
	service.DB
	writes *captureNodeWriter
}

func (d *observedDB) ExecuteAtomic(ctx context.Context, projectID, tenant string, ops []graph.Operation) (*graph.CommitResult, error) {
	return d.writes.ExecuteAtomic(ctx, projectID, tenant, ops)
}

func newNonHumanIdentityMachineFixture(t *testing.T) *nonHumanIdentityOAuthHTTPFixture {
	t.Helper()
	f := newNonHumanIdentityOAuthHTTPFixture(t)
	enableMachineClient(t, f)
	return f
}

// newNonHumanIdentityMachineFixtureObserved is
// newNonHumanIdentityMachineFixture with the audit writes captured.
func newNonHumanIdentityMachineFixtureObserved(t *testing.T) (*nonHumanIdentityOAuthHTTPFixture, *captureNodeWriter) {
	t.Helper()
	writes := &captureNodeWriter{}
	f := newNonHumanIdentityOAuthHTTPFixtureWithDB(t, func(repo *memory.Repo) service.DB { return &observedDB{DB: repo, writes: writes} })
	enableMachineClient(t, f)
	return f, writes
}

func enableMachineClient(t *testing.T, f *nonHumanIdentityOAuthHTTPFixture) {
	t.Helper()
	f.cfg.NonHumanIdentityMachineEnabled = true
	client, err := f.repo.GetOAuthClient(t.Context(), f.clientID)
	require.NoError(t, err)
	client.Registration.GrantTypes = append(client.Registration.GrantTypes, service.OAuthGrantNonHumanIdentityMachine)
	_, err = f.repo.UpdateOAuthClient(t.Context(), client.ID, client.Revision, &client.Registration, time.Now().UnixMilli())
	require.NoError(t, err)
}

func TestMachineHTTPUnattendedExchangeAfterHumanSessionEnds(t *testing.T) {
	f := newNonHumanIdentityMachineFixture(t)
	_, machine, raw := registerTestMachine(t, f)
	first := exchangeTestMachine(t, f, machine.MachineId, raw, f.nonHumanIdentity)
	claims, err := jwt.VerifyDelegatedAccessToken(first.AccessToken, f.signer, f.cfg.JWTIssuer, f.cfg.DefaultProjectID, testNonHumanIdentityResource)
	require.NoError(t, err)
	require.Equal(t, f.nonHumanIdentity, claims.Sub)
	require.Equal(t, f.owner, claims.Actor.Sub)
	_, err = jwt.VerifyAccessToken(first.AccessToken, f.signer, "", "", false)
	require.Error(t, err)
	human, err := jwt.VerifyAccessToken(f.token, f.signer, "", "", false)
	require.NoError(t, err)
	require.NoError(t, f.repo.RevokeSession(t.Context(), human.SID, time.Now().UnixMilli()))
	f.cfg.RefreshExpirySeconds = 1
	second := exchangeTestMachine(t, f, machine.MachineId, raw, f.nonHumanIdentity)
	next, err := jwt.VerifyDelegatedAccessToken(second.AccessToken, f.signer, f.cfg.JWTIssuer, f.cfg.DefaultProjectID, testNonHumanIdentityResource)
	require.NoError(t, err)
	require.Equal(t, claims.GrantID, next.GrantID)
	require.Equal(t, claims.SID, next.SID)
	require.NotEqual(t, claims.JWTID, next.JWTID)
	status, active := f.post(t, nonHumanIdentityOAuthIntrospectPath, url.Values{"token": {second.AccessToken}}, true)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, true, active["active"])
	page, err := f.client.ListNonHumanIdentityMachineIdentities(t.Context(), connect.NewRequest(&identitypb.ListNonHumanIdentityMachineIdentitiesRequest{MachineId: machine.MachineId, Proof: machineControlProof(t, f, machine.MachineId, raw, identitypb.NonHumanIdentityMachineOperation_NON_HUMAN_IDENTITY_MACHINE_OPERATION_LIST_IDENTITIES)}))
	require.NoError(t, err)
	require.Len(t, page.Msg.NonHumanIdentities, 1)
	require.Equal(t, f.nonHumanIdentity, page.Msg.NonHumanIdentities[0].Id)
}

func TestMachineHTTPSelectionRevokeAndNoAutomaticResurrection(t *testing.T) {
	f := newNonHumanIdentityMachineFixture(t)
	_, machine, raw := registerTestMachine(t, f)
	token := exchangeTestMachine(t, f, machine.MachineId, raw, f.nonHumanIdentity)
	req := connect.NewRequest(&identitypb.SelectNonHumanIdentityMachineIdentitiesRequest{MachineId: machine.MachineId, ExpectedRevision: machine.Revision, Selection: &identitypb.NonHumanIdentityMachineSelection{AllNonHumanIdentities: true, ExcludedNonHumanIdentityIds: []string{f.nonHumanIdentity}}})
	req.Header().Set("Authorization", "Bearer "+f.token)
	changed, err := f.client.SelectNonHumanIdentityMachineIdentities(t.Context(), req)
	require.NoError(t, err)
	_, inactive := f.post(t, nonHumanIdentityOAuthIntrospectPath, url.Values{"token": {token.AccessToken}}, true)
	require.Equal(t, false, inactive["active"])
	_, err = f.client.SelectNonHumanIdentityMachineIdentities(t.Context(), req)
	require.Equal(t, connect.CodeAborted, connect.CodeOf(err))
	req.Msg.ExpectedRevision = changed.Msg.Machine.Revision
	req.Msg.Selection = &identitypb.NonHumanIdentityMachineSelection{AllNonHumanIdentities: true}
	_, err = f.client.SelectNonHumanIdentityMachineIdentities(t.Context(), req)
	require.NoError(t, err)
	_, err = f.client.ExchangeNonHumanIdentityMachineCredential(t.Context(), connect.NewRequest(&identitypb.ExchangeNonHumanIdentityMachineCredentialRequest{MachineId: machine.MachineId, NonHumanIdentityId: f.nonHumanIdentity}))
	require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
	revoke := connect.NewRequest(&identitypb.RevokeNonHumanIdentityMachineRequest{MachineId: machine.MachineId})
	revoke.Header().Set("Authorization", "Bearer "+f.token)
	_, err = f.client.RevokeNonHumanIdentityMachine(t.Context(), revoke)
	require.NoError(t, err)
	_, err = f.client.ListNonHumanIdentityMachineIdentities(t.Context(), connect.NewRequest(&identitypb.ListNonHumanIdentityMachineIdentitiesRequest{MachineId: machine.MachineId}))
	require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
}

// A revoked machine registers again under its installation id with a new
// engine key, enrols its non-human identities again under fresh non-human
// identity keys, and exchanges; what the revocation ended stays ended, and the
// audit log tells the renewal apart.
func TestMachineHTTPRevokedMachineRegistersAgainWithNewKeysAndExchanges(t *testing.T) {
	f, writes := newNonHumanIdentityMachineFixtureObserved(t)
	first, machine, keys := registerTestMachine(t, f)
	before := exchangeTestMachine(t, f, machine.MachineId, keys, f.nonHumanIdentity)
	revoke := connect.NewRequest(&identitypb.RevokeNonHumanIdentityMachineRequest{MachineId: machine.MachineId})
	revoke.Header().Set("Authorization", "Bearer "+f.token)
	_, err := f.client.RevokeNonHumanIdentityMachine(t.Context(), revoke)
	require.NoError(t, err)
	// The retired engine key never registers again, whatever else the request says.
	retired := connect.NewRequest(&identitypb.RegisterNonHumanIdentityMachineRequest{
		MachineId: first.MachineId, ClientId: first.ClientId, Resource: first.Resource, Scopes: first.Scopes,
		DisplayName: "Renamed desktop", EnginePublicKey: first.EnginePublicKey,
	})
	retired.Header().Set("Authorization", "Bearer "+f.token)
	_, err = f.client.RegisterNonHumanIdentityMachine(t.Context(), retired)
	require.Equal(t, connect.CodeAlreadyExists, connect.CodeOf(err))
	// The same owner registers the installation again with a new engine key.
	_, renewed, fresh := registerTestMachine(t, f)
	require.Equal(t, machine.MachineId, renewed.MachineId)
	require.Greater(t, renewed.Revision, machine.Revision)
	// The non-human identity's old key, which the revocation ended, is
	// refused; a fresh one enrols, and the delegation exchanges again.
	oldNonHumanIdentityKey := keys.nonHumanIdentities[f.nonHumanIdentity]
	oldProof := machineHTTPProof(t, f, &identitypb.CreateNonHumanIdentityMachineChallengeRequest{MachineId: machine.MachineId, NonHumanIdentityId: f.nonHumanIdentity, NonHumanIdentityPublicKey: hex.EncodeToString(oldNonHumanIdentityKey.Public().(ed25519.PublicKey)), Operation: identitypb.NonHumanIdentityMachineOperation_NON_HUMAN_IDENTITY_MACHINE_OPERATION_ENROLL_IDENTITY}, fresh.engine)
	_, err = f.client.RegisterNonHumanIdentityMachineIdentityKey(t.Context(), connect.NewRequest(&identitypb.RegisterNonHumanIdentityMachineIdentityKeyRequest{MachineId: machine.MachineId, NonHumanIdentityId: f.nonHumanIdentity, NonHumanIdentityPublicKey: hex.EncodeToString(oldNonHumanIdentityKey.Public().(ed25519.PublicKey)), Proof: oldProof}))
	require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
	after := exchangeTestMachine(t, f, machine.MachineId, fresh, f.nonHumanIdentity)
	_, inactive := f.post(t, nonHumanIdentityOAuthIntrospectPath, url.Values{"token": {before.AccessToken}}, true)
	require.Equal(t, false, inactive["active"])
	_, active := f.post(t, nonHumanIdentityOAuthIntrospectPath, url.Values{"token": {after.AccessToken}}, true)
	require.Equal(t, true, active["active"])
	// The first registration's audit event carries no renewal details; the renewal's
	// names the revocation it recovered from and its revision. The log is written
	// asynchronously.
	registeredDetails := func() []map[string]any {
		out := make([]map[string]any, 0, 2)
		for _, write := range writes.all() {
			if write.eventType != string(audit.EventNonHumanIdentityMachineRegistered) {
				continue
			}
			details := map[string]any{}
			if raw, _ := write.data[fieldDetails].(string); raw != "" {
				require.NoError(t, json.Unmarshal([]byte(raw), &details))
			}
			out = append(out, details)
		}
		return out
	}
	require.Eventually(t, func() bool { return len(registeredDetails()) == 2 }, 5*time.Second, 20*time.Millisecond)
	var plain, renewal map[string]any
	for _, details := range registeredDetails() {
		if _, ok := details["renewed_after_revoked_at_ms"]; ok {
			renewal = details
		} else {
			plain = details
		}
	}
	require.NotNil(t, plain)
	require.NotNil(t, renewal)
	require.NotZero(t, renewal["renewed_after_revoked_at_ms"])
	require.EqualValues(t, renewed.Revision, renewal["revision"])
}

func TestMachineHTTPRegistrationRecoveryAndBounds(t *testing.T) {
	f := newNonHumanIdentityMachineFixture(t)
	input, machine, raw := registerTestMachine(t, f)
	req := connect.NewRequest(input)
	req.Header().Set("Authorization", "Bearer "+f.token)
	repeated, err := f.client.RegisterNonHumanIdentityMachine(t.Context(), req)
	require.NoError(t, err)
	require.Equal(t, machine.CreatedAtMs, repeated.Msg.Machine.CreatedAtMs)
	input.EnginePublicKey = strings.Repeat("a", 64)
	_, err = f.client.RegisterNonHumanIdentityMachine(t.Context(), req)
	require.Equal(t, connect.CodeAlreadyExists, connect.CodeOf(err))
	enrollTestNonHumanIdentity(t, f, machine.MachineId, f.nonHumanIdentity, raw)
	for _, proof := range [][]byte{nil, []byte("invalid"), make([]byte, 63), make([]byte, 64), make([]byte, 65)} {
		_, err = f.client.ExchangeNonHumanIdentityMachineCredential(t.Context(), connect.NewRequest(&identitypb.ExchangeNonHumanIdentityMachineCredentialRequest{MachineId: machine.MachineId, Proof: &identitypb.NonHumanIdentityMachineProof{ChallengeId: "unknown-challenge", Signature: proof}, NonHumanIdentityId: f.nonHumanIdentity}))
		require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
	}
	_, err = f.client.ExchangeNonHumanIdentityMachineCredential(t.Context(), connect.NewRequest(&identitypb.ExchangeNonHumanIdentityMachineCredentialRequest{MachineId: machine.MachineId, NonHumanIdentityId: f.owner}))
	require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
	for _, offset := range []int32{-1, 2147483647} {
		_, err = f.client.ListNonHumanIdentityMachineIdentities(t.Context(), connect.NewRequest(&identitypb.ListNonHumanIdentityMachineIdentitiesRequest{MachineId: machine.MachineId, Offset: offset}))
		require.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err))
	}
}

func TestMachineHTTPManagementNeverUsesNonHumanIdentityTokensOrForeignOwners(t *testing.T) {
	f := newNonHumanIdentityMachineFixture(t)
	_, machine, raw := registerTestMachine(t, f)
	nonHumanIdentityToken := exchangeTestMachine(t, f, machine.MachineId, raw, f.nonHumanIdentity)
	foreign, err := f.client.PasswordSignup(t.Context(), connect.NewRequest(&identitypb.PasswordSignupRequest{Email: "other@example.com", Password: "Offline-test-Password123!"}))
	require.NoError(t, err)
	for _, token := range []string{"", nonHumanIdentityToken.AccessToken, foreign.Msg.AccessToken} {
		revoke := connect.NewRequest(&identitypb.RevokeNonHumanIdentityMachineRequest{MachineId: machine.MachineId})
		revoke.Header().Set("Authorization", "Bearer "+token)
		_, err = f.client.RevokeNonHumanIdentityMachine(t.Context(), revoke)
		require.Contains(t, []connect.Code{connect.CodeUnauthenticated, connect.CodePermissionDenied}, connect.CodeOf(err))
	}
	list := connect.NewRequest(&identitypb.ListNonHumanIdentityMachinesRequest{})
	list.Header().Set("Authorization", "Bearer "+foreign.Msg.AccessToken)
	result, err := f.client.ListNonHumanIdentityMachines(t.Context(), list)
	require.NoError(t, err)
	require.Empty(t, result.Msg.Machines)
	// A human bearer does not replace a missing machine proof on exchange.
	exchange := connect.NewRequest(&identitypb.ExchangeNonHumanIdentityMachineCredentialRequest{MachineId: machine.MachineId, NonHumanIdentityId: f.nonHumanIdentity})
	exchange.Header().Set("Authorization", "Bearer "+f.token)
	_, err = f.client.ExchangeNonHumanIdentityMachineCredential(t.Context(), exchange)
	require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
}

func TestMachineHTTPFeatureRequiresBothOperatorAndClientOptIn(t *testing.T) {
	f := newNonHumanIdentityOAuthHTTPFixture(t)
	f.cfg.NonHumanIdentityMachineEnabled = true
	req := connect.NewRequest(&identitypb.RegisterNonHumanIdentityMachineRequest{MachineId: "test-desktop", ClientId: f.clientID, Resource: testNonHumanIdentityResource, Scopes: []string{"files:read"}, DisplayName: "Example desktop", EnginePublicKey: strings.Repeat("a", 64)})
	req.Header().Set("Authorization", "Bearer "+f.token)
	_, err := f.client.RegisterNonHumanIdentityMachine(t.Context(), req)
	require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
	f.cfg.NonHumanIdentityMachineEnabled = false
	_, err = f.client.RegisterNonHumanIdentityMachine(context.Background(), req)
	require.Equal(t, connect.CodeFailedPrecondition, connect.CodeOf(err))
}

func TestMachineHTTPRejectsOversizedCredentialBeforeService(t *testing.T) {
	f := newNonHumanIdentityMachineFixture(t)
	_, err := f.client.ExchangeNonHumanIdentityMachineCredential(t.Context(), connect.NewRequest(&identitypb.ExchangeNonHumanIdentityMachineCredentialRequest{MachineId: "test-desktop", Proof: &identitypb.NonHumanIdentityMachineProof{Signature: make([]byte, maxNonHumanIdentityOAuthFormBytes+1)}, NonHumanIdentityId: f.nonHumanIdentity}))
	require.Equal(t, connect.CodeResourceExhausted, connect.CodeOf(err))
}

func TestMachineHTTPObservedOwnerPolicyLossRevokesWholeMachine(t *testing.T) {
	f := newNonHumanIdentityMachineFixture(t)
	_, machine, raw := registerTestMachine(t, f)
	request := connect.NewRequest(&identitypb.CreateNonHumanIdentityRequest{Name: "Second example assistant"})
	request.Header().Set("Authorization", "Bearer "+f.token)
	second, err := f.client.CreateNonHumanIdentity(t.Context(), request)
	require.NoError(t, err)
	token := exchangeTestMachine(t, f, machine.MachineId, raw, f.nonHumanIdentity)
	f.cfg.IDVRequired = true
	_, inactive := f.post(t, nonHumanIdentityOAuthIntrospectPath, url.Values{"token": {token.AccessToken}}, true)
	require.Equal(t, false, inactive["active"])
	stored, err := f.repo.(service.NonHumanIdentityMachineRepository).GetNonHumanIdentityMachine(t.Context(), machine.MachineId)
	require.NoError(t, err)
	require.Positive(t, stored.RevokedAtMs)
	f.cfg.IDVRequired = false
	_, err = f.client.ExchangeNonHumanIdentityMachineCredential(t.Context(), connect.NewRequest(&identitypb.ExchangeNonHumanIdentityMachineCredentialRequest{MachineId: machine.MachineId, NonHumanIdentityId: second.Msg.NonHumanIdentity.Id}))
	require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
}

func TestMachineHTTPResourceVerificationRequiresDedicatedCredential(t *testing.T) {
	f := newNonHumanIdentityMachineFixture(t)
	_, machine, raw := registerTestMachine(t, f)
	input := &identitypb.IntrospectNonHumanIdentityMachineRequest{MachineId: machine.MachineId, Proof: machineControlProof(t, f, machine.MachineId, raw, identitypb.NonHumanIdentityMachineOperation_NON_HUMAN_IDENTITY_MACHINE_OPERATION_INSPECT_MACHINE)}
	for _, authorization := range []string{"", "Bearer " + f.token, "Basic " + base64.StdEncoding.EncodeToString([]byte("files-resource:wrong"))} {
		req := connect.NewRequest(input)
		req.Header().Set("Authorization", authorization)
		_, err := f.client.IntrospectNonHumanIdentityMachine(t.Context(), req)
		require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
	}
	req := connect.NewRequest(input)
	req.Header().Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("files-resource:"+testResourceSecret)))
	response, err := f.client.IntrospectNonHumanIdentityMachine(t.Context(), req)
	require.NoError(t, err)
	require.True(t, response.Msg.Active)
	require.Equal(t, f.owner, response.Msg.Machine.OwnerUserId)
	require.Equal(t, "no-store", response.Header().Get("Cache-Control"))
	req.Msg.Proof = &identitypb.NonHumanIdentityMachineProof{ChallengeId: "invalid"}
	response, err = f.client.IntrospectNonHumanIdentityMachine(t.Context(), req)
	require.NoError(t, err)
	require.False(t, response.Msg.Active)
	require.Nil(t, response.Msg.Machine)
	req.Msg.Proof = machineControlProof(t, f, machine.MachineId, raw, identitypb.NonHumanIdentityMachineOperation_NON_HUMAN_IDENTITY_MACHINE_OPERATION_INSPECT_MACHINE)
	revoke := connect.NewRequest(&identitypb.RevokeNonHumanIdentityMachineRequest{MachineId: machine.MachineId})
	revoke.Header().Set("Authorization", "Bearer "+f.token)
	_, err = f.client.RevokeNonHumanIdentityMachine(t.Context(), revoke)
	require.NoError(t, err)
	response, err = f.client.IntrospectNonHumanIdentityMachine(t.Context(), req)
	require.NoError(t, err)
	require.False(t, response.Msg.Active)
	require.Nil(t, response.Msg.Machine)
}
