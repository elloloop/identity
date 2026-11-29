package app

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"testing"
	"time"

	"connectrpc.com/connect"
	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/stretchr/testify/require"
)

type machineTestKeys struct {
	engine ed25519.PrivateKey
	nonHumanIdentities map[string]ed25519.PrivateKey
}

func registerTestMachine(t *testing.T, f *nonHumanIdentityOAuthHTTPFixture) (*identitypb.RegisterNonHumanIdentityMachineRequest, *identitypb.NonHumanIdentityMachine, *machineTestKeys) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	input := &identitypb.RegisterNonHumanIdentityMachineRequest{MachineId: "test-desktop", ClientId: f.clientID, Resource: testNonHumanIdentityResource, Scopes: []string{"files:read"}, DisplayName: "Example desktop", EnginePublicKey: hex.EncodeToString(public)}
	req := connect.NewRequest(input)
	req.Header().Set("Authorization", "Bearer "+f.token)
	result, err := f.client.RegisterNonHumanIdentityMachine(t.Context(), req)
	require.NoError(t, err)
	require.Equal(t, "no-store", result.Header().Get("Cache-Control"))
	require.True(t, result.Msg.Machine.Selection.AllNonHumanIdentities)
	return input, result.Msg.Machine, &machineTestKeys{engine: private, nonHumanIdentities: make(map[string]ed25519.PrivateKey)}
}

func machineHTTPProof(t *testing.T, f *nonHumanIdentityOAuthHTTPFixture, request *identitypb.CreateNonHumanIdentityMachineChallengeRequest, key ed25519.PrivateKey) *identitypb.NonHumanIdentityMachineProof {
	t.Helper()
	response, err := f.client.CreateNonHumanIdentityMachineChallenge(t.Context(), connect.NewRequest(request))
	require.NoError(t, err)
	require.Equal(t, "no-store", response.Header().Get("Cache-Control"))
	require.Greater(t, response.Msg.ExpiresAtMs, time.Now().UnixMilli())
	require.Contains(t, string(response.Msg.Message), f.cfg.JWTIssuer)
	require.Contains(t, string(response.Msg.Message), f.cfg.DefaultProjectID)
	return &identitypb.NonHumanIdentityMachineProof{ChallengeId: response.Msg.ChallengeId, Signature: ed25519.Sign(key, response.Msg.Message)}
}

func machineControlProof(t *testing.T, f *nonHumanIdentityOAuthHTTPFixture, id string, keys *machineTestKeys, operation identitypb.NonHumanIdentityMachineOperation) *identitypb.NonHumanIdentityMachineProof {
	t.Helper()
	return machineHTTPProof(t, f, &identitypb.CreateNonHumanIdentityMachineChallengeRequest{MachineId: id, Operation: operation}, keys.engine)
}

func enrollTestNonHumanIdentity(t *testing.T, f *nonHumanIdentityOAuthHTTPFixture, id, nonHumanIdentity string, keys *machineTestKeys) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	key := hex.EncodeToString(public)
	proof := machineHTTPProof(t, f, &identitypb.CreateNonHumanIdentityMachineChallengeRequest{MachineId: id, NonHumanIdentityId: nonHumanIdentity, NonHumanIdentityPublicKey: key, Operation: identitypb.NonHumanIdentityMachineOperation_NON_HUMAN_IDENTITY_MACHINE_OPERATION_ENROLL_IDENTITY}, keys.engine)
	response, err := f.client.RegisterNonHumanIdentityMachineIdentityKey(t.Context(), connect.NewRequest(&identitypb.RegisterNonHumanIdentityMachineIdentityKeyRequest{MachineId: id, NonHumanIdentityId: nonHumanIdentity, NonHumanIdentityPublicKey: key, Proof: proof}))
	require.NoError(t, err)
	require.NotEmpty(t, response.Msg.DelegationId)
	keys.nonHumanIdentities[nonHumanIdentity] = private
}

func exchangeTestMachine(t *testing.T, f *nonHumanIdentityOAuthHTTPFixture, id string, keys *machineTestKeys, nonHumanIdentity string) *identitypb.ExchangeNonHumanIdentityMachineCredentialResponse {
	t.Helper()
	if keys.nonHumanIdentities[nonHumanIdentity] == nil {
		enrollTestNonHumanIdentity(t, f, id, nonHumanIdentity, keys)
	}
	proof := machineHTTPProof(t, f, &identitypb.CreateNonHumanIdentityMachineChallengeRequest{MachineId: id, NonHumanIdentityId: nonHumanIdentity, Operation: identitypb.NonHumanIdentityMachineOperation_NON_HUMAN_IDENTITY_MACHINE_OPERATION_EXCHANGE_IDENTITY}, keys.nonHumanIdentities[nonHumanIdentity])
	result, err := f.client.ExchangeNonHumanIdentityMachineCredential(t.Context(), connect.NewRequest(&identitypb.ExchangeNonHumanIdentityMachineCredentialRequest{MachineId: id, NonHumanIdentityId: nonHumanIdentity, Proof: proof}))
	require.NoError(t, err)
	require.Equal(t, "no-store", result.Header().Get("Cache-Control"))
	require.Equal(t, "Bearer", result.Msg.TokenType)
	require.EqualValues(t, f.cfg.NonHumanIdentityOAuthAccessSeconds, result.Msg.ExpiresIn)
	return result.Msg
}
