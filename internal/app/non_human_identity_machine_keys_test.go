package app

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/stretchr/testify/require"
)

func TestMachineHTTPKeysSeparateNonHumanIdentityAndOrchestratorAndRejectReplay(t *testing.T) {
	f := newNonHumanIdentityMachineFixture(t)
	input, machine, keys := registerTestMachine(t, f)
	enrollTestNonHumanIdentity(t, f, machine.MachineId, f.nonHumanIdentity, keys)
	exchange := &identitypb.CreateNonHumanIdentityMachineChallengeRequest{MachineId: machine.MachineId, NonHumanIdentityId: f.nonHumanIdentity, Operation: identitypb.NonHumanIdentityMachineOperation_NON_HUMAN_IDENTITY_MACHINE_OPERATION_EXCHANGE_IDENTITY}
	wrong := machineHTTPProof(t, f, exchange, keys.engine)
	_, err := f.client.ExchangeNonHumanIdentityMachineCredential(t.Context(), connect.NewRequest(&identitypb.ExchangeNonHumanIdentityMachineCredentialRequest{MachineId: machine.MachineId, NonHumanIdentityId: f.nonHumanIdentity, Proof: wrong}))
	require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
	proof := machineHTTPProof(t, f, exchange, keys.nonHumanIdentities[f.nonHumanIdentity])
	results := make(chan error, 8)
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			_, err := f.client.ExchangeNonHumanIdentityMachineCredential(t.Context(), connect.NewRequest(&identitypb.ExchangeNonHumanIdentityMachineCredentialRequest{MachineId: machine.MachineId, NonHumanIdentityId: f.nonHumanIdentity, Proof: proof}))
			results <- err
		})
	}
	group.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		} else {
			require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
		}
	}
	require.Equal(t, 1, successes)
	roster := &identitypb.CreateNonHumanIdentityMachineChallengeRequest{MachineId: machine.MachineId, Operation: identitypb.NonHumanIdentityMachineOperation_NON_HUMAN_IDENTITY_MACHINE_OPERATION_LIST_IDENTITIES}
	wrong = machineHTTPProof(t, f, roster, keys.nonHumanIdentities[f.nonHumanIdentity])
	_, err = f.client.ListNonHumanIdentityMachineIdentities(t.Context(), connect.NewRequest(&identitypb.ListNonHumanIdentityMachineIdentitiesRequest{MachineId: machine.MachineId, Proof: wrong}))
	require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
	proof = machineHTTPProof(t, f, roster, keys.engine)
	_, err = f.client.ListNonHumanIdentityMachineIdentities(t.Context(), connect.NewRequest(&identitypb.ListNonHumanIdentityMachineIdentitiesRequest{MachineId: machine.MachineId, Offset: 1, Proof: proof}))
	require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
	_, err = f.client.ListNonHumanIdentityMachineIdentities(t.Context(), connect.NewRequest(&identitypb.ListNonHumanIdentityMachineIdentitiesRequest{MachineId: machine.MachineId, Proof: proof}))
	require.NoError(t, err)
	input.MachineId = "other-desktop"
	register := connect.NewRequest(input)
	register.Header().Set("Authorization", "Bearer "+f.token)
	_, err = f.client.RegisterNonHumanIdentityMachine(t.Context(), register)
	require.NoError(t, err)
	proof = machineHTTPProof(t, f, roster, keys.engine)
	_, err = f.client.ListNonHumanIdentityMachineIdentities(t.Context(), connect.NewRequest(&identitypb.ListNonHumanIdentityMachineIdentitiesRequest{MachineId: input.MachineId, Proof: proof}))
	require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
}

func TestMachineHTTPFutureNonHumanIdentityEnrollsAfterHumanLogoutAndStoresOnlyPublicKeys(t *testing.T) {
	f := newNonHumanIdentityMachineFixture(t)
	_, machine, keys := registerTestMachine(t, f)
	human, err := jwt.VerifyAccessToken(f.token, f.signer, "", "", false)
	require.NoError(t, err)
	require.NoError(t, f.repo.RevokeSession(t.Context(), human.SID, time.Now().UnixMilli()))
	newNonHumanIdentity, err := f.repo.CreateUser(t.Context(), &service.User{Kind: service.UserKindNonHuman, Status: service.StatusActive, OwnerUserID: f.owner})
	require.NoError(t, err)
	issued := exchangeTestMachine(t, f, machine.MachineId, keys, newNonHumanIdentity)
	claims, err := jwt.VerifyDelegatedAccessToken(issued.AccessToken, f.signer, f.cfg.JWTIssuer, f.cfg.DefaultProjectID, testNonHumanIdentityResource)
	require.NoError(t, err)
	require.Equal(t, newNonHumanIdentity, claims.Sub)
	require.Equal(t, f.owner, claims.Actor.Sub)
	repo := f.repo.(service.NonHumanIdentityMachineRepository)
	stored, err := repo.GetNonHumanIdentityMachine(t.Context(), machine.MachineId)
	require.NoError(t, err)
	require.Equal(t, hex.EncodeToString(keys.engine.Public().(ed25519.PublicKey)), stored.PublicKey)
	grant, err := repo.GetNonHumanIdentityMachineDelegation(t.Context(), machine.MachineId, newNonHumanIdentity)
	require.NoError(t, err)
	require.Equal(t, hex.EncodeToString(keys.nonHumanIdentities[newNonHumanIdentity].Public().(ed25519.PublicKey)), grant.MachinePublicKey)
	for _, record := range []any{stored, grant} {
		data, err := json.Marshal(record)
		require.NoError(t, err)
		require.NotContains(t, string(data), hex.EncodeToString(keys.engine))
		require.NotContains(t, string(data), hex.EncodeToString(keys.nonHumanIdentities[newNonHumanIdentity]))
	}
}

func TestMachineHTTPNonHumanIdentityKeyRegistrationIsBoundAndCannotReplaceExistingKey(t *testing.T) {
	f := newNonHumanIdentityMachineFixture(t)
	_, machine, keys := registerTestMachine(t, f)
	enrollTestNonHumanIdentity(t, f, machine.MachineId, f.nonHumanIdentity, keys)
	public := hex.EncodeToString(keys.nonHumanIdentities[f.nonHumanIdentity].Public().(ed25519.PublicKey))
	request := &identitypb.CreateNonHumanIdentityMachineChallengeRequest{MachineId: machine.MachineId, NonHumanIdentityId: f.nonHumanIdentity, NonHumanIdentityPublicKey: public, Operation: identitypb.NonHumanIdentityMachineOperation_NON_HUMAN_IDENTITY_MACHINE_OPERATION_ENROLL_IDENTITY}
	proof := machineHTTPProof(t, f, request, keys.engine)
	input := &identitypb.RegisterNonHumanIdentityMachineIdentityKeyRequest{MachineId: machine.MachineId, NonHumanIdentityId: f.nonHumanIdentity, NonHumanIdentityPublicKey: public, Proof: proof}
	first, err := f.client.RegisterNonHumanIdentityMachineIdentityKey(t.Context(), connect.NewRequest(input))
	require.NoError(t, err)
	input.Proof = machineHTTPProof(t, f, request, keys.engine)
	repeated, err := f.client.RegisterNonHumanIdentityMachineIdentityKey(t.Context(), connect.NewRequest(input))
	require.NoError(t, err)
	require.Equal(t, first.Msg.DelegationId, repeated.Msg.DelegationId)
	replacement, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	input.Proof = machineHTTPProof(t, f, request, keys.engine)
	input.NonHumanIdentityPublicKey = hex.EncodeToString(replacement)
	_, err = f.client.RegisterNonHumanIdentityMachineIdentityKey(t.Context(), connect.NewRequest(input))
	require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
	request.NonHumanIdentityPublicKey = input.NonHumanIdentityPublicKey
	input.Proof = machineHTTPProof(t, f, request, keys.engine)
	_, err = f.client.RegisterNonHumanIdentityMachineIdentityKey(t.Context(), connect.NewRequest(input))
	require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
	exchangeTestMachine(t, f, machine.MachineId, keys, f.nonHumanIdentity)
}

func TestMachineHTTPBackgroundSweepDropsAbandonedChallengesAfterRevocation(t *testing.T) {
	f := newNonHumanIdentityMachineFixture(t)
	_, machine, keys := registerTestMachine(t, f)
	proof := machineControlProof(t, f, machine.MachineId, keys, identitypb.NonHumanIdentityMachineOperation_NON_HUMAN_IDENTITY_MACHINE_OPERATION_LIST_IDENTITIES)
	repo := f.repo.(service.NonHumanIdentityMachineRepository)
	challenge, err := repo.GetNonHumanIdentityMachineChallenge(t.Context(), proof.ChallengeId)
	require.NoError(t, err)
	require.NotNil(t, challenge)
	_, err = repo.MutateNonHumanIdentityMachine(t.Context(), machine.MachineId, service.NonHumanIdentityMachineMutation{Operation: service.NonHumanIdentityMachineRevoke, OwnerID: f.owner, AtMs: time.Now().UnixMilli()})
	require.NoError(t, err)
	require.NoError(t, sweepNonHumanIdentityOAuth(t.Context(), f.repo, nil, f.cfg.DefaultProjectID, challenge.ExpiresAtMs, 100))
	challenge, err = repo.GetNonHumanIdentityMachineChallenge(t.Context(), proof.ChallengeId)
	require.NoError(t, err)
	require.Nil(t, challenge)
}
