package service

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMachineSignedChallengeBoundaries(t *testing.T) {
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	request := NonHumanIdentityMachineChallengeRequest{MachineID: "workstation", Operation: NonHumanIdentityMachineRoster, Offset: 20}
	binding, err := request.binding()
	require.NoError(t, err)
	challenge := &NonHumanIdentityMachineChallenge{ID: "nonce", MachineID: request.MachineID, Operation: request.Operation, Binding: binding, PublicKey: hex.EncodeToString(pub), Message: `{"domain":"identity.non-human-identity-machine.v1","issuer":"https://identity.example.test","project":"project","nonce":"random"}`, CreatedAtMs: 1000, ExpiresAtMs: 61000}
	proof := NonHumanIdentityMachineProof{ChallengeID: challenge.ID, Signature: ed25519.Sign(private, []byte(challenge.Message))}
	require.True(t, verifyMachineSignature(challenge, proof, binding, 1000))
	require.False(t, verifyMachineSignature(challenge, proof, binding, 999))
	require.False(t, verifyMachineSignature(challenge, proof, binding, 61000))
	require.False(t, verifyMachineSignature(challenge, proof, "another request", 1000))
	proof.ChallengeID = "another nonce"
	require.False(t, verifyMachineSignature(challenge, proof, binding, 1000))
	proof.ChallengeID = challenge.ID
	proof.Signature[0] ^= 1
	require.False(t, verifyMachineSignature(challenge, proof, binding, 1000))
	proof.Signature = ed25519.Sign(private, []byte(challenge.Message))
	challenge.Message += " "
	require.False(t, verifyMachineSignature(challenge, proof, binding, 1000))
}

func TestMachineChallengeRequestSeparatesEngineAndNonHumanIdentityOperations(t *testing.T) {
	key := hex.EncodeToString(make([]byte, ed25519.PublicKeySize))
	valid := []NonHumanIdentityMachineChallengeRequest{
		{MachineID: "machine", Operation: NonHumanIdentityMachineEnroll, NonHumanIdentityID: "agent", PublicKey: key},
		{MachineID: "machine", Operation: NonHumanIdentityMachineExchange, NonHumanIdentityID: "agent"},
		{MachineID: "machine", Operation: NonHumanIdentityMachineRoster},
		{MachineID: "machine", Operation: NonHumanIdentityMachineInspect},
	}
	for _, request := range valid {
		_, err := request.binding()
		require.NoError(t, err)
	}
	invalid := []NonHumanIdentityMachineChallengeRequest{
		{MachineID: "machine", Operation: "unknown"},
		{MachineID: "machine", Operation: NonHumanIdentityMachineEnroll, NonHumanIdentityID: "agent"},
		{MachineID: "machine", Operation: NonHumanIdentityMachineExchange, NonHumanIdentityID: "agent", PublicKey: key},
		{MachineID: "machine", Operation: NonHumanIdentityMachineRoster, NonHumanIdentityID: "agent"},
		{MachineID: "machine", Operation: NonHumanIdentityMachineRoster, Offset: -1},
		{MachineID: "machine", Operation: NonHumanIdentityMachineInspect, Offset: 1},
	}
	for _, request := range invalid {
		_, err := request.binding()
		require.ErrorIs(t, err, ErrInvalidArgument)
	}
	require.False(t, validMachinePublicKey("not a key"))
	require.False(t, validMachinePublicKey(key+"00"))
}
