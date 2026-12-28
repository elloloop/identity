package identityserver

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

func TestReauthenticationNativeGRPCBoundProof(t *testing.T) {
	client, deps, family := nativeChildFixture(t)
	user := family.GuardianUserId
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	public, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: key.X.FillBytes(make([]byte, 32)), -3: key.Y.FillBytes(make([]byte, 32))})
	require.NoError(t, err)
	b64 := base64.RawURLEncoding.EncodeToString
	credentialID := b64([]byte("native-passkey-fixture"))
	db, kept := databaseOf(t, deps.Repo, nativeChildProject)
	made, err := store.NewPasskeys(db).Insert(kept, store.Passkey{
		ID: "native-passkey", ProjectID: nativeChildProject, CredentialID: credentialID, UserID: user,
		PublicKey: base64.StdEncoding.EncodeToString(public), CreatedAtMs: time.Now().UnixMilli(), Eligible: true,
	})
	require.NoError(t, err)
	require.True(t, made)
	token := sessionOf(t, deps, nativeChildProject, user, identity.UserKindHuman)
	ctx := signedIn(token, "x-project-key", "pk_native")
	begin, err := client.BeginReauthentication(ctx, &identitypb.BeginReauthenticationRequest{Action: "account.pin.set", ResourceId: user})
	require.NoError(t, err)
	require.Contains(t, begin.OptionsJson, `"userVerification":"required"`)
	var options struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	require.NoError(t, json.Unmarshal([]byte(begin.OptionsJson), &options))
	require.NotEmpty(t, options.PublicKey.Challenge)
	clientData, err := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": options.PublicKey.Challenge, "origin": "http://localhost:9002"})
	require.NoError(t, err)
	rpHash := sha256.Sum256([]byte("localhost"))
	authData := append(append([]byte{}, rpHash[:]...), 0x05, 0, 0, 0, 0)
	clientHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(append([]byte{}, authData...), clientHash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	require.NoError(t, err)
	assertion, err := json.Marshal(map[string]any{"id": credentialID, "rawId": credentialID, "type": "public-key", "response": map[string]any{
		"authenticatorData": b64(authData), "clientDataJSON": b64(clientData), "signature": b64(signature), "userHandle": b64([]byte(user)),
	}})
	require.NoError(t, err)
	request := &identitypb.VerifyReauthenticationRequest{Action: "account.pin.set", ResourceId: user, ChallengeId: begin.ChallengeId, CredentialJson: string(assertion)}
	_, err = client.VerifyReauthentication(signedIn(token, "x-project-key", "pk_other"), request)
	require.Equal(t, codes.PermissionDenied, status.Code(err), "beside another project's key: %v", err)
	verified, err := client.VerifyReauthentication(ctx, request)
	require.NoError(t, err)
	require.Equal(t, user, verified.UserId)
	_, err = client.VerifyReauthentication(ctx, request)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
}

func TestReauthenticationNativeGRPCRequiresProject(t *testing.T) {
	client, deps, family := nativeChildFixture(t)
	token := sessionOf(t, deps, nativeChildProject, family.GuardianUserId, identity.UserKindHuman)
	request := &identitypb.BeginReauthenticationRequest{Action: "account.pin.set", ResourceId: family.GuardianUserId}
	for key, want := range map[string]codes.Code{"pk_missing": codes.Unauthenticated, "pk_empty": codes.NotFound} {
		_, err := client.BeginReauthentication(signedIn(token, "x-project-key", key), request)
		require.Equal(t, want, status.Code(err), key)
	}
	// Without a key the call is of the server's own project, where the account has no passkey to approve with.
	_, err := client.BeginReauthentication(signedIn(token), request)
	require.Equal(t, codes.FailedPrecondition, status.Code(err), "%v", err)
}

func TestPasskeyEligibilityNativeGRPCDoesNotTrustUnvouchedClaims(t *testing.T) {
	client, deps, family := nativeChildFixture(t)
	// The session is two hours old, whatever the client says of when and how its owner signed in.
	ctx := signedIn(sessionOf(t, deps, nativeChildProject, family.GuardianUserId, identity.UserKindHuman), "x-project-key", "pk_native",
		"x-authenticated-auth-time", strconv.FormatInt(time.Now().Unix(), 10), "x-authenticated-amr", "credential_enrollment")
	_, err := client.BeginPasskeyEligibilityVerification(ctx, &identitypb.BeginPasskeyEligibilityVerificationRequest{CredentialId: "target"})
	require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	_, err = client.CompletePasskeyEligibilityVerification(ctx, &identitypb.CompletePasskeyEligibilityVerificationRequest{CredentialId: "target", ChallengeId: "id", CredentialJson: "{}"})
	require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
}
