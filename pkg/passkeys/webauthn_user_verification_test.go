package passkeys

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	flagUserPresent  byte = 0x01
	flagUserVerified byte = 0x04

	testAssertionChallenge = "dGVzdC1jaGFsbGVuZ2UtYWFhYWFhYWFhYWFhYWFhYQ"
	testAssertionUserID    = "user-uv"
	testAssertionSignCount = 1
)

// coseES256PublicKey encodes an ES256 public key as the COSE_Key a
// credential record stores (RFC 9053: kty EC2, alg -7, crv P-256).
func coseES256PublicKey(t *testing.T, pub *ecdsa.PublicKey) []byte {
	t.Helper()
	uncompressed, err := pub.Bytes()
	require.NoError(t, err)
	// SEC 1 uncompressed point: 0x04 || X || Y, each coordinate 32 bytes.
	x, y := uncompressed[1:33], uncompressed[33:]
	key := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}
	key = append(key, x...)
	key = append(key, 0x22, 0x58, 0x20)
	return append(key, y...)
}

// signedAssertion builds an assertion for the localhost relying party whose
// authenticator data carries exactly the given flags, signed by a fresh key.
// It returns the credential JSON, the stored credential ID and the stored
// base64 public key.
func signedAssertion(t *testing.T, flags byte) (credentialJSON, storedCredID, storedPubKey string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	rpIDHash := sha256.Sum256([]byte("localhost"))
	authData := append(rpIDHash[:], flags, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(authData[33:], testAssertionSignCount)

	clientData, err := json.Marshal(map[string]any{
		"type":        "webauthn.get",
		"challenge":   testAssertionChallenge,
		"origin":      "http://localhost:9002",
		"crossOrigin": false,
	})
	require.NoError(t, err)
	clientHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(append([]byte{}, authData...), clientHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	require.NoError(t, err)

	credID := []byte("credential-id-0123456789abcdef")
	credentialJSON = buildAssertionCredentialJSON(t, authData, clientData, sig, credID, []byte(testAssertionUserID))
	return credentialJSON,
		base64.RawURLEncoding.EncodeToString(credID),
		base64.StdEncoding.EncodeToString(coseES256PublicKey(t, &priv.PublicKey))
}

// The reported UV flag must describe this ceremony. The library latches the
// stored credential's UserVerified flag instead, so a credential that was
// never recorded as verified must still report a verified assertion.
func TestCompleteAuthenticationWithUserVerification_ReportsCeremonyFlag(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		flags        byte
		wantVerified bool
	}{
		{"user present only", flagUserPresent, false},
		{"user present and verified", flagUserPresent | flagUserVerified, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			svc := newTestService(t)
			credJSON, credID, pubKey := signedAssertion(t, tc.flags)

			count, verified, err := svc.CompleteAuthenticationWithUserVerification(
				credJSON, testAssertionChallenge, pubKey, 0, credID, testAssertionUserID, false, false)
			require.NoError(t, err)
			require.Equal(t, uint32(testAssertionSignCount), count)
			require.Equal(t, tc.wantVerified, verified)
		})
	}
}
