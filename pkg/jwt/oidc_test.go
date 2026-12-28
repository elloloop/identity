package jwt_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

const testIssuer = "https://id.example.test"

// idTokenClaims are what an ID token for a relying party says.
func idTokenClaims() map[string]any {
	now := time.Now().Unix()
	return map[string]any{
		"iss": testIssuer, "sub": "user-1", "aud": "oidc_client", "azp": "oidc_client",
		"iat": now, "exp": now + 300, "auth_time": now, "nonce": "n", "sid": "sid-1",
		"at_hash": jwt.AccessTokenHash("oidca_x"), "purpose": jwt.IDTokenPurpose,
		"email": "alice@example.test", "email_verified": true, "groups": []string{},
	}
}

// An ID token names a relying party in aud, never this service: the shared
// verifier every service-side check runs refuses it as an access token.
func TestIDToken_IsNeverAnAccessToken(t *testing.T) {
	signer := jwttest.NewSigner(t, "kid")
	claims := idTokenClaims()
	token, err := signer.SignClaims(context.Background(), claims)
	require.NoError(t, err)
	_, err = jwt.VerifyAccessToken(token, signer, "", "", false)
	require.Error(t, err)
	_, err = jwt.VerifyAccessToken(token, signer, "", "oidc_client", true)
	require.Error(t, err)

	hint, err := jwt.VerifyIDTokenHint(token, signer, testIssuer)
	require.NoError(t, err)
	require.Equal(t, jwt.IDTokenHint{Subject: "user-1", Audience: "oidc_client", SessionID: "sid-1", IssuedAtSec: claims["iat"].(int64)}, *hint)
}

// Every verifier this package offers refuses an ID token, whatever the
// caller passes it: the access-token verifier with and without an audience,
// the purpose-ticket verifier for any purpose, its own one included, the
// program-token verifier and the non-human identity assertion
// verifier.
func TestEveryVerifierRefusesAnIDToken(t *testing.T) {
	signer := jwttest.NewSigner(t, "kid")
	token, err := signer.SignClaims(context.Background(), idTokenClaims())
	require.NoError(t, err)

	for name, audience := range map[string]string{"no audience": "", "the client as audience": "oidc_client", "the service's audience": "https://api.example.test"} {
		for _, requireAudience := range []bool{false, true} {
			_, err = jwt.VerifyAccessToken(token, signer, "", audience, requireAudience)
			require.Error(t, err, "%s, requireAudience=%v", name, requireAudience)
		}
	}
	for _, purpose := range []string{jwt.IDTokenPurpose, "dob_completion", "passkey_enrolment"} {
		_, err = jwt.VerifyPurposeToken(token, signer, "", "", false, purpose)
		require.Error(t, err, purpose)
	}
	_, err = jwt.VerifyProgramToken(token, signer, testIssuer)
	require.Error(t, err)
	_, err = jwt.VerifyNonHumanIdentityAssertion(token, "non-human-identity-assertion+jwt", testIssuer, []byte("not a key"), "ES256")
	require.Error(t, err)
}

// OIDC Core §3.1.3.6: the left half of the SHA-256 of the access token,
// base64url. The vector is computed independently from the definition.
func TestAccessTokenHash(t *testing.T) {
	require.Equal(t, "77QmUPtjPfzWtF2AnpK9RQ", jwt.AccessTokenHash("jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y"))
}

func TestVerifyIDTokenHint_RefusesWhatIsNotThisIssuersIDToken(t *testing.T) {
	signer := jwttest.NewSigner(t, "kid")
	sign := func(claims map[string]any) string {
		token, err := signer.SignClaims(context.Background(), claims)
		require.NoError(t, err)
		return token
	}
	expired := idTokenClaims()
	expired["iat"], expired["exp"], expired["auth_time"] = 1000, 1300, 1000
	_, err := jwt.VerifyIDTokenHint(sign(expired), signer, testIssuer)
	require.NoError(t, err, "an expired hint still names its session")

	_, err = jwt.VerifyIDTokenHint(sign(idTokenClaims()), signer, "https://other.example.test")
	require.Error(t, err, "another issuer's")
	access, err := signer.SignAccessToken(context.Background(), jwt.Claims{Sub: "user-1", SID: "sid-1", Issuer: testIssuer}, time.Minute)
	require.NoError(t, err)
	_, err = jwt.VerifyIDTokenHint(access, signer, testIssuer)
	require.Error(t, err, "an access token is not an ID token")
	other := jwttest.NewSigner(t, "kid")
	_, err = jwt.VerifyIDTokenHint(sign(idTokenClaims()), other, testIssuer)
	require.Error(t, err, "signed by a key this service does not publish")
}
