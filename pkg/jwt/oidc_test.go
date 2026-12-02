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

func idTokenClaims() jwt.IDTokenClaims {
	now := time.Now().Unix()
	return jwt.IDTokenClaims{
		OIDCUserClaims: jwt.OIDCUserClaims{
			Subject:          "user-1",
			OIDCEmailClaims:  &jwt.OIDCEmailClaims{Email: "alice@example.test", EmailVerified: true},
			OIDCGroupsClaims: &jwt.OIDCGroupsClaims{Groups: []string{}},
		},
		Issuer: testIssuer, Audience: "oidc_client", AuthorizedParty: "oidc_client",
		IssuedAt: now, ExpiresAt: now + 300, AuthTime: now, Nonce: "n",
		AccessTokenHash: jwt.AccessTokenHash("oidca_x"), SessionID: "sid-1", Purpose: jwt.IDTokenPurpose,
	}
}

// An ID token names a relying party in aud, never this service: the shared
// verifier every service-side check runs refuses it as an access token.
func TestIDToken_IsNeverAnAccessToken(t *testing.T) {
	signer := jwttest.NewSigner(t, "kid")
	issued := idTokenClaims()
	claims, err := issued.ClaimsMap()
	require.NoError(t, err)
	token, err := signer.SignClaims(context.Background(), claims)
	require.NoError(t, err)
	_, err = jwt.VerifyAccessToken(token, signer, "", "", false)
	require.Error(t, err)
	_, err = jwt.VerifyAccessToken(token, signer, "", "oidc_client", true)
	require.Error(t, err)

	hint, err := jwt.VerifyIDTokenHint(token, signer, testIssuer)
	require.NoError(t, err)
	require.Equal(t, jwt.IDTokenHint{Subject: "user-1", Audience: "oidc_client", SessionID: "sid-1", IssuedAtSec: issued.IssuedAt}, *hint)
}

// Every verifier this package offers refuses an ID token, whatever the
// caller passes it: the access-token verifier with and without an audience,
// the purpose-ticket verifier for any purpose, its own one included, the
// delegated access-token verifier and the non-human identity assertion
// verifier.
func TestEveryVerifierRefusesAnIDToken(t *testing.T) {
	signer := jwttest.NewSigner(t, "kid")
	claims, err := idTokenClaims().ClaimsMap()
	require.NoError(t, err)
	token, err := signer.SignClaims(context.Background(), claims)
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
	_, err = jwt.VerifyDelegatedAccessToken(token, signer, testIssuer, "acme", "oidc_client")
	require.Error(t, err)
	_, err = jwt.VerifyNonHumanIdentityAssertion(token, "non-human-identity-assertion+jwt", testIssuer, []byte("not a key"), "ES256")
	require.Error(t, err)
}

func TestIDTokenClaims_MapIsTheJSONFormWithIntegralNumbers(t *testing.T) {
	claims, err := idTokenClaims().ClaimsMap()
	require.NoError(t, err)
	require.IsType(t, int64(0), claims["exp"])
	require.IsType(t, int64(0), claims["auth_time"])
	require.Equal(t, []any{}, claims["groups"])
	require.Equal(t, "alice@example.test", claims["email"])
	require.NotContains(t, claims, "name", "a scope not granted adds nothing")
	require.NotContains(t, claims, "role")
}

func TestIDTokenClaims_RefusesIncompleteClaims(t *testing.T) {
	for name, mutate := range map[string]func(*jwt.IDTokenClaims){
		"no subject":          func(c *jwt.IDTokenClaims) { c.Subject = "" },
		"no audience":         func(c *jwt.IDTokenClaims) { c.Audience = "" },
		"azp not the client":  func(c *jwt.IDTokenClaims) { c.AuthorizedParty = "other" },
		"no auth_time":        func(c *jwt.IDTokenClaims) { c.AuthTime = 0 },
		"no at_hash":          func(c *jwt.IDTokenClaims) { c.AccessTokenHash = "" },
		"no sid":              func(c *jwt.IDTokenClaims) { c.SessionID = "" },
		"expiry before issue": func(c *jwt.IDTokenClaims) { c.ExpiresAt = c.IssuedAt },
		"another purpose":     func(c *jwt.IDTokenClaims) { c.Purpose = "" },
		"nil groups list":     func(c *jwt.IDTokenClaims) { c.Groups = nil },
	} {
		claims := idTokenClaims()
		mutate(&claims)
		_, err := claims.ClaimsMap()
		require.Error(t, err, name)
	}
}

// OIDC Core §3.1.3.6: the left half of the SHA-256 of the access token,
// base64url. The vector is computed independently from the definition.
func TestAccessTokenHash(t *testing.T) {
	require.Equal(t, "77QmUPtjPfzWtF2AnpK9RQ", jwt.AccessTokenHash("jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y"))
}

func TestVerifyIDTokenHint_RefusesWhatIsNotThisIssuersIDToken(t *testing.T) {
	signer := jwttest.NewSigner(t, "kid")
	sign := func(c jwt.IDTokenClaims) string {
		m, err := c.ClaimsMap()
		require.NoError(t, err)
		token, err := signer.SignClaims(context.Background(), m)
		require.NoError(t, err)
		return token
	}
	expired := idTokenClaims()
	expired.IssuedAt, expired.ExpiresAt, expired.AuthTime = 1000, 1300, 1000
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
