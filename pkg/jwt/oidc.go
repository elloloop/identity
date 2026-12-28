package jwt

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/lestrrat-go/jwx/v2/jwa"
	jwtoken "github.com/lestrrat-go/jwx/v2/jwt"
)

// IDTokenPurpose is the purpose claim every OpenID Connect ID token carries.
// A relying party ignores it; VerifyAccessToken refuses any token that has
// one, so an ID token, which names a relying party rather than this service
// in aud, can never authenticate a request here or to a service that trusts
// identity's access tokens.
const IDTokenPurpose = "oidc_id_token" // #nosec G101 -- a claim value naming the token's purpose, not a credential.

// AccessTokenHash is the at_hash of accessToken for an RS256 ID token: the
// base64url left half of its SHA-256 (OIDC Core §3.1.3.6).
func AccessTokenHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2])
}

// IDTokenHint is what an id_token_hint says once its signature is verified.
type IDTokenHint struct {
	Subject   string
	Audience  string
	SessionID string
	// IssuedAtSec is the hint's iat, in epoch seconds.
	IssuedAtSec int64
}

// VerifyIDTokenHint verifies an ID token this service issued, as RP-Initiated
// Logout presents it: signed by a published key, an ID token of issuer, with
// one audience. Its expiry is not checked, since a relying party may log a
// human out after the token it holds has expired.
func VerifyIDTokenHint(token string, kp KeyProvider, issuer string) (*IDTokenHint, error) {
	tokenBytes := []byte(token)
	key, err := verificationKey(tokenBytes, kp, "JWT")
	if err != nil {
		return nil, err
	}
	tok, err := jwtoken.Parse(tokenBytes, jwtoken.WithKey(jwa.RS256, key), jwtoken.WithValidate(false))
	if err != nil {
		return nil, fmt.Errorf("verifying id_token_hint: %w", err)
	}
	purpose, _ := tok.Get("purpose")
	sid, _ := tok.Get("sid")
	sessionID, _ := sid.(string)
	if purpose != IDTokenPurpose || tok.Issuer() != issuer || len(tok.Audience()) != 1 || tok.Subject() == "" || sessionID == "" {
		return nil, errors.New("id_token_hint is not an ID token of this issuer")
	}
	return &IDTokenHint{Subject: tok.Subject(), Audience: tok.Audience()[0], SessionID: sessionID, IssuedAtSec: tok.IssuedAt().Unix()}, nil
}
