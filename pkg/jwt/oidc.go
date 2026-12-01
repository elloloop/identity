package jwt

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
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

type (
	// OIDCProfileClaims are the profile scope's claims.
	OIDCProfileClaims struct {
		Name              string `json:"name"`
		PreferredUsername string `json:"preferred_username,omitempty"`
		Picture           string `json:"picture,omitempty"`
		UpdatedAt         int64  `json:"updated_at,omitempty"`
	}
	// OIDCEmailClaims are the email scope's claims.
	OIDCEmailClaims struct {
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
	}
	// OIDCGroupsClaims are the groups scope's claim: the names of the project
	// groups the human belongs to, sorted, and [] when there are none.
	OIDCGroupsClaims struct {
		Groups []string `json:"groups"`
	}
	// OIDCTenantClaim is one tenant the human is an active member of.
	OIDCTenantClaim struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Role string `json:"role"`
	}
	// OIDCRolesClaims are the roles scope's claims: the human's role in the
	// project and in each tenant they are an active member of ([] when
	// none).
	OIDCRolesClaims struct {
		Role    string            `json:"role"`
		Tenants []OIDCTenantClaim `json:"tenants"`
	}
	// OIDCUserClaims are what userinfo answers and an ID token carries about
	// the human: the subject, and each granted scope's claims. A scope that
	// was not granted is nil and contributes nothing.
	OIDCUserClaims struct {
		Subject string `json:"sub"`
		*OIDCProfileClaims
		*OIDCEmailClaims
		*OIDCGroupsClaims
		*OIDCRolesClaims
	}
	// IDTokenClaims are an OpenID Connect ID token's claims (OIDC Core §2).
	IDTokenClaims struct {
		OIDCUserClaims
		Issuer          string `json:"iss"`
		Audience        string `json:"aud"`
		AuthorizedParty string `json:"azp"`
		IssuedAt        int64  `json:"iat"`
		ExpiresAt       int64  `json:"exp"`
		AuthTime        int64  `json:"auth_time"`
		Nonce           string `json:"nonce,omitempty"`
		AccessTokenHash string `json:"at_hash"`
		SessionID       string `json:"sid"`
		Purpose         string `json:"purpose"`
	}
)

// Validate refuses claims an ID token must not be signed with.
func (c IDTokenClaims) Validate() error {
	if c.Subject == "" || c.Issuer == "" || c.Audience == "" || c.AuthorizedParty != c.Audience || c.IssuedAt <= 0 ||
		c.ExpiresAt <= c.IssuedAt || c.AuthTime <= 0 || c.AccessTokenHash == "" || c.SessionID == "" || c.Purpose != IDTokenPurpose {
		return errors.New("invalid ID token claims")
	}
	if c.OIDCGroupsClaims != nil && c.Groups == nil || c.OIDCRolesClaims != nil && c.Tenants == nil {
		return errors.New("invalid ID token claims: a granted list claim must be a list")
	}
	return nil
}

// ClaimsMap is the claim map Signer.SignClaims signs: the JSON form of the
// claims, numbers kept integral.
func (c IDTokenClaims) ClaimsMap() (map[string]any, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var out map[string]any
	if err := decoder.Decode(&out); err != nil {
		return nil, err
	}
	for key, value := range out {
		if n, ok := value.(json.Number); ok {
			i, err := n.Int64()
			if err != nil {
				return nil, fmt.Errorf("claim %s: %w", key, err)
			}
			out[key] = i
		}
	}
	return out, nil
}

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
