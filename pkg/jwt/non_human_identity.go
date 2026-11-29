package jwt

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v2/jws"
)

// NonHumanIdentityAccessClaims is the at+jwt access token a non-human identity
// receives through one registered non-human identity key. Everything in it is
// read from the key, never from the request that asked for it. sub and act.sub
// are identity's own: the non-human identity, and the person whose approval
// the key was registered with. external_id and labels are what the
// provisioning service said of the key when it registered it; identity repeats
// them and has verified neither. A key with no labels carries an empty set.
type NonHumanIdentityAccessClaims struct {
	Sub        string            `json:"sub"`
	Kind       string            `json:"kind"`
	Actor      DelegatedActor    `json:"act"`
	Issuer     string            `json:"iss"`
	Project    string            `json:"project"`
	Audience   []string          `json:"aud"`
	ExternalID string            `json:"external_id"`
	Labels     map[string]string `json:"labels"`
	IssuedAt   int64             `json:"iat"`
	ExpiresAt  int64             `json:"exp"`
	JWTID      string            `json:"jti"`
}

// NonHumanIdentitySigner signs non-human identity tokens under the at+jwt
// profile.
type NonHumanIdentitySigner interface {
	Signer
	SignNonHumanIdentityAccessToken(context.Context, NonHumanIdentityAccessClaims) (string, error)
}

func (c NonHumanIdentityAccessClaims) Validate() error {
	if c.Sub == "" || c.Kind != "non_human" || c.Actor.Sub == "" || c.Actor.Sub == c.Sub || c.Issuer == "" || c.Project == "" || len(c.Audience) != 1 || c.Audience[0] == "" || c.ExternalID == "" || c.Labels == nil || c.JWTID == "" || c.IssuedAt <= 0 || c.ExpiresAt <= c.IssuedAt {
		return errors.New("invalid non-human identity token claims")
	}
	return nil
}

func (c NonHumanIdentityAccessClaims) ClaimsMap() (map[string]any, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return map[string]any{"sub": c.Sub, "kind": c.Kind, "act": c.Actor, "iss": c.Issuer, "project": c.Project, "aud": c.Audience, "external_id": c.ExternalID, "labels": c.Labels, "iat": c.IssuedAt, "exp": c.ExpiresAt, "jti": c.JWTID}, nil
}

// VerifyNonHumanIdentityAccessToken verifies a non-human identity token's
// signature, profile and bindings. It does not tell whether the key was
// revoked since the token was issued; the token's short lifetime bounds that.
func VerifyNonHumanIdentityAccessToken(token string, kp KeyProvider, issuer, project, audience string) (*NonHumanIdentityAccessClaims, error) {
	if len(token) > maxDelegatedAccessTokenBytes || strings.Count(token, ".") != 2 || strings.ContainsAny(token, " \t\r\n") {
		return nil, errors.New("non-human identity access requires a bounded compact JWT")
	}
	if issuer == "" || project == "" || audience == "" {
		return nil, errors.New("non-human identity token verification requires issuer, project and audience")
	}
	profile, err := verifyTokenProfile(token, kp, "", audience, true, DelegatedAccessTokenType)
	if err != nil {
		return nil, err
	}
	if profile.Purpose != "" {
		return nil, errors.New("purpose token is not non-human identity access")
	}
	msg, err := jws.Parse([]byte(token))
	if err != nil {
		return nil, err
	}
	var claims NonHumanIdentityAccessClaims
	if err = json.Unmarshal(msg.Payload(), &claims); err != nil {
		return nil, err
	}
	if err = claims.Validate(); err != nil {
		return nil, err
	}
	if claims.Issuer != issuer || claims.Project != project || claims.Audience[0] != audience || claims.IssuedAt > time.Now().Unix() {
		return nil, errors.New("non-human identity token binding mismatch")
	}
	return &claims, nil
}
