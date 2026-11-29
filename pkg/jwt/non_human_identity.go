package jwt

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v2/jws"
)

// NonHumanIdentityAccessClaims is the at+jwt access token an agent account
// receives for one enrollment on one device. Its identity fields come from
// the registered non-human identity key, so a verifier can trust that identity
// issued them as it trusts sub; enrollment_id, device_id and reference are
// what the key's registrar said they were. act.sub is the person whose
// approval the key was registered with.
type NonHumanIdentityAccessClaims struct {
	Sub          string         `json:"sub"`
	Kind         string         `json:"kind"`
	Actor        DelegatedActor `json:"act"`
	Issuer       string         `json:"iss"`
	Project      string         `json:"project"`
	Audience     []string       `json:"aud"`
	EnrollmentID string         `json:"enrollment_id"`
	DeviceID     string         `json:"device_id"`
	Reference    string         `json:"reference"`
	IssuedAt     int64          `json:"iat"`
	ExpiresAt    int64          `json:"exp"`
	JWTID        string         `json:"jti"`
}

// NonHumanIdentitySigner signs non-human identity tokens under the at+jwt
// profile.
type NonHumanIdentitySigner interface {
	Signer
	SignNonHumanIdentityAccessToken(context.Context, NonHumanIdentityAccessClaims) (string, error)
}

func (c NonHumanIdentityAccessClaims) Validate() error {
	if c.Sub == "" || c.Kind != "agent" || c.Actor.Sub == "" || c.Actor.Sub == c.Sub || c.Issuer == "" || c.Project == "" || len(c.Audience) != 1 || c.Audience[0] == "" || c.EnrollmentID == "" || c.DeviceID == "" || c.Reference == "" || c.JWTID == "" || c.IssuedAt <= 0 || c.ExpiresAt <= c.IssuedAt {
		return errors.New("invalid non-human identity token claims")
	}
	return nil
}

func (c NonHumanIdentityAccessClaims) ClaimsMap() (map[string]any, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return map[string]any{"sub": c.Sub, "kind": c.Kind, "act": c.Actor, "iss": c.Issuer, "project": c.Project, "aud": c.Audience, "enrollment_id": c.EnrollmentID, "device_id": c.DeviceID, "reference": c.Reference, "iat": c.IssuedAt, "exp": c.ExpiresAt, "jti": c.JWTID}, nil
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
