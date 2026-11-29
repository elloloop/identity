package jwt

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v2/jws"
)

// NonHumanIdentityAccessTokenType is the typ of the access token an agent
// receives through a non-human identity key. It is the token's own (RFC 8725
// section 3.11), so a verifier of another kind of token refuses it by its
// header, whatever its claims.
const NonHumanIdentityAccessTokenType = "non-human-identity-at+jwt"

// NonHumanIdentityKeyClaim is what the provisioning service said of the key
// when it registered it: the one claim that holds values identity repeats and
// has verified none of. A key with no labels carries an empty set.
type NonHumanIdentityKeyClaim struct {
	ExternalID string            `json:"external_id"`
	Labels     map[string]string `json:"labels"`
}

// NonHumanIdentityAccessClaims is the access token an agent account receives
// through one registered non-human identity key. Everything in it is read
// from the key, never from the request that asked for it. sub and act.sub
// are identity's own: the agent, and the person whose approval the key was
// registered with. Key is the provisioning service's.
type NonHumanIdentityAccessClaims struct {
	Sub       string                   `json:"sub"`
	Kind      string                   `json:"kind"`
	Actor     DelegatedActor           `json:"act"`
	Issuer    string                   `json:"iss"`
	Project   string                   `json:"project"`
	Audience  []string                 `json:"aud"`
	Key       NonHumanIdentityKeyClaim `json:"non_human_identity_key"`
	IssuedAt  int64                    `json:"iat"`
	ExpiresAt int64                    `json:"exp"`
	JWTID     string                   `json:"jti"`
}

// NonHumanIdentitySigner signs non-human identity tokens under their own
// type.
type NonHumanIdentitySigner interface {
	Signer
	SignNonHumanIdentityAccessToken(context.Context, NonHumanIdentityAccessClaims) (string, error)
}

func (c NonHumanIdentityAccessClaims) Validate() error {
	if c.Sub == "" || c.Kind != "agent" || c.Actor.Sub == "" || c.Actor.Sub == c.Sub || c.Issuer == "" || c.Project == "" || len(c.Audience) != 1 || c.Audience[0] == "" || c.Key.ExternalID == "" || c.Key.Labels == nil || c.JWTID == "" || c.IssuedAt <= 0 || c.ExpiresAt <= c.IssuedAt {
		return errors.New("invalid non-human identity token claims")
	}
	return nil
}

func (c NonHumanIdentityAccessClaims) ClaimsMap() (map[string]any, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return map[string]any{"sub": c.Sub, "kind": c.Kind, "act": c.Actor, "iss": c.Issuer, "project": c.Project, "aud": c.Audience, "non_human_identity_key": c.Key, "iat": c.IssuedAt, "exp": c.ExpiresAt, "jti": c.JWTID}, nil
}

// VerifyNonHumanIdentityAccessToken verifies a non-human identity token: its
// signature against the issuer's keys, its type, its expiry, and that it was
// issued by issuer, for project and for audience, to an agent a person stands
// behind. All of that is needed: a check of the type, issuer, project and
// audience alone accepts a forged token.
//
// It does not tell whether the key was revoked since the token was issued;
// the token's short lifetime bounds that.
func VerifyNonHumanIdentityAccessToken(token string, kp KeyProvider, issuer, project, audience string) (*NonHumanIdentityAccessClaims, error) {
	if len(token) > maxDelegatedAccessTokenBytes || strings.Count(token, ".") != 2 || strings.ContainsAny(token, " \t\r\n") {
		return nil, errors.New("non-human identity access requires a bounded compact JWT")
	}
	if issuer == "" || project == "" || audience == "" {
		return nil, errors.New("non-human identity token verification requires issuer, project and audience")
	}
	profile, err := verifyTokenProfile(token, kp, "", audience, true, NonHumanIdentityAccessTokenType)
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
