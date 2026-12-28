package jwt

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jws"
)

// ProgramTokenType is the typ of an access token that a program acts for a person with (RFC 9068). A session's token has
// another one, so neither is ever taken for the other.
const ProgramTokenType = "at+jwt"

const maxProgramTokenBytes = 32768

// ProgramClaims are the claims of a program's access token.
//
// Sub is whom the program acts as: the person, or a non-human identity of theirs, whose Owner is the person then. Act
// names the program. Audience is the one service that the token is for. Tenant is the company it acts in, and is empty in
// the person's own space.
type ProgramClaims struct {
	Issuer       string            `json:"iss"`
	Sub          string            `json:"sub"`
	Audience     string            `json:"aud"`
	ClientID     string            `json:"client_id"`
	Act          map[string]string `json:"act"`
	Grant        string            `json:"grant"`
	Scope        string            `json:"scope"`
	Kind         string            `json:"kind"`
	Tenant       string            `json:"tenant,omitempty"`
	TenantRole   string            `json:"tenant_role,omitempty"`
	TenantDuties []string          `json:"tenant_duties,omitempty"`
	Owner        string            `json:"owner,omitempty"`
	IssuedAt     int64             `json:"iat"`
	ExpiresAt    int64             `json:"exp"`
	ID           string            `json:"jti"`
}

// VerifyProgramToken reads an access token of a program that this issuer signed. A signature alone does not say that the
// person still lets the program act: a service asks for that each time.
//
// ErrTokenExpired is one that ran out. It is refused with "opens" or "sid" in it, as a token with those would be a
// session's.
func VerifyProgramToken(token string, kp KeyProvider, issuer string) (*ProgramClaims, error) {
	if len(token) > maxProgramTokenBytes || strings.Count(token, ".") != 2 || !compactJWSAlphabet(token) {
		return nil, errors.New("program token: it is no compact token of at most 32768 bytes")
	}
	key, err := verificationKey([]byte(token), kp, ProgramTokenType)
	if err != nil {
		return nil, err
	}
	payload, err := jws.Verify([]byte(token), jws.WithKey(jwa.RS256, key))
	if err != nil {
		return nil, errors.New("program token: its signature is not good")
	}
	claims, err := programClaims(payload)
	if err != nil {
		return nil, err
	}
	now := clockOf(kp).Now().Unix()
	switch {
	case issuer == "" || claims.Issuer != issuer:
		return nil, errors.New("program token: another issuer made it")
	case claims.IssuedAt > now:
		return nil, errors.New("program token: it is of a moment that has not come")
	case claims.ExpiresAt <= now:
		return nil, ErrTokenExpired
	}
	return claims, nil
}

// programClaims reads the claims, and refuses those that lack what every such token has.
func programClaims(payload json.RawMessage) (*ProgramClaims, error) {
	var says struct {
		ProgramClaims
		// Aud is a text or a list of one. A list is what most libraries write.
		Aud   json.RawMessage `json:"aud"`
		Opens json.RawMessage `json:"opens"`
		SID   json.RawMessage `json:"sid"`
	}
	if err := json.Unmarshal(payload, &says); err != nil {
		return nil, errors.New("program token: its claims cannot be read")
	}
	if says.Opens != nil || says.SID != nil {
		return nil, errors.New("program token: it says what a session's token says")
	}
	claims := says.ProgramClaims
	claims.Audience = oneAudience(says.Aud)
	if err := claims.whole(); err != nil {
		return nil, err
	}
	return &claims, nil
}

// whole refuses claims that lack what every token of a program has, or that do not agree with each other.
func (c ProgramClaims) whole() error {
	for _, claim := range []struct{ name, value string }{
		{"iss", c.Issuer},
		{"sub", c.Sub},
		{"aud", c.Audience},
		{"client_id", c.ClientID},
		{"grant", c.Grant},
		{"scope", c.Scope},
		{"kind", c.Kind},
		{"jti", c.ID},
	} {
		if claim.value == "" {
			return errors.New("program token: it has no " + claim.name)
		}
	}
	switch {
	case c.IssuedAt <= 0 || c.ExpiresAt <= 0:
		return errors.New("program token: it does not say from when until when it is good")
	case c.Act["sub"] != c.ClientID:
		return errors.New("program token: act names another program than client_id")
	case c.Kind != SubjectHuman && c.Owner == "":
		return errors.New("program token: it is of a non-human identity and names no owner")
	case c.Tenant == "" && c.TenantRole != "":
		return errors.New("program token: it has a role in no company")
	}
	return nil
}

// oneAudience is the audience of a token that has exactly one, and else empty.
func oneAudience(aud json.RawMessage) string {
	var one string
	if json.Unmarshal(aud, &one) == nil {
		return one
	}
	var list []string
	if json.Unmarshal(aud, &list) != nil || len(list) != 1 {
		return ""
	}
	return list[0]
}
