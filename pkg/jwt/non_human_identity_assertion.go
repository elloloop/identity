package jwt

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"time"
)

const (
	// NonHumanIdentityKeyAssertionType is the typ of the assertion a
	// non-human identity key's holder signs to exchange it for a token. It
	// is the assertion's own (RFC 8725 section 3.11), so nothing else the
	// key signs can be replayed as one.
	NonHumanIdentityKeyAssertionType = "non-human-identity-key-assertion+jwt"
	// NonHumanIdentityKeyAssertionAlgorithm is the one algorithm an
	// assertion is signed with: ECDSA over P-256 with SHA-256, the signature
	// as R and S of 32 bytes each (RFC 7518 section 3.4).
	NonHumanIdentityKeyAssertionAlgorithm = "ES256"
	// MaxNonHumanIdentityKeyAssertionLifetime is the longest an assertion
	// may run from its iat to its exp. It bounds how long a stolen assertion
	// is worth anything and how long its jti is remembered.
	MaxNonHumanIdentityKeyAssertionLifetime = 60 * time.Second

	maxNonHumanIdentityKeyAssertionBytes = 4096
	es256ScalarBytes                     = 32
)

var errNonHumanIdentityKeyAssertion = errors.New("invalid non-human identity key assertion")

// NonHumanIdentityKeyAssertion is the claims of the assertion a key's holder
// signs, in the manner of RFC 7523: who it is from (the key, as iss and sub),
// who it is for (Issuer and Project, the aud and project claims), when it is
// good (IssuedAt, NotBefore when given, ExpiresAt, in seconds) and its
// one-time id.
type NonHumanIdentityKeyAssertion struct {
	KeyID     string
	Issuer    string
	Project   string
	IssuedAt  int64
	NotBefore int64
	ExpiresAt int64
	JWTID     string
}

type nonHumanIdentityKeyAssertionHeader struct {
	Algorithm string           `json:"alg"`
	Type      string           `json:"typ"`
	Critical  *json.RawMessage `json:"crit,omitempty"`
}

type nonHumanIdentityKeyAssertionPayload struct {
	Issuer    string          `json:"iss"`
	Subject   string          `json:"sub"`
	Audience  json.RawMessage `json:"aud"`
	Project   string          `json:"project"`
	IssuedAt  json.Number     `json:"iat"`
	NotBefore json.Number     `json:"nbf,omitempty"`
	ExpiresAt json.Number     `json:"exp"`
	JWTID     string          `json:"jti"`
}

// SignNonHumanIdentityKeyAssertion is the assertion for claims signed with
// key: what a key's holder sends to ExchangeNonHumanIdentityKey. Sign a new
// one, with a new JWTID, for every call.
func SignNonHumanIdentityKeyAssertion(key *ecdsa.PrivateKey, claims NonHumanIdentityKeyAssertion) (string, error) {
	if key == nil || key.Curve != elliptic.P256() || claims.validate() != nil {
		return "", errNonHumanIdentityKeyAssertion
	}
	header, err := json.Marshal(nonHumanIdentityKeyAssertionHeader{Algorithm: NonHumanIdentityKeyAssertionAlgorithm, Type: NonHumanIdentityKeyAssertionType})
	if err != nil {
		return "", err
	}
	audience, err := json.Marshal(claims.Issuer)
	if err != nil {
		return "", err
	}
	payload := nonHumanIdentityKeyAssertionPayload{Issuer: claims.KeyID, Subject: claims.KeyID, Audience: audience, Project: claims.Project, IssuedAt: numericDate(claims.IssuedAt), ExpiresAt: numericDate(claims.ExpiresAt), JWTID: claims.JWTID}
	if claims.NotBefore != 0 {
		payload.NotBefore = numericDate(claims.NotBefore)
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	signed := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(body)
	digest := sha256.Sum256([]byte(signed))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return "", err
	}
	signature := make([]byte, 2*es256ScalarBytes)
	r.FillBytes(signature[:es256ScalarBytes])
	s.FillBytes(signature[es256ScalarBytes:])
	return signed + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// NonHumanIdentityKeyAssertionKeyID is the key an assertion says it is from,
// read before anything is verified: it tells which registered key to verify
// the assertion with, and nothing else.
func NonHumanIdentityKeyAssertionKeyID(assertion string) (string, error) {
	_, payload, _, err := splitNonHumanIdentityKeyAssertion(assertion)
	if err != nil {
		return "", err
	}
	return payload.Issuer, nil
}

// VerifyNonHumanIdentityKeyAssertion returns the claims of an assertion that
// public signed and that is well formed: of the assertion's type and
// algorithm, from one key (iss and sub alike), for one audience, and no
// longer than MaxNonHumanIdentityKeyAssertionLifetime. It does not look at
// the time, nor at who the assertion is for, nor at whether it was used
// before: the caller holds the claims to its issuer, its project and its
// clock, and records the JWTID.
func VerifyNonHumanIdentityKeyAssertion(assertion string, public *ecdsa.PublicKey) (*NonHumanIdentityKeyAssertion, error) {
	if public == nil || public.Curve != elliptic.P256() {
		return nil, errNonHumanIdentityKeyAssertion
	}
	signed, payload, signature, err := splitNonHumanIdentityKeyAssertion(assertion)
	if err != nil {
		return nil, err
	}
	if len(signature) != 2*es256ScalarBytes {
		return nil, errNonHumanIdentityKeyAssertion
	}
	digest := sha256.Sum256([]byte(signed))
	r, s := new(big.Int).SetBytes(signature[:es256ScalarBytes]), new(big.Int).SetBytes(signature[es256ScalarBytes:])
	if !ecdsa.Verify(public, digest[:], r, s) {
		return nil, errNonHumanIdentityKeyAssertion
	}
	claims, err := payload.claims()
	if err != nil {
		return nil, err
	}
	return claims, claims.validate()
}

// splitNonHumanIdentityKeyAssertion decodes a compact assertion whose header
// names the assertion's type and algorithm, and returns what was signed, the
// payload and the signature.
func splitNonHumanIdentityKeyAssertion(assertion string) (string, *nonHumanIdentityKeyAssertionPayload, []byte, error) {
	if len(assertion) > maxNonHumanIdentityKeyAssertionBytes {
		return "", nil, nil, errNonHumanIdentityKeyAssertion
	}
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		return "", nil, nil, errNonHumanIdentityKeyAssertion
	}
	var decoded [3][]byte
	for i, part := range parts {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(part)
		if err != nil || len(raw) == 0 {
			return "", nil, nil, errNonHumanIdentityKeyAssertion
		}
		decoded[i] = raw
	}
	var header nonHumanIdentityKeyAssertionHeader
	if err := json.Unmarshal(decoded[0], &header); err != nil || header.Algorithm != NonHumanIdentityKeyAssertionAlgorithm || header.Type != NonHumanIdentityKeyAssertionType || header.Critical != nil {
		return "", nil, nil, errNonHumanIdentityKeyAssertion
	}
	var payload nonHumanIdentityKeyAssertionPayload
	decoder := json.NewDecoder(bytes.NewReader(decoded[1]))
	decoder.UseNumber()
	if err := decoder.Decode(&payload); err != nil {
		return "", nil, nil, errNonHumanIdentityKeyAssertion
	}
	return parts[0] + "." + parts[1], &payload, decoded[2], nil
}

func (p *nonHumanIdentityKeyAssertionPayload) claims() (*NonHumanIdentityKeyAssertion, error) {
	if p.Subject != p.Issuer {
		return nil, errNonHumanIdentityKeyAssertion
	}
	audience, err := singleAudience(p.Audience)
	if err != nil {
		return nil, err
	}
	claims := &NonHumanIdentityKeyAssertion{KeyID: p.Issuer, Issuer: audience, Project: p.Project, JWTID: p.JWTID}
	if claims.IssuedAt, err = p.IssuedAt.Int64(); err != nil {
		return nil, errNonHumanIdentityKeyAssertion
	}
	if claims.ExpiresAt, err = p.ExpiresAt.Int64(); err != nil {
		return nil, errNonHumanIdentityKeyAssertion
	}
	if p.NotBefore != "" {
		if claims.NotBefore, err = p.NotBefore.Int64(); err != nil || claims.NotBefore <= 0 {
			return nil, errNonHumanIdentityKeyAssertion
		}
	}
	return claims, nil
}

// singleAudience reads an aud claim that names exactly one audience, as a
// string or as an array of one.
func singleAudience(raw json.RawMessage) (string, error) {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one, nil
	}
	var many []string
	if json.Unmarshal(raw, &many) != nil || len(many) != 1 {
		return "", errNonHumanIdentityKeyAssertion
	}
	return many[0], nil
}

func (c NonHumanIdentityKeyAssertion) validate() error {
	if c.KeyID == "" || c.Issuer == "" || c.Project == "" || c.JWTID == "" || c.IssuedAt <= 0 || c.NotBefore < 0 || c.ExpiresAt <= c.IssuedAt || c.ExpiresAt-c.IssuedAt > int64(MaxNonHumanIdentityKeyAssertionLifetime/time.Second) {
		return errNonHumanIdentityKeyAssertion
	}
	return nil
}

func numericDate(seconds int64) json.Number {
	return json.Number(big.NewInt(seconds).String())
}
