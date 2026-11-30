package jwt

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"slices"
	"strings"
	"time"

	"filippo.io/edwards25519"
)

// The types a non-human identity's assertion declares in its typ header
// (RFC 8725 section 3.11): one to sign in or renew a session, one to rotate
// a key. Each verifies only as its own type, so nothing a key signs for one
// purpose is accepted for another.
const (
	NonHumanIdentityAssertionType = "non-human-identity-assertion+jwt"
	NonHumanIdentityRotationType  = "non-human-identity-rotation+jwt"
)

// The signing algorithms of a non-human identity's key, as the alg header
// names them.
const (
	NonHumanIdentityAlgES256 = "ES256"
	NonHumanIdentityAlgEdDSA = "EdDSA"
)

const (
	// NonHumanIdentityAssertionMaxLifetime is the longest an assertion may
	// be good for: its exp at most this long after its iat.
	NonHumanIdentityAssertionMaxLifetime = 60 * time.Second
	// nonHumanIdentityAssertionMaxBytes bounds the compact assertion read at
	// all: a rotation carries one public key, an assertion nothing as large.
	nonHumanIdentityAssertionMaxBytes = 8 << 10
	// es256SignatureBytes is an ES256 signature: R and S of 32 bytes each
	// (RFC 7518 section 3.4).
	es256SignatureBytes = 64
	es256ScalarBytes    = 32
)

// nonHumanIdentityJTI is an assertion's jti: 22 to 128 characters of the
// URL-safe alphabet, which holds the 128 random bits it must carry.
var nonHumanIdentityJTI = regexp.MustCompile(`^[A-Za-z0-9_-]{22,128}$`)

// ErrNonHumanIdentityAssertion is every refusal of an assertion. The text
// after it says which check failed, for the audit log; a caller is told
// only that it was refused.
var ErrNonHumanIdentityAssertion = errors.New("non-human identity assertion refused")

// ErrNonHumanIdentityPublicKey refuses a public key that is not the DER
// SubjectPublicKeyInfo of its algorithm in the canonical encoding.
var ErrNonHumanIdentityPublicKey = errors.New("not a public key of that algorithm in canonical DER")

func assertionRefused(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrNonHumanIdentityAssertion, fmt.Sprintf(format, args...))
}

// NonHumanIdentityNewKey is the key a rotation asks to add.
type NonHumanIdentityNewKey struct {
	Name      string
	Algorithm string
	// PublicKey is its DER SubjectPublicKeyInfo.
	PublicKey []byte
}

// NonHumanIdentityAssertion is an assertion's header and claims. Times are
// whole epoch seconds; NotBefore is zero when the assertion has no nbf.
type NonHumanIdentityAssertion struct {
	Type      string
	Algorithm string
	KeyID     string

	Issuer    string
	Subject   string
	Audience  string
	IssuedAt  int64
	NotBefore int64
	ExpiresAt int64
	JWTID     string
	// Tenant is a tenant to sign in to; sign-in only, optional.
	Tenant string
	// SessionID is the session a renewal renews; empty on a sign-in.
	SessionID string
	// NewKey is the key a rotation adds; nil on any other assertion.
	NewKey *NonHumanIdentityNewKey
}

type assertionHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

type assertionNewKey struct {
	Name      string `json:"name"`
	Alg       string `json:"alg"`
	PublicKey string `json:"public_key"`
}

type assertionClaims struct {
	Iss    string          `json:"iss"`
	Sub    string          `json:"sub"`
	Aud    json.RawMessage `json:"aud"`
	Iat    int64           `json:"iat"`
	Nbf    *int64          `json:"nbf,omitempty"`
	Exp    int64           `json:"exp"`
	Jti    string          `json:"jti"`
	Tenant string          `json:"tenant,omitempty"`
	Sid    string          `json:"sid,omitempty"`
	NewKey json.RawMessage `json:"new_key,omitempty"`
}

// The member names each object of an assertion may have, exactly as spelled.
var (
	assertionHeaderMembers = []string{"alg", "kid", "typ"}
	assertionClaimMembers  = []string{"iss", "sub", "aud", "iat", "nbf", "exp", "jti", "tenant", "sid", "new_key"}
	assertionNewKeyMembers = []string{"name", "alg", "public_key"}
)

// requireExactMembers walks one JSON object and refuses a member name that
// is not one of allowed, spelled exactly, a name that appears twice, and
// anything after the object. encoding/json would take a name in any letter
// case and keep the last of two, so a reader that took the first, or kept
// case, would read another assertion than the one verified.
func requireExactMembers(data []byte, allowed []string) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return errors.New("not a JSON object")
	}
	seen := make(map[string]bool, len(allowed))
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		name, ok := t.(string)
		if !ok || !slices.Contains(allowed, name) {
			return fmt.Errorf("member %q is not allowed", t)
		}
		if seen[name] {
			return fmt.Errorf("member %q appears twice", name)
		}
		seen[name] = true
		var value json.RawMessage
		if err = dec.Decode(&value); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}

// decodeStrict decodes one JSON object into v once requireExactMembers has
// admitted its member names.
func decodeStrict(data []byte, allowed []string, v any) error {
	if err := requireExactMembers(data, allowed); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// compactJWSAlphabet holds for every byte a compact JWS may have: the
// base64url alphabet and the dots between its segments. The base64 decoder
// would skip a carriage return or a line feed, so two spellings of one
// assertion would verify.
func compactJWSAlphabet(compact string) bool {
	for i := range len(compact) {
		if !compactJWSByte(compact[i]) {
			return false
		}
	}
	return true
}

// compactJWSByte reports whether c is a letter, a digit, '-', '_' or '.'.
func compactJWSByte(c byte) bool {
	switch {
	case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		return true
	}
	return c == '-' || c == '_' || c == '.'
}

func decodeSegment(segment string) ([]byte, error) {
	return base64.RawURLEncoding.Strict().DecodeString(segment)
}

// wholeSeconds checks a NumericDate, which the decoder has already held to a
// whole number of seconds (an int64 field refuses a fraction, an exponent
// and a string), for being after the epoch.
func wholeSeconds(v int64, name string) (int64, error) {
	if v <= 0 {
		return 0, assertionRefused("%s is not a time", name)
	}
	return v, nil
}

// ReadNonHumanIdentityAssertion decodes a compact assertion WITHOUT
// verifying its signature, so the caller can find the key that must have
// signed it (Subject, KeyID). Nothing it returns may be trusted until
// VerifyNonHumanIdentityAssertion has checked the same assertion against that
// key. It refuses what no key could make good: a malformed JWS, a header
// other than alg, kid and typ, an unknown algorithm or type, and claims that
// break the rules every assertion follows.
func ReadNonHumanIdentityAssertion(compact string) (*NonHumanIdentityAssertion, error) {
	a, _, _, err := readNonHumanIdentityAssertion(compact)
	return a, err
}

func readNonHumanIdentityAssertion(compact string) (*NonHumanIdentityAssertion, []byte, []byte, error) {
	if len(compact) > nonHumanIdentityAssertionMaxBytes {
		return nil, nil, nil, assertionRefused("longer than %d bytes", nonHumanIdentityAssertionMaxBytes)
	}
	parts := strings.Split(compact, ".")
	if len(parts) != 3 || !compactJWSAlphabet(compact) {
		return nil, nil, nil, assertionRefused("not a compact JWS")
	}
	rawHeader, err := decodeSegment(parts[0])
	if err != nil {
		return nil, nil, nil, assertionRefused("header is not base64url")
	}
	var header assertionHeader
	if err = decodeStrict(rawHeader, assertionHeaderMembers, &header); err != nil {
		return nil, nil, nil, assertionRefused("header: %v", err)
	}
	if header.Alg != NonHumanIdentityAlgES256 && header.Alg != NonHumanIdentityAlgEdDSA {
		return nil, nil, nil, assertionRefused("alg %q", header.Alg)
	}
	if header.Typ != NonHumanIdentityAssertionType && header.Typ != NonHumanIdentityRotationType {
		return nil, nil, nil, assertionRefused("typ %q", header.Typ)
	}
	if header.Kid == "" {
		return nil, nil, nil, assertionRefused("no kid")
	}
	rawClaims, err := decodeSegment(parts[1])
	if err != nil {
		return nil, nil, nil, assertionRefused("claims are not base64url")
	}
	signature, err := decodeSegment(parts[2])
	if err != nil {
		return nil, nil, nil, assertionRefused("signature is not base64url")
	}
	var claims assertionClaims
	if err = decodeStrict(rawClaims, assertionClaimMembers, &claims); err != nil {
		return nil, nil, nil, assertionRefused("claims: %v", err)
	}
	a, err := assertionFromClaims(header, claims)
	if err != nil {
		return nil, nil, nil, err
	}
	return a, []byte(parts[0] + "." + parts[1]), signature, nil
}

func assertionFromClaims(header assertionHeader, c assertionClaims) (*NonHumanIdentityAssertion, error) {
	a := &NonHumanIdentityAssertion{
		Type: header.Typ, Algorithm: header.Alg, KeyID: header.Kid,
		Issuer: c.Iss, Subject: c.Sub, JWTID: c.Jti, Tenant: c.Tenant, SessionID: c.Sid,
	}
	if a.Subject == "" || a.Issuer != a.Subject {
		return nil, assertionRefused("iss and sub must both be the identity")
	}
	audience, err := singleAudience(c.Aud)
	if err != nil {
		return nil, err
	}
	a.Audience = audience
	if a.IssuedAt, err = wholeSeconds(c.Iat, "iat"); err != nil {
		return nil, err
	}
	if a.ExpiresAt, err = wholeSeconds(c.Exp, "exp"); err != nil {
		return nil, err
	}
	if c.Nbf != nil {
		if a.NotBefore, err = wholeSeconds(*c.Nbf, "nbf"); err != nil {
			return nil, err
		}
	}
	if a.ExpiresAt <= a.IssuedAt || a.ExpiresAt-a.IssuedAt > int64(NonHumanIdentityAssertionMaxLifetime/time.Second) {
		return nil, assertionRefused("exp must be within %s after iat", NonHumanIdentityAssertionMaxLifetime)
	}
	if a.NotBefore != 0 && a.NotBefore >= a.ExpiresAt {
		return nil, assertionRefused("nbf is not before exp")
	}
	if !nonHumanIdentityJTI.MatchString(a.JWTID) {
		return nil, assertionRefused("jti is not 22 to 128 URL-safe characters")
	}
	switch header.Typ {
	case NonHumanIdentityAssertionType:
		if c.NewKey != nil {
			return nil, assertionRefused("new_key on an assertion")
		}
		if a.SessionID != "" && a.Tenant != "" {
			return nil, assertionRefused("a renewal names no tenant")
		}
	case NonHumanIdentityRotationType:
		if c.NewKey == nil || a.SessionID != "" || a.Tenant != "" {
			return nil, assertionRefused("a rotation carries new_key and nothing else")
		}
		var newKey assertionNewKey
		if err := decodeStrict(c.NewKey, assertionNewKeyMembers, &newKey); err != nil {
			return nil, assertionRefused("new_key: %v", err)
		}
		if !compactJWSAlphabet(newKey.PublicKey) || strings.Contains(newKey.PublicKey, ".") {
			return nil, assertionRefused("new_key.public_key is not base64url")
		}
		publicKey, err := decodeSegment(newKey.PublicKey)
		if err != nil {
			return nil, assertionRefused("new_key.public_key is not base64url")
		}
		a.NewKey = &NonHumanIdentityNewKey{Name: newKey.Name, Algorithm: newKey.Alg, PublicKey: publicKey}
	}
	return a, nil
}

// singleAudience reads an aud that is one string, alone or in an array of
// one.
func singleAudience(raw json.RawMessage) (string, error) {
	var one string
	if err := json.Unmarshal(raw, &one); err == nil && one != "" {
		return one, nil
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err == nil && len(many) == 1 && many[0] != "" {
		return many[0], nil
	}
	return "", assertionRefused("aud must be exactly one value")
}

// ParseNonHumanIdentityPublicKey reads der as the public key of a
// non-human identity's key of algorithm alg (NonHumanIdentityAlgES256 or
// NonHumanIdentityAlgEdDSA). It must be a DER SubjectPublicKeyInfo in its one
// canonical encoding, an uncompressed P-256 point for ES256, so a key has one
// spelling and the project's uniqueness of public keys holds.
func ParseNonHumanIdentityPublicKey(der []byte, alg string) (crypto.PublicKey, error) {
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, ErrNonHumanIdentityPublicKey
	}
	switch key := parsed.(type) {
	case *ecdsa.PublicKey:
		if alg != NonHumanIdentityAlgES256 || key.Curve != elliptic.P256() {
			return nil, ErrNonHumanIdentityPublicKey
		}
	case ed25519.PublicKey:
		if alg != NonHumanIdentityAlgEdDSA || !primeOrderEd25519(key) {
			return nil, ErrNonHumanIdentityPublicKey
		}
	default:
		return nil, ErrNonHumanIdentityPublicKey
	}
	canonical, err := x509.MarshalPKIXPublicKey(parsed)
	if err != nil || !bytes.Equal(canonical, der) {
		return nil, ErrNonHumanIdentityPublicKey
	}
	return parsed, nil
}

// primeOrderEd25519 reports whether key is the canonical encoding of a point
// outside the small-order subgroup. ed25519.Verify checks the cofactorless
// equation, under which a key of small order (the identity among them)
// accepts a signature anyone can make for some or all messages; and
// edwards25519 decodes a y at or above the field prime, or the identity with
// its sign bit set, as a point whose canonical encoding differs, so one key
// would have two spellings. Both are refused.
func primeOrderEd25519(key ed25519.PublicKey) bool {
	point, err := new(edwards25519.Point).SetBytes(key)
	if err != nil || !bytes.Equal(point.Bytes(), key) {
		return false
	}
	return new(edwards25519.Point).MultByCofactor(point).Equal(edwards25519.NewIdentityPoint()) != 1
}

// VerifyNonHumanIdentityAssertion verifies a compact assertion: that it is
// of type typ, for audience, signed with alg by the key whose DER
// SubjectPublicKeyInfo is publicKey, and that its claims follow the rules
// every assertion follows (ReadNonHumanIdentityAssertion). It does not judge
// time beyond the assertion's own lifetime, nor whether its jti was used:
// the store does both, on its own clock.
func VerifyNonHumanIdentityAssertion(compact, typ, audience string, publicKey []byte, alg string) (*NonHumanIdentityAssertion, error) {
	a, signingInput, signature, err := readNonHumanIdentityAssertion(compact)
	if err != nil {
		return nil, err
	}
	if a.Type != typ {
		return nil, assertionRefused("typ %q, want %q", a.Type, typ)
	}
	if a.Algorithm != alg {
		return nil, assertionRefused("alg %q is not the key's", a.Algorithm)
	}
	key, err := ParseNonHumanIdentityPublicKey(publicKey, alg)
	if err != nil {
		return nil, assertionRefused("the key is unusable")
	}
	if !verifySignature(key, signingInput, signature) {
		return nil, assertionRefused("bad signature")
	}
	if a.Audience != audience {
		return nil, assertionRefused("aud is not this project's")
	}
	return a, nil
}

func verifySignature(key crypto.PublicKey, signingInput, signature []byte) bool {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		if len(signature) != es256SignatureBytes {
			return false
		}
		digest := sha256.Sum256(signingInput)
		r := new(big.Int).SetBytes(signature[:es256ScalarBytes])
		s := new(big.Int).SetBytes(signature[es256ScalarBytes:])
		return ecdsa.Verify(k, digest[:], r, s)
	case ed25519.PublicKey:
		return ed25519.Verify(k, signingInput, signature)
	}
	return false
}

// SignNonHumanIdentityAssertion signs a as a compact JWS with key, an
// *ecdsa.PrivateKey on P-256 or an ed25519.PrivateKey, setting a.Algorithm
// from it. It is what a non-human identity's runtime does; the server never
// holds such a key. a.Type, a.KeyID and the claims are written as they are.
func SignNonHumanIdentityAssertion(a *NonHumanIdentityAssertion, key crypto.Signer) (string, error) {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		if k.Curve != elliptic.P256() {
			return "", ErrNonHumanIdentityPublicKey
		}
		a.Algorithm = NonHumanIdentityAlgES256
	case ed25519.PrivateKey:
		a.Algorithm = NonHumanIdentityAlgEdDSA
	default:
		return "", ErrNonHumanIdentityPublicKey
	}
	header, err := json.Marshal(assertionHeader{Alg: a.Algorithm, Kid: a.KeyID, Typ: a.Type})
	if err != nil {
		return "", err
	}
	claims := assertionClaims{
		Iss: a.Issuer, Sub: a.Subject, Jti: a.JWTID, Tenant: a.Tenant, Sid: a.SessionID,
		Iat: a.IssuedAt, Exp: a.ExpiresAt,
	}
	if claims.Aud, err = json.Marshal(a.Audience); err != nil {
		return "", err
	}
	if a.NotBefore != 0 {
		claims.Nbf = &a.NotBefore
	}
	if a.NewKey != nil {
		if claims.NewKey, err = json.Marshal(assertionNewKey{Name: a.NewKey.Name, Alg: a.NewKey.Algorithm, PublicKey: base64.RawURLEncoding.EncodeToString(a.NewKey.PublicKey)}); err != nil {
			return "", err
		}
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	signature, err := signAssertionInput(key, []byte(signingInput))
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func signAssertionInput(key crypto.Signer, signingInput []byte) ([]byte, error) {
	if k, ok := key.(ed25519.PrivateKey); ok {
		return ed25519.Sign(k, signingInput), nil
	}
	k := key.(*ecdsa.PrivateKey)
	digest := sha256.Sum256(signingInput)
	r, s, err := ecdsa.Sign(rand.Reader, k, digest[:])
	if err != nil {
		return nil, err
	}
	signature := make([]byte, es256SignatureBytes)
	r.FillBytes(signature[:es256ScalarBytes])
	s.FillBytes(signature[es256ScalarBytes:])
	return signature, nil
}

// NewNonHumanIdentityJTI returns a fresh jti: 32 random bytes, base64url.
func NewNonHumanIdentityJTI() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// NonHumanIdentityAudience is the one aud an assertion to a project carries:
// the issuer of identity's tokens, then "/projects/", then the project id.
func NonHumanIdentityAudience(issuer, projectID string) string {
	return issuer + "/projects/" + projectID
}
