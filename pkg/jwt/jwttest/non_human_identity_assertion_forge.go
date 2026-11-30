package jwttest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"
	"time"
)

// The wire constants of a non-human identity's assertion (ADR-0025). They
// are written out here rather than read from the code under test, so a test
// that signs with them pins the wire format: a renamed constant on the
// server fails the positive controls instead of moving the tests with it.
const (
	NonHumanIdentityAssertionType = "non-human-identity-assertion+jwt"
	NonHumanIdentityRotationType  = "non-human-identity-rotation+jwt"
	// NonHumanIdentityAssertionMaxLifetime is the most exp may be after iat.
	NonHumanIdentityAssertionMaxLifetime = 60 * time.Second
	// NonHumanIdentityAssertionLead is how far ahead of the server's clock
	// an assertion's iat may be.
	NonHumanIdentityAssertionLead = 10 * time.Second
	// The bounds of a jti, in characters of the URL-safe alphabet.
	NonHumanIdentityJTIMinLength = 22
	NonHumanIdentityJTIMaxLength = 128
	// The JOSE names of the two algorithms a key signs with.
	AssertionAlgES256 = "ES256"
	AssertionAlgEdDSA = "EdDSA"
)

// NonHumanIdentityAudience is the one audience an assertion names: the
// issuer of identity's tokens, then "/projects/", then the project id.
func NonHumanIdentityAudience(issuer, projectID string) string {
	return issuer + "/projects/" + projectID
}

// AssertionKey is a key pair a test signs non-human identity assertions
// with: ES256 over P-256 or EdDSA over Ed25519. PublicKeyDER is the DER
// SubjectPublicKeyInfo a human would enroll.
type AssertionKey struct {
	ID           string
	Algorithm    string
	Private      crypto.Signer
	PublicKeyDER []byte
}

// NewES256AssertionKey generates a P-256 key named id.
func NewES256AssertionKey(tb testing.TB, id string) *AssertionKey {
	tb.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatalf("jwttest: generate P-256 key: %v", err)
	}
	return &AssertionKey{ID: id, Algorithm: AssertionAlgES256, Private: private, PublicKeyDER: marshalPublicKey(tb, &private.PublicKey)}
}

// NewEdDSAAssertionKey generates an Ed25519 key named id.
func NewEdDSAAssertionKey(tb testing.TB, id string) *AssertionKey {
	tb.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatalf("jwttest: generate Ed25519 key: %v", err)
	}
	return &AssertionKey{ID: id, Algorithm: AssertionAlgEdDSA, Private: private, PublicKeyDER: marshalPublicKey(tb, public)}
}

func marshalPublicKey(tb testing.TB, public crypto.PublicKey) []byte {
	tb.Helper()
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		tb.Fatalf("jwttest: marshal public key: %v", err)
	}
	return der
}

// Assertion is an assertion before it is signed, every part of it raw so a
// test can forge any of them. HeaderJSON and ClaimsJSON, when set, are sent
// byte for byte instead of Header and Claims: a duplicate key, trailing
// data, or something that is not JSON at all.
type Assertion struct {
	Header     map[string]any
	Claims     map[string]any
	HeaderJSON []byte
	ClaimsJSON []byte
}

// NewAssertion is a well-formed assertion of type typ that key signs for
// identityID, issued at iat and good for half the longest lifetime, with a
// fresh jti.
func NewAssertion(key *AssertionKey, typ, identityID, audience string, iat time.Time) *Assertion {
	return &Assertion{
		Header: map[string]any{"alg": key.Algorithm, "kid": key.ID, "typ": typ},
		Claims: map[string]any{
			"iss": identityID,
			"sub": identityID,
			"aud": audience,
			"iat": iat.Unix(),
			"exp": iat.Add(NonHumanIdentityAssertionMaxLifetime / 2).Unix(),
			"jti": NewJTI(),
		},
	}
}

// NewJTI is a jti of 32 URL-safe characters carrying 192 random bits.
func NewJTI() string {
	raw := make([]byte, 24)
	_, _ = rand.Read(raw)
	return base64.RawURLEncoding.EncodeToString(raw)
}

// SigningInput is the header and claims segments joined by a dot: what the
// signature covers.
func (a *Assertion) SigningInput(tb testing.TB) string {
	tb.Helper()
	return Segment(tb, a.HeaderJSON, a.Header) + "." + Segment(tb, a.ClaimsJSON, a.Claims)
}

// Segment is raw, or else value as JSON, in unpadded base64url.
func Segment(tb testing.TB, raw []byte, value any) string {
	tb.Helper()
	if raw == nil {
		var err error
		if raw, err = json.Marshal(value); err != nil {
			tb.Fatalf("jwttest: marshal segment: %v", err)
		}
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

// Sign is the assertion in compact form, signed by k with k's algorithm
// whatever the header says.
func (k *AssertionKey) Sign(tb testing.TB, a *Assertion) string {
	tb.Helper()
	input := a.SigningInput(tb)
	return input + "." + base64.RawURLEncoding.EncodeToString(k.SignatureOver(tb, []byte(input)))
}

// SignatureOver is k's JWS signature of input: R and S of 32 bytes each for
// ES256 (RFC 7518 section 3.4), the 64-byte signature for EdDSA.
func (k *AssertionKey) SignatureOver(tb testing.TB, input []byte) []byte {
	tb.Helper()
	switch private := k.Private.(type) {
	case *ecdsa.PrivateKey:
		digest := sha256.Sum256(input)
		r, s, err := ecdsa.Sign(rand.Reader, private, digest[:])
		if err != nil {
			tb.Fatalf("jwttest: ES256 sign: %v", err)
		}
		return ES256Signature(r, s)
	case ed25519.PrivateKey:
		return ed25519.Sign(private, input)
	default:
		tb.Fatalf("jwttest: unsupported assertion key %T", k.Private)
		return nil
	}
}

// ES256Signature is r and s as a JWS ES256 signature: each left-padded to
// 32 bytes. Values that do not fit are written whole, which is itself a
// malformed signature a test may want.
func ES256Signature(r, s *big.Int) []byte {
	return append(fixedWidth(r, 32), fixedWidth(s, 32)...)
}

func fixedWidth(n *big.Int, width int) []byte {
	b := n.Bytes()
	if len(b) >= width {
		return b
	}
	return append(make([]byte, width-len(b)), b...)
}
