package jwt

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"filippo.io/edwards25519"
)

// Fuzz targets for a non-human identity's assertion and key (ADR-0025 §3,
// §6). Each holds what the code accepts to an independent, deliberately
// plain reference: whatever the fuzzer finds, an input is accepted only if
// the reference accepts it too, and reads back as the reference reads it.

const fuzzAudience = "https://identity.example.test/projects/proj-acme"

// fuzzAssertionKeys are fixed keys, so a committed corpus entry signed by
// one verifies on every run.
type fuzzAssertionKeys struct {
	es256 *ecdsa.PrivateKey
	eddsa ed25519.PrivateKey
}

func newFuzzAssertionKeys(f *testing.F) fuzzAssertionKeys {
	f.Helper()
	d := sha256.Sum256([]byte("non-human identity fuzz key, ES256"))
	es, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d[:])
	if err != nil {
		f.Fatalf("fixed P-256 key: %v", err)
	}
	seed := sha256.Sum256([]byte("non-human identity fuzz key, EdDSA"))
	return fuzzAssertionKeys{es256: es, eddsa: ed25519.NewKeyFromSeed(seed[:])}
}

func (k fuzzAssertionKeys) pick(eddsa bool) (crypto.Signer, string) {
	if eddsa {
		return k.eddsa, NonHumanIdentityAlgEdDSA
	}
	return k.es256, NonHumanIdentityAlgES256
}

func fuzzPublicDER(f *testing.F, key crypto.Signer) []byte {
	f.Helper()
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		f.Fatalf("marshal: %v", err)
	}
	return der
}

// FuzzVerifyNonHumanIdentityAssertion fuzzes the whole token. With resign
// set, whatever the fuzzer made of the header and claims is signed again by
// the fixed key, so the claim rules are explored behind a valid signature.
// Properties: it never panics; it accepts only what the reference accepts;
// what it accepts reads back as the reference reads it, and as
// ReadNonHumanIdentityAssertion reads it.
func FuzzVerifyNonHumanIdentityAssertion(f *testing.F) {
	keys := newFuzzAssertionKeys(f)
	publicDER := map[bool][]byte{false: fuzzPublicDER(f, keys.es256), true: fuzzPublicDER(f, keys.eddsa)}
	for _, eddsa := range []bool{false, true} {
		signer, _ := keys.pick(eddsa)
		for _, typ := range []string{NonHumanIdentityAssertionType, NonHumanIdentityRotationType} {
			a := &NonHumanIdentityAssertion{
				Type: typ, KeyID: "key-1", Issuer: "nhi-1", Subject: "nhi-1", Audience: fuzzAudience,
				IssuedAt: 1_800_000_000, ExpiresAt: 1_800_000_030, JWTID: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			}
			if typ == NonHumanIdentityRotationType {
				a.NewKey = &NonHumanIdentityNewKey{Name: "next", Algorithm: NonHumanIdentityAlgEdDSA, PublicKey: publicDER[true]}
			}
			token, err := SignNonHumanIdentityAssertion(a, signer)
			if err != nil {
				f.Fatalf("seed: %v", err)
			}
			f.Add(token, false, eddsa, typ == NonHumanIdentityRotationType)
			f.Add(token[:strings.LastIndex(token, ".")], true, eddsa, typ == NonHumanIdentityRotationType)
		}
	}
	f.Add("", false, false, false)
	f.Add("..", true, true, false)

	f.Fuzz(func(t *testing.T, input string, resign, eddsa, rotation bool) {
		signer, alg := keys.pick(eddsa)
		token := input
		if resign {
			signature, err := signAssertionInput(signer, []byte(input))
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			token = input + "." + base64.RawURLEncoding.EncodeToString(signature)
		}
		typ := NonHumanIdentityAssertionType
		if rotation {
			typ = NonHumanIdentityRotationType
		}
		got, err := VerifyNonHumanIdentityAssertion(token, typ, fuzzAudience, publicDER[eddsa], alg)
		if err != nil {
			if got != nil {
				t.Fatalf("an assertion with an error: %+v, %v", got, err)
			}
			if !errors.Is(err, ErrNonHumanIdentityAssertion) {
				t.Fatalf("a refusal that is not ErrNonHumanIdentityAssertion: %v", err)
			}
			return
		}
		want, reason := referenceAssertion(token, typ, fuzzAudience, signer.Public(), alg)
		if want == nil {
			t.Fatalf("accepted what the reference refuses (%s): %q", reason, token)
		}
		if diff := assertionDiff(got, want); diff != "" {
			t.Fatalf("reads %s differently from the reference: %q", diff, token)
		}
		read, err := ReadNonHumanIdentityAssertion(token)
		if err != nil || assertionDiff(read, want) != "" {
			t.Fatalf("ReadNonHumanIdentityAssertion disagrees with the verifier: %+v, %v", read, err)
		}
	})
}

var (
	referenceCompact = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
	referenceSeconds = regexp.MustCompile(`^[1-9][0-9]{0,17}$`)
	referenceJTI     = regexp.MustCompile(`^[A-Za-z0-9_-]{22,128}$`)
)

// referenceSegment decodes one base64url segment, only in its one spelling.
func referenceSegment(segment string) ([]byte, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	return raw, err == nil && base64.RawURLEncoding.EncodeToString(raw) == segment
}

// referenceObject reads data as exactly one JSON object whose member names
// are each in allowed, spelled exactly, once; nil when it is anything else.
func referenceObject(data []byte, allowed ...string) map[string]json.RawMessage {
	if !json.Valid(data) {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil
	}
	members := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		name, ok := tok.(string)
		if err != nil || !ok || !slices.Contains(allowed, name) {
			return nil
		}
		if _, dup := members[name]; dup {
			return nil
		}
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			return nil
		}
		members[name] = value
	}
	if _, err := dec.Token(); err != nil {
		return nil
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil
	}
	return members
}

func referenceString(raw json.RawMessage) (string, bool) {
	var s string
	return s, raw != nil && json.Unmarshal(raw, &s) == nil && strings.HasPrefix(strings.TrimSpace(string(raw)), `"`)
}

func referenceTime(raw json.RawMessage) (int64, bool) {
	text := strings.TrimSpace(string(raw))
	if !referenceSeconds.MatchString(text) {
		return 0, false
	}
	v, err := strconv.ParseInt(text, 10, 64)
	return v, err == nil
}

// referenceAssertion is the assertion token makes, or nil and why not.
func referenceAssertion(token, typ, audience string, public crypto.PublicKey, alg string) (*NonHumanIdentityAssertion, string) {
	if len(token) > 8<<10 || !referenceCompact.MatchString(token) {
		return nil, "not compact"
	}
	parts := strings.Split(token, ".")
	rawHeader, ok1 := referenceSegment(parts[0])
	rawClaims, ok2 := referenceSegment(parts[1])
	signature, ok3 := referenceSegment(parts[2])
	if !ok1 || !ok2 || !ok3 {
		return nil, "segment encoding"
	}
	header := referenceObject(rawHeader, "alg", "kid", "typ")
	if len(header) != 3 {
		return nil, "header"
	}
	a := &NonHumanIdentityAssertion{}
	var okAlg, okTyp, okKid bool
	a.Algorithm, okAlg = referenceString(header["alg"])
	a.Type, okTyp = referenceString(header["typ"])
	a.KeyID, okKid = referenceString(header["kid"])
	if !okAlg || !okTyp || !okKid || a.Algorithm != alg || a.Type != typ || a.KeyID == "" {
		return nil, "header values"
	}
	if !referenceSignature(public, []byte(parts[0]+"."+parts[1]), signature) {
		return nil, "signature"
	}
	claims := referenceObject(rawClaims, "iss", "sub", "aud", "iat", "nbf", "exp", "jti", "tenant", "sid", "new_key")
	if claims == nil {
		return nil, "claims"
	}
	var ok bool
	if a.Issuer, ok = referenceString(claims["iss"]); !ok {
		return nil, "iss"
	}
	if a.Subject, ok = referenceString(claims["sub"]); !ok || a.Subject == "" || a.Subject != a.Issuer {
		return nil, "sub"
	}
	if a.JWTID, ok = referenceString(claims["jti"]); !ok || !referenceJTI.MatchString(a.JWTID) {
		return nil, "jti"
	}
	if a.IssuedAt, ok = referenceTime(claims["iat"]); !ok {
		return nil, "iat"
	}
	if a.ExpiresAt, ok = referenceTime(claims["exp"]); !ok || a.ExpiresAt <= a.IssuedAt || a.ExpiresAt-a.IssuedAt > 60 {
		return nil, "exp"
	}
	if raw, present := claims["nbf"]; present {
		if a.NotBefore, ok = referenceTime(raw); !ok || a.NotBefore >= a.ExpiresAt {
			return nil, "nbf"
		}
	}
	if !referenceAudience(claims["aud"], audience) {
		return nil, "aud"
	}
	a.Audience = audience
	for name, field := range map[string]*string{"tenant": &a.Tenant, "sid": &a.SessionID} {
		if raw, present := claims[name]; present {
			if *field, ok = referenceString(raw); !ok {
				return nil, name
			}
		}
	}
	rawNewKey, hasNewKey := claims["new_key"]
	switch typ {
	case NonHumanIdentityAssertionType:
		if hasNewKey || (a.SessionID != "" && a.Tenant != "") {
			return nil, "assertion shape"
		}
	case NonHumanIdentityRotationType:
		if !hasNewKey || a.SessionID != "" || a.Tenant != "" {
			return nil, "rotation shape"
		}
		newKey := referenceObject(rawNewKey, "name", "alg", "public_key")
		if newKey == nil {
			return nil, "new_key"
		}
		a.NewKey = &NonHumanIdentityNewKey{}
		for name, field := range map[string]*string{"name": &a.NewKey.Name, "alg": &a.NewKey.Algorithm} {
			if raw, present := newKey[name]; present {
				if *field, ok = referenceString(raw); !ok {
					return nil, "new_key." + name
				}
			}
		}
		if raw, present := newKey["public_key"]; present {
			encoded, ok := referenceString(raw)
			if !ok {
				return nil, "new_key.public_key"
			}
			if a.NewKey.PublicKey, ok = referenceSegment(encoded); !ok {
				return nil, "new_key.public_key encoding"
			}
		}
	}
	return a, ""
}

func referenceAudience(raw json.RawMessage, audience string) bool {
	if one, ok := referenceString(raw); ok {
		return one == audience
	}
	var many []json.RawMessage
	if json.Unmarshal(raw, &many) != nil || len(many) != 1 {
		return false
	}
	one, ok := referenceString(many[0])
	return ok && one == audience
}

func referenceSignature(public crypto.PublicKey, input, signature []byte) bool {
	switch key := public.(type) {
	case *ecdsa.PublicKey:
		if len(signature) != 64 {
			return false
		}
		digest := sha256.Sum256(input)
		return ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:]))
	case ed25519.PublicKey:
		return ed25519.Verify(key, input, signature)
	}
	return false
}

func assertionDiff(got, want *NonHumanIdentityAssertion) string {
	switch {
	case got.Type != want.Type || got.Algorithm != want.Algorithm || got.KeyID != want.KeyID:
		return "the header"
	case got.Issuer != want.Issuer || got.Subject != want.Subject || got.Audience != want.Audience:
		return "iss, sub or aud"
	case got.IssuedAt != want.IssuedAt || got.ExpiresAt != want.ExpiresAt || got.NotBefore != want.NotBefore:
		return "the times"
	case got.JWTID != want.JWTID || got.Tenant != want.Tenant || got.SessionID != want.SessionID:
		return "jti, tenant or sid"
	case (got.NewKey == nil) != (want.NewKey == nil):
		return "new_key's presence"
	case got.NewKey != nil && (got.NewKey.Name != want.NewKey.Name || got.NewKey.Algorithm != want.NewKey.Algorithm || !bytes.Equal(got.NewKey.PublicKey, want.NewKey.PublicKey)):
		return "new_key"
	}
	return ""
}

// FuzzParseNonHumanIdentityPublicKey fuzzes an enrolled key. Properties: it
// never panics; it accepts only a key whose canonical DER is the input; an
// accepted Ed25519 key is of prime order (no small-order point); an
// accepted P-256 key is a point on the curve.
func FuzzParseNonHumanIdentityPublicKey(f *testing.F) {
	keys := newFuzzAssertionKeys(f)
	f.Add(fuzzPublicDER(f, keys.es256), false)
	f.Add(fuzzPublicDER(f, keys.eddsa), true)
	edPrefix := fuzzPublicDER(f, keys.eddsa)[:12]
	for _, small := range []string{"01", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "00", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"} {
		point := make([]byte, 32)
		raw, _ := hex.DecodeString(small)
		copy(point, raw)
		f.Add(append(bytes.Clone(edPrefix), point...), true)
	}
	offCurve := fuzzPublicDER(f, keys.es256)
	offCurve[len(offCurve)-1] ^= 1
	f.Add(offCurve, false)
	f.Add([]byte{}, false)
	f.Add([]byte{0x30, 0x80, 0x00, 0x00}, true)

	f.Fuzz(func(t *testing.T, der []byte, eddsa bool) {
		alg := NonHumanIdentityAlgES256
		if eddsa {
			alg = NonHumanIdentityAlgEdDSA
		}
		public, err := ParseNonHumanIdentityPublicKey(der, alg)
		if err != nil {
			if public != nil || !errors.Is(err, ErrNonHumanIdentityPublicKey) {
				t.Fatalf("a refusal with a key, or of another kind: %v, %v", public, err)
			}
			return
		}
		canonical, err := x509.MarshalPKIXPublicKey(public)
		if err != nil || !bytes.Equal(canonical, der) {
			t.Fatalf("accepted a non-canonical encoding: %x", der)
		}
		switch key := public.(type) {
		case ed25519.PublicKey:
			if !eddsa {
				t.Fatalf("an Ed25519 key accepted as ES256")
			}
			point, err := new(edwards25519.Point).SetBytes(key)
			if err != nil || !bytes.Equal(point.Bytes(), key) {
				t.Fatalf("accepted a non-canonical Ed25519 point: %x", key)
			}
			if new(edwards25519.Point).MultByCofactor(point).Equal(edwards25519.NewIdentityPoint()) == 1 {
				t.Fatalf("accepted a small-order Ed25519 point: %x", key)
			}
		case *ecdsa.PublicKey:
			if eddsa || key.Curve != elliptic.P256() {
				t.Fatalf("accepted a key of another algorithm or curve")
			}
			point, err := key.Bytes()
			if err != nil {
				t.Fatalf("point: %v", err)
			}
			if _, err := ecdh.P256().NewPublicKey(point); err != nil {
				t.Fatalf("accepted a point that is not on P-256: %x", point)
			}
		default:
			t.Fatalf("accepted a %T", public)
		}
	})
}

// FuzzNonHumanIdentityAssertionMembers fuzzes the strict walk of a header,
// claims or new_key object. Properties: it never panics; it admits only one
// JSON object whose member names are allowed, exact and unique (the
// reference); and a decodeStrict it admits fills the same strings the
// reference reads.
func FuzzNonHumanIdentityAssertionMembers(f *testing.F) {
	f.Add([]byte(`{"alg":"ES256","kid":"k","typ":"t"}`), uint8(0))
	f.Add([]byte(`{"alg":"none","alg":"ES256"}`), uint8(0))
	f.Add([]byte(`{"ALG":"none","alg":"ES256"}`), uint8(0))
	f.Add([]byte(`{"alg":"x","alg":"y"}`), uint8(0))
	f.Add([]byte(`{"iss":"a","sub":"a","aud":["x"],"iat":1,"exp":2,"jti":"j"}`), uint8(1))
	f.Add([]byte(`{"sub":"a"}{"sub":"b"}`), uint8(1))
	f.Add([]byte(`{"name":"n","alg":"EdDSA","public_key":"AA"}`), uint8(2))
	f.Add([]byte(" \t{\"kid\":\"k\"} \n"), uint8(0))

	f.Fuzz(func(t *testing.T, data []byte, which uint8) {
		allowed := [][]string{assertionHeaderMembers, assertionClaimMembers, assertionNewKeyMembers}[which%3]
		err := requireExactMembers(data, allowed)
		want := referenceObject(data, allowed...)
		if err == nil && want == nil {
			t.Fatalf("admitted what the reference refuses: %q", data)
		}
		if err != nil || which%3 != 0 {
			return
		}
		var header assertionHeader
		if err := decodeStrict(data, allowed, &header); err != nil {
			return
		}
		for name, got := range map[string]string{"alg": header.Alg, "kid": header.Kid, "typ": header.Typ} {
			if raw, present := want[name]; present {
				if ref, ok := referenceString(raw); ok && ref != got {
					t.Fatalf("%s reads %q, the reference %q: %q", name, got, ref, data)
				}
			}
		}
	})
}
