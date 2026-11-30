package jwt

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

const testAssertionAudience = "https://id.example.test/projects/acme"

type testAssertionKey struct {
	signer crypto.Signer
	der    []byte
	alg    string
}

func newTestAssertionKeys(t *testing.T) []testAssertionKey {
	t.Helper()
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var keys []testAssertionKey
	for _, k := range []struct {
		signer crypto.Signer
		alg    string
	}{{ec, NonHumanIdentityAlgES256}, {ed, NonHumanIdentityAlgEdDSA}} {
		der, err := x509.MarshalPKIXPublicKey(k.signer.Public())
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, testAssertionKey{k.signer, der, k.alg})
	}
	return keys
}

func testAssertion(typ string) *NonHumanIdentityAssertion {
	return &NonHumanIdentityAssertion{
		Type: typ, KeyID: "key-1", Issuer: "nhi-1", Subject: "nhi-1",
		Audience: testAssertionAudience, IssuedAt: 1_800_000_000, ExpiresAt: 1_800_000_060,
		JWTID: strings.Repeat("A", 22),
	}
}

func signTestAssertion(t *testing.T, a *NonHumanIdentityAssertion, key crypto.Signer) string {
	t.Helper()
	compact, err := SignNonHumanIdentityAssertion(a, key)
	if err != nil {
		t.Fatal(err)
	}
	return compact
}

func TestNonHumanIdentityAssertionRoundTrip(t *testing.T) {
	for _, key := range newTestAssertionKeys(t) {
		t.Run(key.alg, func(t *testing.T) {
			a := testAssertion(NonHumanIdentityAssertionType)
			a.Tenant, a.NotBefore = "tenant-1", a.IssuedAt
			compact := signTestAssertion(t, a, key.signer)
			read, err := ReadNonHumanIdentityAssertion(compact)
			if err != nil || read.Subject != "nhi-1" || read.KeyID != "key-1" {
				t.Fatalf("read: %+v, %v", read, err)
			}
			got, err := VerifyNonHumanIdentityAssertion(compact, NonHumanIdentityAssertionType, testAssertionAudience, key.der, key.alg)
			if err != nil {
				t.Fatal(err)
			}
			if got.Tenant != "tenant-1" || got.JWTID != a.JWTID || got.ExpiresAt != a.ExpiresAt || got.NotBefore != a.NotBefore {
				t.Fatalf("claims: %+v", got)
			}
		})
	}
}

func TestNonHumanIdentityRotationRoundTrip(t *testing.T) {
	keys := newTestAssertionKeys(t)
	a := testAssertion(NonHumanIdentityRotationType)
	a.NewKey = &NonHumanIdentityNewKey{Name: "next", Algorithm: NonHumanIdentityAlgEdDSA, PublicKey: keys[1].der}
	compact := signTestAssertion(t, a, keys[0].signer)
	got, err := VerifyNonHumanIdentityAssertion(compact, NonHumanIdentityRotationType, testAssertionAudience, keys[0].der, keys[0].alg)
	if err != nil {
		t.Fatal(err)
	}
	if got.NewKey == nil || string(got.NewKey.PublicKey) != string(keys[1].der) || got.NewKey.Name != "next" {
		t.Fatalf("new key: %+v", got.NewKey)
	}
	// A rotation is never accepted as a sign-in, nor a sign-in as a rotation.
	if _, err := VerifyNonHumanIdentityAssertion(compact, NonHumanIdentityAssertionType, testAssertionAudience, keys[0].der, keys[0].alg); !errors.Is(err, ErrNonHumanIdentityAssertion) {
		t.Fatalf("rotation verified as a sign-in: %v", err)
	}
	signIn := signTestAssertion(t, testAssertion(NonHumanIdentityAssertionType), keys[0].signer)
	if _, err := VerifyNonHumanIdentityAssertion(signIn, NonHumanIdentityRotationType, testAssertionAudience, keys[0].der, keys[0].alg); !errors.Is(err, ErrNonHumanIdentityAssertion) {
		t.Fatalf("sign-in verified as a rotation: %v", err)
	}
}

// encodeRaw builds a compact JWS from a raw header and claims, signed by key.
func encodeRaw(t *testing.T, header, claims string, key crypto.Signer) string {
	t.Helper()
	input := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString([]byte(claims))
	signature, err := signAssertionInput(key, []byte(input))
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func TestNonHumanIdentityAssertionRefusals(t *testing.T) {
	keys := newTestAssertionKeys(t)
	ec, ed := keys[0], keys[1]
	valid := `{"iss":"nhi-1","sub":"nhi-1","aud":"` + testAssertionAudience + `","iat":1800000000,"exp":1800000060,"jti":"` + strings.Repeat("A", 22) + `"}`
	header := `{"alg":"ES256","kid":"key-1","typ":"non-human-identity-assertion+jwt"}`
	withClaim := func(replace, by string) string { return strings.Replace(valid, replace, by, 1) }
	cases := []struct {
		name    string
		compact string
		key     testAssertionKey
	}{
		{"alg none", encodeRaw(t, `{"alg":"none","kid":"key-1","typ":"non-human-identity-assertion+jwt"}`, valid, ec.signer), ec},
		{"alg HS256", encodeRaw(t, `{"alg":"HS256","kid":"key-1","typ":"non-human-identity-assertion+jwt"}`, valid, ec.signer), ec},
		{"alg of another key", encodeRaw(t, `{"alg":"EdDSA","kid":"key-1","typ":"non-human-identity-assertion+jwt"}`, valid, ed.signer), ec},
		{"typ missing", encodeRaw(t, `{"alg":"ES256","kid":"key-1"}`, valid, ec.signer), ec},
		{"typ JWT", encodeRaw(t, `{"alg":"ES256","kid":"key-1","typ":"JWT"}`, valid, ec.signer), ec},
		{"no kid", encodeRaw(t, `{"alg":"ES256","typ":"non-human-identity-assertion+jwt"}`, valid, ec.signer), ec},
		{"extra header", encodeRaw(t, `{"alg":"ES256","kid":"key-1","typ":"non-human-identity-assertion+jwt","jwk":{}}`, valid, ec.signer), ec},
		{"crit header", encodeRaw(t, `{"alg":"ES256","kid":"key-1","typ":"non-human-identity-assertion+jwt","crit":["x"]}`, valid, ec.signer), ec},
		{"signed by another key", encodeRaw(t, header, valid, mustOtherKey(t)), ec},
		{"iss differs", encodeRaw(t, header, withClaim(`"iss":"nhi-1"`, `"iss":"nhi-2"`), ec.signer), ec},
		{"sub empty", encodeRaw(t, header, withClaim(`"iss":"nhi-1","sub":"nhi-1"`, `"iss":"","sub":""`), ec.signer), ec},
		{"aud other project", encodeRaw(t, header, withClaim(testAssertionAudience, "https://id.example.test/projects/other"), ec.signer), ec},
		{"aud two values", encodeRaw(t, header, withClaim(`"aud":"`+testAssertionAudience+`"`, `"aud":["`+testAssertionAudience+`","x"]`), ec.signer), ec},
		{"exp too far", encodeRaw(t, header, withClaim(`"exp":1800000060`, `"exp":1800000061`), ec.signer), ec},
		{"exp before iat", encodeRaw(t, header, withClaim(`"exp":1800000060`, `"exp":1800000000`), ec.signer), ec},
		{"iat fraction", encodeRaw(t, header, withClaim(`"iat":1800000000`, `"iat":1800000000.5`), ec.signer), ec},
		{"iat string", encodeRaw(t, header, withClaim(`"iat":1800000000`, `"iat":"1800000000"`), ec.signer), ec},
		{"no iat", encodeRaw(t, header, withClaim(`"iat":1800000000,`, ``), ec.signer), ec},
		{"jti short", encodeRaw(t, header, withClaim(strings.Repeat("A", 22), strings.Repeat("A", 21)), ec.signer), ec},
		{"jti alphabet", encodeRaw(t, header, withClaim(strings.Repeat("A", 22), strings.Repeat("A", 21)+"="), ec.signer), ec},
		{"unknown claim", encodeRaw(t, header, withClaim(`"iss"`, `"scope":"admin","iss"`), ec.signer), ec},
		{"new_key on assertion", encodeRaw(t, header, withClaim(`"iss"`, `"new_key":{"name":"x","alg":"EdDSA","public_key":"AA"},"iss"`), ec.signer), ec},
		{"renewal names tenant", encodeRaw(t, header, withClaim(`"iss"`, `"sid":"s","tenant":"t","iss"`), ec.signer), ec},
		{"trailing claims", encodeRaw(t, header, valid+`{}`, ec.signer), ec},
		{"two segments", "a.b", ec},
		{"padded base64", strings.Replace(encodeRaw(t, header, valid, ec.signer), ".", "=.", 1), ec},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := VerifyNonHumanIdentityAssertion(c.compact, NonHumanIdentityAssertionType, testAssertionAudience, c.key.der, c.key.alg); !errors.Is(err, ErrNonHumanIdentityAssertion) {
				t.Fatalf("accepted, or refused wrongly: %v", err)
			}
		})
	}
	if _, err := VerifyNonHumanIdentityAssertion(encodeRaw(t, header, valid, ec.signer), NonHumanIdentityAssertionType, testAssertionAudience, ec.der, ec.alg); err != nil {
		t.Fatalf("the valid control was refused: %v", err)
	}
}

func mustOtherKey(t *testing.T) crypto.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestParseNonHumanIdentityPublicKey(t *testing.T) {
	keys := newTestAssertionKeys(t)
	ec, ed := keys[0], keys[1]
	if _, err := ParseNonHumanIdentityPublicKey(ec.der, NonHumanIdentityAlgES256); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseNonHumanIdentityPublicKey(ed.der, NonHumanIdentityAlgEdDSA); err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384DER, _ := x509.MarshalPKIXPublicKey(p384.Public())
	trailing := append(append([]byte{}, ec.der...), 0)
	for name, c := range map[string]struct {
		der []byte
		alg string
	}{
		"es256 key as eddsa":  {ec.der, NonHumanIdentityAlgEdDSA},
		"eddsa key as es256":  {ed.der, NonHumanIdentityAlgES256},
		"p-384":               {p384DER, NonHumanIdentityAlgES256},
		"trailing byte":       {trailing, NonHumanIdentityAlgES256},
		"garbage":             {[]byte("not a key"), NonHumanIdentityAlgES256},
		"unknown algorithm":   {ec.der, "RS256"},
		"empty":               {nil, NonHumanIdentityAlgEdDSA},
		"raw ed25519 no spki": {[]byte(ed.signer.Public().(ed25519.PublicKey)), NonHumanIdentityAlgEdDSA},
	} {
		if _, err := ParseNonHumanIdentityPublicKey(c.der, c.alg); !errors.Is(err, ErrNonHumanIdentityPublicKey) {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
}

func TestNonHumanIdentityJTIAndAudience(t *testing.T) {
	jti, err := NewNonHumanIdentityJTI()
	if err != nil || !nonHumanIdentityJTI.MatchString(jti) {
		t.Fatalf("jti %q: %v", jti, err)
	}
	if got := NonHumanIdentityAudience("https://id.example.test", "acme"); got != testAssertionAudience {
		t.Fatalf("audience %q", got)
	}
	var claims map[string]any
	compact := signTestAssertion(t, testAssertion(NonHumanIdentityAssertionType), newTestAssertionKeys(t)[1].signer)
	payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(compact, ".")[1])
	if err := json.Unmarshal(payload, &claims); err != nil || claims["aud"] != testAssertionAudience {
		t.Fatalf("aud claim: %v %v", claims["aud"], err)
	}
}
