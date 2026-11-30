package jwt_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// Attack vectors against enrollment's parsing of a public key (ADR-0025 §3,
// guardrail G1): the key a human pastes is the only thing that will ever
// decide who signs in as the identity, so a key that is not exactly a valid
// P-256 or Ed25519 public key, in its one canonical DER encoding and of the
// algorithm it is enrolled for, is refused.

// parseEnrolledPublicKey is the one call into the parser that enrollment and
// rotation use: alg is the JOSE name the key is enrolled for, der what the
// caller sent. A refusal is ErrNonHumanIdentityPublicKey.
func parseEnrolledPublicKey(t *testing.T, alg string, der []byte) error {
	t.Helper()
	_, err := jwt.ParseNonHumanIdentityPublicKey(der, alg)
	if err != nil {
		require.ErrorIs(t, err, jwt.ErrNonHumanIdentityPublicKey)
	}
	return err
}

type keyVector struct {
	name   string
	alg    string
	der    func(t *testing.T) []byte
	sanity func(t *testing.T, der []byte)
}

func runKeyVectors(t *testing.T, accept bool, vectors []keyVector) {
	t.Helper()
	for _, v := range vectors {
		t.Run(v.alg+"/"+v.name, func(t *testing.T) {
			t.Helper()
			der := v.der(t)
			if v.sanity != nil {
				v.sanity(t, der)
			}
			err := parseEnrolledPublicKey(t, v.alg, der)
			if accept {
				require.NoError(t, err)
				return
			}
			require.Error(t, err, "enrollment accepted %s", v.name)
		})
	}
}

func TestEnrolledPublicKey_CanonicalKeysAreAccepted(t *testing.T) {
	runKeyVectors(t, true, []keyVector{
		{name: "p256", alg: jwttest.AssertionAlgES256, der: func(t *testing.T) []byte { t.Helper(); return jwttest.NewES256AssertionKey(t, "k").PublicKeyDER }},
		{name: "ed25519", alg: jwttest.AssertionAlgEdDSA, der: func(t *testing.T) []byte { t.Helper(); return jwttest.NewEdDSAAssertionKey(t, "k").PublicKeyDER }},
	})
}

// spki is the SubjectPublicKeyInfo of RFC 5280, built field by field so a
// vector can put anything in any of them.
type spki struct {
	Algorithm pkixAlgorithm
	PublicKey asn1.BitString
}

type pkixAlgorithm struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

var (
	oidECPublicKey = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidP256        = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	oidSecp256k1   = asn1.ObjectIdentifier{1, 3, 132, 0, 10}
	oidEd25519     = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidX25519      = asn1.ObjectIdentifier{1, 3, 101, 110}
)

func ecSPKI(t *testing.T, curve asn1.ObjectIdentifier, point []byte) []byte {
	t.Helper()
	params, err := asn1.Marshal(curve)
	require.NoError(t, err)
	der, err := asn1.Marshal(spki{
		Algorithm: pkixAlgorithm{Algorithm: oidECPublicKey, Parameters: asn1.RawValue{FullBytes: params}},
		PublicKey: asn1.BitString{Bytes: point, BitLength: 8 * len(point)},
	})
	require.NoError(t, err)
	return der
}

func edSPKI(t *testing.T, oid asn1.ObjectIdentifier, key []byte, params []byte) []byte {
	t.Helper()
	alg := pkixAlgorithm{Algorithm: oid}
	if params != nil {
		alg.Parameters = asn1.RawValue{FullBytes: params}
	}
	der, err := asn1.Marshal(spki{Algorithm: alg, PublicKey: asn1.BitString{Bytes: key, BitLength: 8 * len(key)}})
	require.NoError(t, err)
	return der
}

func p256Point(t *testing.T) []byte {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	public, err := private.PublicKey.ECDH()
	require.NoError(t, err)
	return public.Bytes()
}

func requireNotACurvePoint(t *testing.T, der []byte) {
	t.Helper()
	var parsed spki
	_, err := asn1.Unmarshal(der, &parsed)
	require.NoError(t, err)
	_, err = ecdh.P256().NewPublicKey(parsed.PublicKey.Bytes)
	require.Error(t, err, "the vector's point must not be a valid P-256 point")
}

func TestEnrolledPublicKey_InvalidP256KeysAreRefused(t *testing.T) {
	es := jwttest.AssertionAlgES256
	runKeyVectors(t, false, []keyVector{
		{name: "point_not_on_the_curve", alg: es, der: func(t *testing.T) []byte {
			t.Helper()
			point := p256Point(t)
			point[64] ^= 0x01
			return ecSPKI(t, oidP256, point)
		}, sanity: requireNotACurvePoint},
		{name: "point_at_infinity", alg: es, der: func(t *testing.T) []byte { t.Helper(); return ecSPKI(t, oidP256, []byte{0x00}) }},
		{name: "all_zero_point", alg: es, der: func(t *testing.T) []byte {
			t.Helper()
			point := make([]byte, 65)
			point[0] = 0x04
			return ecSPKI(t, oidP256, point)
		}, sanity: requireNotACurvePoint},
		{name: "coordinate_equal_to_the_field_prime", alg: es, der: func(t *testing.T) []byte {
			t.Helper()
			point := p256Point(t)
			copy(point[1:33], elliptic.P256().Params().P.FillBytes(make([]byte, 32)))
			return ecSPKI(t, oidP256, point)
		}, sanity: requireNotACurvePoint},
		{name: "compressed_point", alg: es, der: func(t *testing.T) []byte {
			t.Helper()
			point := p256Point(t)
			return ecSPKI(t, oidP256, append([]byte{0x02 | point[64]&1}, point[1:33]...))
		}},
		{name: "hybrid_point", alg: es, der: func(t *testing.T) []byte {
			t.Helper()
			point := p256Point(t)
			point[0] = 0x06 | point[64]&1
			return ecSPKI(t, oidP256, point)
		}},
		{name: "secp256k1_curve", alg: es, der: func(t *testing.T) []byte { t.Helper(); return ecSPKI(t, oidSecp256k1, p256Point(t)) }},
		{name: "ec_key_without_curve_parameters", alg: es, der: func(t *testing.T) []byte {
			t.Helper()
			point := p256Point(t)
			der, err := asn1.Marshal(spki{Algorithm: pkixAlgorithm{Algorithm: oidECPublicKey}, PublicKey: asn1.BitString{Bytes: point, BitLength: 520}})
			require.NoError(t, err)
			return der
		}},
		{name: "p384_key", alg: es, der: func(t *testing.T) []byte { t.Helper(); return marshalECKey(t, elliptic.P384()) }},
		{name: "p521_key", alg: es, der: func(t *testing.T) []byte { t.Helper(); return marshalECKey(t, elliptic.P521()) }},
		{name: "rsa_key", alg: es, der: rsaKeyDER},
		{name: "ed25519_key", alg: es, der: func(t *testing.T) []byte { t.Helper(); return jwttest.NewEdDSAAssertionKey(t, "k").PublicKeyDER }},
	})
}

func TestEnrolledPublicKey_InvalidEd25519KeysAreRefused(t *testing.T) {
	ed := jwttest.AssertionAlgEdDSA
	key := func(t *testing.T) []byte {
		t.Helper()
		public, _, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		return public
	}
	runKeyVectors(t, false, []keyVector{
		{name: "31_byte_key", alg: ed, der: func(t *testing.T) []byte { t.Helper(); return edSPKI(t, oidEd25519, key(t)[:31], nil) }},
		{name: "33_byte_key", alg: ed, der: func(t *testing.T) []byte { t.Helper(); return edSPKI(t, oidEd25519, append(key(t), 0), nil) }},
		{name: "empty_key", alg: ed, der: func(t *testing.T) []byte { t.Helper(); return edSPKI(t, oidEd25519, nil, nil) }},
		{name: "parameters_present", alg: ed, der: func(t *testing.T) []byte { t.Helper(); return edSPKI(t, oidEd25519, key(t), []byte{0x05, 0x00}) }},
		{name: "x25519_key", alg: ed, der: func(t *testing.T) []byte { t.Helper(); return edSPKI(t, oidX25519, key(t), nil) }},
		{name: "non_canonical_y_at_the_field_prime", alg: ed, der: func(t *testing.T) []byte {
			t.Helper()
			return edSPKI(t, oidEd25519, mustHex(t, "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), nil)
		}},
		{name: "identity_with_the_sign_bit_set", alg: ed, der: func(t *testing.T) []byte {
			t.Helper()
			return edSPKI(t, oidEd25519, mustHex(t, "0100000000000000000000000000000000000000000000000000000000000080"), nil)
		}},
		{name: "p256_key", alg: ed, der: func(t *testing.T) []byte { t.Helper(); return jwttest.NewES256AssertionKey(t, "k").PublicKeyDER }},
		{name: "rsa_key", alg: ed, der: rsaKeyDER},
	})
}

// ed25519SmallOrderKeys are the canonical encodings of the eight points of
// small order. With one of them as the public key, the signature R =
// identity, S = 0 verifies for a large share of all messages (every message,
// for the identity itself) under RFC 8032's cofactorless check: a key that
// anyone can sign with, which a careless or malicious enrollment would turn
// into a public password for the identity.
var ed25519SmallOrderKeys = map[string]string{
	"order_1_identity": "0100000000000000000000000000000000000000000000000000000000000000",
	"order_2":          "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"order_4":          "0000000000000000000000000000000000000000000000000000000000000000",
	"order_4_negative": "0000000000000000000000000000000000000000000000000000000000000080",
	"order_8_a":        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
	"order_8_a_neg":    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
	"order_8_b":        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
	"order_8_b_neg":    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
}

func TestEnrolledPublicKey_SmallOrderEd25519KeysAreRefused(t *testing.T) {
	var vectors []keyVector
	for name, encoded := range ed25519SmallOrderKeys {
		vectors = append(vectors, keyVector{
			name: name, alg: jwttest.AssertionAlgEdDSA,
			der: func(t *testing.T) []byte { t.Helper(); return edSPKI(t, oidEd25519, mustHex(t, encoded), nil) },
			sanity: func(t *testing.T, _ []byte) {
				t.Helper()
				message, forged := forgeWithSmallOrderKey(mustHex(t, encoded))
				if !forged {
					t.Logf("crypto/ed25519 refuses forgeries under %s; enrollment must still refuse the key", name)
					return
				}
				t.Logf("crypto/ed25519 accepts a forged signature over %q under %s", message, name)
			},
		})
	}
	runKeyVectors(t, false, vectors)
}

// The identity point needs no search: every message verifies. This pins the
// reason the vectors above exist against the verifier the server signs in
// with, so a change of library that closes the hole is seen too.
func TestEd25519_IdentityKeyAcceptsAForgeryForAnyMessage(t *testing.T) {
	identity := ed25519.PublicKey(mustHex(t, ed25519SmallOrderKeys["order_1_identity"]))
	forged := append(mustHex(t, ed25519SmallOrderKeys["order_1_identity"]), make([]byte, 32)...)
	if !ed25519.Verify(identity, []byte("sign in as anyone"), forged) {
		t.Skip("crypto/ed25519 refuses small-order public keys; enrollment's refusal is then defence in depth")
	}
	t.Log("crypto/ed25519 verifies R=identity, S=0 under the identity key: enrollment must refuse small-order keys")
}

// The whole attack through this package: a small-order key passes
// enrollment's parser, and an assertion nobody signed passes the verifier
// under it. Either refusal closes it; neither may be missing.
func TestNonHumanIdentityAssertion_SmallOrderKeyAdmitsNoForgery(t *testing.T) {
	identity := mustHex(t, ed25519SmallOrderKeys["order_1_identity"])
	der := edSPKI(t, oidEd25519, identity, nil)
	if _, err := jwt.ParseNonHumanIdentityPublicKey(der, jwt.NonHumanIdentityAlgEdDSA); err != nil {
		return
	}
	audience := jwttest.NonHumanIdentityAudience(assertionIssuer, assertionProject)
	a := jwttest.NewAssertion(&jwttest.AssertionKey{ID: "key-1", Algorithm: jwttest.AssertionAlgEdDSA}, jwttest.NonHumanIdentityAssertionType, assertionIdentity, audience, time.Now())
	forged := a.SigningInput(t) + "." + base64.RawURLEncoding.EncodeToString(append(bytes.Clone(identity), make([]byte, 32)...))
	_, err := jwt.VerifyNonHumanIdentityAssertion(forged, jwt.NonHumanIdentityAssertionType, audience, der, jwt.NonHumanIdentityAlgEdDSA)
	require.Error(t, err, "an assertion signed by nobody verified under an enrolled small-order key")
}

// forgeWithSmallOrderKey looks for a message whose signature R = identity,
// S = 0 verifies under public, as it does whenever [k]A is the identity.
func forgeWithSmallOrderKey(public []byte) (string, bool) {
	identity := append([]byte{0x01}, make([]byte, 31)...)
	signature := append(bytes.Clone(identity), make([]byte, 32)...)
	for i := range 256 {
		message := fmt.Sprintf("forged sign-in %d", i)
		if ed25519.Verify(public, []byte(message), signature) {
			return message, true
		}
	}
	return "", false
}

func TestEnrolledPublicKey_NonCanonicalEncodingsAreRefused(t *testing.T) {
	var vectors []keyVector
	for _, alg := range []string{jwttest.AssertionAlgES256, jwttest.AssertionAlgEdDSA} {
		valid := func(t *testing.T) []byte {
			t.Helper()
			if alg == jwttest.AssertionAlgES256 {
				return jwttest.NewES256AssertionKey(t, "k").PublicKeyDER
			}
			return jwttest.NewEdDSAAssertionKey(t, "k").PublicKeyDER
		}
		vectors = append(vectors,
			keyVector{name: "empty", alg: alg, der: func(*testing.T) []byte { return nil }},
			keyVector{name: "garbage", alg: alg, der: func(*testing.T) []byte { return []byte("not a key") }},
			keyVector{name: "trailing_byte", alg: alg, der: func(t *testing.T) []byte { t.Helper(); return append(valid(t), 0x00) }},
			keyVector{name: "long_form_outer_length", alg: alg, der: func(t *testing.T) []byte {
				t.Helper()
				der := valid(t)
				require.Less(t, int(der[1]), 0x80, "the canonical outer length is short-form")
				return append([]byte{0x30, 0x81, der[1]}, der[2:]...)
			}},
			keyVector{name: "indefinite_outer_length", alg: alg, der: func(t *testing.T) []byte {
				t.Helper()
				der := valid(t)
				return append(append([]byte{0x30, 0x80}, der[2:]...), 0x00, 0x00)
			}},
			keyVector{name: "pem_text", alg: alg, der: func(t *testing.T) []byte {
				t.Helper()
				return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: valid(t)})
			}},
			keyVector{name: "jwk_json", alg: alg, der: func(t *testing.T) []byte {
				t.Helper()
				var key *jwttest.AssertionKey
				if alg == jwttest.AssertionAlgES256 {
					key = jwttest.NewES256AssertionKey(t, "k")
				} else {
					key = jwttest.NewEdDSAAssertionKey(t, "k")
				}
				out, err := json.Marshal(publicJWK(t, key))
				require.NoError(t, err)
				return out
			}},
			// A private key is never stored (G1), even when a human pastes
			// the wrong half.
			keyVector{name: "pkcs8_private_key", alg: alg, der: func(t *testing.T) []byte {
				t.Helper()
				var key *jwttest.AssertionKey
				if alg == jwttest.AssertionAlgES256 {
					key = jwttest.NewES256AssertionKey(t, "k")
				} else {
					key = jwttest.NewEdDSAAssertionKey(t, "k")
				}
				der, err := x509.MarshalPKCS8PrivateKey(key.Private)
				require.NoError(t, err)
				return der
			}, sanity: func(t *testing.T, der []byte) {
				t.Helper()
				_, err := x509.ParsePKCS8PrivateKey(der)
				require.NoError(t, err, "the vector is a real private key")
			}},
		)
	}
	runKeyVectors(t, false, vectors)
}

func marshalECKey(t *testing.T, curve elliptic.Curve) []byte {
	t.Helper()
	private, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	require.NoError(t, err)
	return der
}

func rsaKeyDER(t *testing.T) []byte {
	t.Helper()
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	require.NoError(t, err)
	return der
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}
