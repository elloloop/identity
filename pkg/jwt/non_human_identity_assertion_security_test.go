package jwt_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"hash"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// Attack vectors against the verifier of a non-human identity's assertion
// (ADR-0025 §6, guardrail G3). Every vector is built from a well-formed
// assertion by changing one thing, and most carry a sanity check that runs
// today and proves the vector is the attack it is named for (a high-S
// signature really verifies, a non-canonical one really does not), so a
// refusal later proves the rule and not a broken vector.
//
// The window on the clock and the one-time jti are judged by the store
// (internal/service's security tests and the conformance suite cover them);
// what is here is what a verifier decides from the token and the key alone.

// assertionCheck is what the verifier is told besides the token: the type it
// expects, the one audience, and the key the kid resolved to as it was
// enrolled. Which identity that key belongs to, and whether it is the kid's,
// is the caller's to check (the service suite covers both).
type assertionCheck struct {
	Type     string
	Audience string
	Key      *jwttest.AssertionKey
}

// verifyNonHumanIdentityAssertion is the one call into the verifier. A
// refusal must wrap ErrNonHumanIdentityAssertion, so a caller can tell a
// refused assertion from a fault.
func verifyNonHumanIdentityAssertion(t *testing.T, token string, check assertionCheck) error {
	t.Helper()
	_, err := jwt.VerifyNonHumanIdentityAssertion(token, check.Type, check.Audience, check.Key.PublicKeyDER, check.Key.Algorithm)
	if err != nil {
		require.ErrorIs(t, err, jwt.ErrNonHumanIdentityAssertion)
	}
	return err
}

const (
	assertionIssuer   = "https://identity.example.test"
	assertionProject  = "proj-acme"
	assertionIdentity = "nhi-build-runner"
	otherIdentity     = "nhi-other"
)

type assertionFixture struct {
	key      *jwttest.AssertionKey
	attacker *jwttest.AssertionKey
	now      time.Time
}

func (f *assertionFixture) audience() string {
	return jwttest.NonHumanIdentityAudience(assertionIssuer, assertionProject)
}

func (f *assertionFixture) valid() *jwttest.Assertion {
	return jwttest.NewAssertion(f.key, jwttest.NonHumanIdentityAssertionType, assertionIdentity, f.audience(), f.now)
}

func (f *assertionFixture) check(typ string) assertionCheck {
	return assertionCheck{Type: typ, Audience: f.audience(), Key: f.key}
}

// signed is the valid assertion after edit, signed by the enrolled key.
func (f *assertionFixture) signed(t *testing.T, edit func(a *jwttest.Assertion)) string {
	t.Helper()
	a := f.valid()
	if edit != nil {
		edit(a)
	}
	return f.key.Sign(t, a)
}

type assertionVector struct {
	name string
	// only limits the vector to one algorithm; empty runs it for both.
	only string
	// expect is the type the verifier is told to expect; empty is the
	// sign-in type.
	expect string
	token  func(t *testing.T, f *assertionFixture) string
	// sanity, when set, runs before the verifier and proves the vector.
	sanity func(t *testing.T, f *assertionFixture, token string)
}

func runAssertionVectors(t *testing.T, accept bool, vectors []assertionVector) {
	t.Helper()
	for _, alg := range []string{jwttest.AssertionAlgES256, jwttest.AssertionAlgEdDSA} {
		for _, v := range vectors {
			if v.only != "" && v.only != alg {
				continue
			}
			t.Run(alg+"/"+v.name, func(t *testing.T) {
				t.Helper()
				f := newAssertionFixture(t, alg)
				token := v.token(t, f)
				if v.sanity != nil {
					v.sanity(t, f, token)
				}
				expect := v.expect
				if expect == "" {
					expect = jwttest.NonHumanIdentityAssertionType
				}
				err := verifyNonHumanIdentityAssertion(t, token, f.check(expect))
				if accept {
					require.NoError(t, err, "a well-formed assertion must be accepted")
					return
				}
				require.Error(t, err, "the verifier accepted %s", v.name)
			})
		}
	}
}

func newAssertionFixture(t *testing.T, alg string) *assertionFixture {
	t.Helper()
	f := &assertionFixture{now: time.Now().Truncate(time.Second)}
	if alg == jwttest.AssertionAlgES256 {
		f.key, f.attacker = jwttest.NewES256AssertionKey(t, "key-1"), jwttest.NewES256AssertionKey(t, "key-1")
	} else {
		f.key, f.attacker = jwttest.NewEdDSAAssertionKey(t, "key-1"), jwttest.NewEdDSAAssertionKey(t, "key-1")
	}
	return f
}

// ── Positive controls ──────────────────────────────────────────────────

func TestNonHumanIdentityAssertion_WellFormedIsAccepted(t *testing.T) {
	runAssertionVectors(t, true, []assertionVector{
		{name: "valid", token: func(t *testing.T, f *assertionFixture) string { t.Helper(); return f.signed(t, nil) }},
		{name: "aud_array_of_one", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			return f.signed(t, func(a *jwttest.Assertion) { a.Claims["aud"] = []string{f.audience()} })
		}},
		{name: "exp_exactly_60s_after_iat", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			return f.signed(t, func(a *jwttest.Assertion) { a.Claims["exp"] = f.now.Add(60 * time.Second).Unix() })
		}},
		{name: "jti_of_22_characters", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			return f.signed(t, func(a *jwttest.Assertion) {
				a.Claims["jti"] = strings.Repeat("A", jwttest.NonHumanIdentityJTIMinLength)
			})
		}},
		{name: "jti_of_128_characters", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			return f.signed(t, func(a *jwttest.Assertion) { a.Claims["jti"] = strings.Repeat("a-_9", 32) })
		}},
		{name: "nbf_at_iat", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			return f.signed(t, func(a *jwttest.Assertion) { a.Claims["nbf"] = f.now.Unix() })
		}},
		{name: "rotation_type_when_rotation_expected", expect: jwttest.NonHumanIdentityRotationType, token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			return f.signed(t, func(a *jwttest.Assertion) {
				a.Header["typ"] = jwttest.NonHumanIdentityRotationType
				a.Claims["new_key"] = newKeyClaim(t, jwttest.NewEdDSAAssertionKey(t, "key-2"))
			})
		}},
	})
}

// newKeyClaim is a rotation's new_key naming next.
func newKeyClaim(t *testing.T, next *jwttest.AssertionKey) map[string]any {
	t.Helper()
	return map[string]any{"name": "next", "alg": next.Algorithm, "public_key": base64.RawURLEncoding.EncodeToString(next.PublicKeyDER)}
}

// A high-S ECDSA signature is the same signature as its low-S twin under
// every ECDSA verifier, Go's included, and Go's signer produces either. So
// the verifier accepts both; what keeps the twin from being a second use is
// the jti, which the store refuses the second time (service suite:
// TestNonHumanIdentitySignIn_MalleatedSignatureIsAReplay).
func TestNonHumanIdentityAssertion_HighSTwinIsTheSameAssertion(t *testing.T) {
	runAssertionVectors(t, true, []assertionVector{{
		name: "high_s_twin", only: jwttest.AssertionAlgES256,
		token: func(t *testing.T, f *assertionFixture) string { t.Helper(); return highSTwin(t, f.signed(t, nil)) },
		sanity: func(t *testing.T, f *assertionFixture, token string) {
			t.Helper()
			require.True(t, es256Verifies(t, f.key, token), "the twin verifies under crypto/ecdsa")
		},
	}})
}

// ── Signatures ─────────────────────────────────────────────────────────

func TestNonHumanIdentityAssertion_ForgedSignaturesAreRefused(t *testing.T) {
	n := elliptic.P256().Params().N
	runAssertionVectors(t, false, []assertionVector{
		{name: "random_signature", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			junk := make([]byte, 64)
			_, _ = rand.Read(junk)
			return withSignature(f.signed(t, nil), junk)
		}},
		{name: "signed_by_another_key_with_the_same_kid", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			return f.attacker.Sign(t, f.valid())
		}},
		{name: "claims_swapped_after_signing", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			token := f.signed(t, nil)
			other := f.valid()
			other.Claims["sub"], other.Claims["iss"] = otherIdentity, otherIdentity
			parts := strings.Split(token, ".")
			parts[1] = jwttest.Segment(t, nil, other.Claims)
			return strings.Join(parts, ".")
		}},
		{name: "header_swapped_after_signing", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			token := f.signed(t, func(a *jwttest.Assertion) { a.Header["typ"] = jwttest.NonHumanIdentityRotationType })
			parts := strings.Split(token, ".")
			parts[0] = jwttest.Segment(t, nil, f.valid().Header)
			return strings.Join(parts, ".")
		}},
		{name: "empty_signature", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			return withSignature(f.signed(t, nil), nil)
		}},
		{name: "two_segments", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			return f.valid().SigningInput(t)
		}},
		{name: "signature_truncated_by_one_byte", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			sig := signatureOf(t, f.signed(t, nil))
			return withSignature(f.signed(t, nil), sig[:len(sig)-1])
		}},
		{name: "signature_extended_by_one_byte", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			token := f.signed(t, nil)
			return withSignature(token, append(signatureOf(t, token), 0))
		}},
		{name: "der_encoded_signature", only: jwttest.AssertionAlgES256, token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			token := f.signed(t, nil)
			r, s := splitES256(t, signatureOf(t, token))
			der, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
			require.NoError(t, err)
			return withSignature(token, der)
		}},
		{name: "zero_r_and_s", only: jwttest.AssertionAlgES256, token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			return withSignature(f.signed(t, nil), make([]byte, 64))
		}},
		{name: "r_equal_to_the_order", only: jwttest.AssertionAlgES256, token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			token := f.signed(t, nil)
			_, s := splitES256(t, signatureOf(t, token))
			return withSignature(token, jwttest.ES256Signature(n, s))
		}},
		{name: "s_plus_order_overflowing_32_bytes", only: jwttest.AssertionAlgES256, token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			token := f.signed(t, nil)
			r, s := splitES256(t, signatureOf(t, token))
			return withSignature(token, jwttest.ES256Signature(r, new(big.Int).Add(s, n)))
		}},
		{
			name: "non_canonical_s_plus_l", only: jwttest.AssertionAlgEdDSA,
			token: func(t *testing.T, f *assertionFixture) string {
				t.Helper()
				token := f.signed(t, nil)
				return withSignature(token, ed25519SPlusL(signatureOf(t, token)))
			},
			sanity: func(t *testing.T, f *assertionFixture, token string) {
				t.Helper()
				input, sig := signingInputOf(token), signatureOf(t, token)
				require.False(t, ed25519.Verify(f.key.Private.Public().(ed25519.PublicKey), []byte(input), sig), "crypto/ed25519 refuses S >= L")
			},
		},
		{
			name: "non_canonical_r_encoding", only: jwttest.AssertionAlgEdDSA,
			token: func(t *testing.T, f *assertionFixture) string {
				t.Helper()
				token := f.signed(t, nil)
				sig := signatureOf(t, token)
				sig[31] ^= 0x80 // the sign bit of R's x: a different point, or none
				return withSignature(token, sig)
			},
		},
	})
}

// ── Algorithms ─────────────────────────────────────────────────────────

func TestNonHumanIdentityAssertion_OnlyTheKeysAlgorithmIsAccepted(t *testing.T) {
	var vectors []assertionVector
	for _, alg := range []string{"none", "None", "NONE", "nOnE", ""} {
		vectors = append(vectors,
			assertionVector{name: "alg_" + alg + "_unsigned", token: unsignedWithAlg(alg)},
			assertionVector{name: "alg_" + alg + "_with_a_valid_signature", token: func(t *testing.T, f *assertionFixture) string {
				t.Helper()
				return f.signed(t, func(a *jwttest.Assertion) { a.Header["alg"] = alg })
			}},
		)
	}
	vectors = append(vectors, assertionVector{name: "alg_absent", token: func(t *testing.T, f *assertionFixture) string {
		t.Helper()
		return f.signed(t, func(a *jwttest.Assertion) { delete(a.Header, "alg") })
	}}, assertionVector{name: "alg_not_a_string", token: func(t *testing.T, f *assertionFixture) string {
		t.Helper()
		return f.signed(t, func(a *jwttest.Assertion) { a.Header["alg"] = 7 })
	}})
	// Algorithm confusion: HMAC keyed with what the verifier holds publicly.
	for _, hmacAlg := range []string{"HS256", "HS384", "HS512"} {
		for _, secret := range []string{"der", "pem", "raw_point"} {
			vectors = append(vectors, assertionVector{
				name: hmacAlg + "_keyed_with_the_public_key_" + secret,
				token: func(t *testing.T, f *assertionFixture) string {
					t.Helper()
					a := f.valid()
					a.Header["alg"] = hmacAlg
					input := a.SigningInput(t)
					return input + "." + base64.RawURLEncoding.EncodeToString(hmacSign(hmacAlg, publicSecret(t, f.key, secret), input))
				},
			})
		}
	}
	// Algorithms that are real, but not this key's.
	for _, other := range []string{"RS256", "PS256", "ES384", "ES512", "ES256K", "Ed25519", "Ed448", "es256", "eddsa", "ES256 ", "EdDSA\x00"} {
		vectors = append(vectors, assertionVector{name: "alg_" + strings.TrimSpace(strings.ReplaceAll(other, "\x00", "NUL")) + "_signed_by_the_key", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			return f.signed(t, func(a *jwttest.Assertion) { a.Header["alg"] = other })
		}})
	}
	vectors = append(vectors,
		assertionVector{name: "alg_names_the_other_algorithm_signed_by_the_key", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			return f.signed(t, func(a *jwttest.Assertion) { a.Header["alg"] = otherAlgorithm(f.key.Algorithm) })
		}},
		assertionVector{name: "alg_names_the_other_algorithm_signed_by_a_key_of_it", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			other := otherAlgorithmKey(t, f.key)
			a := f.valid()
			a.Header["alg"] = other.Algorithm
			return other.Sign(t, a)
		}},
	)
	runAssertionVectors(t, false, vectors)
}

// ── Explicit typing (RFC 8725 §3.11) ───────────────────────────────────

func TestNonHumanIdentityAssertion_TypeIsExplicitAndExact(t *testing.T) {
	setTyp := func(typ any) func(t *testing.T, f *assertionFixture) string {
		return func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			return f.signed(t, func(a *jwttest.Assertion) { a.Header["typ"] = typ })
		}
	}
	runAssertionVectors(t, false, []assertionVector{
		{name: "typ_absent", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			return f.signed(t, func(a *jwttest.Assertion) { delete(a.Header, "typ") })
		}},
		{name: "typ_JWT", token: setTyp("JWT")},
		{name: "typ_access_token", token: setTyp("at+jwt")},
		{name: "typ_empty", token: setTyp("")},
		{name: "typ_array", token: setTyp([]string{jwttest.NonHumanIdentityAssertionType})},
		{name: "typ_abbreviated", token: setTyp("nhi-assertion+jwt")},
		{name: "rotation_used_to_sign_in", token: setTyp(jwttest.NonHumanIdentityRotationType)},
		{name: "sign_in_used_to_rotate", expect: jwttest.NonHumanIdentityRotationType, token: setTyp(jwttest.NonHumanIdentityAssertionType)},
		{name: "nested_jwt_content_type", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			return f.signed(t, func(a *jwttest.Assertion) { a.Header["cty"] = "JWT" })
		}},
	})
}

// A human's access token is RS256, signed by identity's own key and typed
// for access: whatever its claims, it is not an assertion.
func TestNonHumanIdentityAssertion_HumanAccessTokenIsNotAnAssertion(t *testing.T) {
	f := newAssertionFixture(t, jwttest.AssertionAlgES256)
	signer := jwttest.NewSigner(t, "server-key")
	token, err := signer.SignAccessToken(context.Background(), jwt.Claims{
		Sub: assertionIdentity, Project: assertionProject, Issuer: assertionIssuer,
		Audience: []string{f.audience()}, Kind: "non_human",
	}, time.Minute)
	require.NoError(t, err)
	require.Error(t, verifyNonHumanIdentityAssertion(t, token, f.check(jwttest.NonHumanIdentityAssertionType)))
}

// The reverse: what a non-human identity can sign is never an access token,
// even naming the server's own kid and carrying an access token's claims.
// This runs against the access-token verifier that exists today.
func TestAccessTokenVerifier_RefusesWhatAnIdentityKeySigns(t *testing.T) {
	signer := jwttest.NewSigner(t, "server-key")
	for _, alg := range []string{jwttest.AssertionAlgES256, jwttest.AssertionAlgEdDSA} {
		t.Run(alg, func(t *testing.T) {
			t.Helper()
			f := newAssertionFixture(t, alg)
			a := f.valid()
			a.Header["kid"], a.Header["typ"] = signer.ActiveKID(), "at+jwt"
			a.Claims["project"], a.Claims["exp"] = assertionProject, time.Now().Add(time.Hour).Unix()
			_, err := jwt.VerifyAccessToken(f.key.Sign(t, a), signer, "", "", false)
			require.Error(t, err)
		})
	}
}

// ── Key identification and key injection ───────────────────────────────

func TestNonHumanIdentityAssertion_KeyComesOnlyFromEnrollment(t *testing.T) {
	// Each injection is signed by the attacker's key and names that key in
	// the header; the verifier must use the enrolled key or refuse.
	inject := func(name string, set func(t *testing.T, f *assertionFixture, a *jwttest.Assertion)) assertionVector {
		return assertionVector{name: name, token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			a := f.valid()
			set(t, f, a)
			return f.attacker.Sign(t, a)
		}}
	}
	runAssertionVectors(t, false, []assertionVector{
		{name: "kid_absent", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			return f.signed(t, func(a *jwttest.Assertion) { delete(a.Header, "kid") })
		}},
		{name: "kid_not_a_string", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			return f.signed(t, func(a *jwttest.Assertion) { a.Header["kid"] = 1 })
		}},
		inject("jwk_header", func(t *testing.T, f *assertionFixture, a *jwttest.Assertion) {
			t.Helper()
			a.Header["jwk"] = publicJWK(t, f.attacker)
		}),
		inject("jku_header", func(t *testing.T, f *assertionFixture, a *jwttest.Assertion) {
			t.Helper()
			a.Header["jku"] = "https://attacker.example.test/jwks.json"
		}),
		inject("x5u_header", func(t *testing.T, f *assertionFixture, a *jwttest.Assertion) {
			t.Helper()
			a.Header["x5u"] = "https://attacker.example.test/cert.pem"
		}),
		inject("x5c_header", func(t *testing.T, f *assertionFixture, a *jwttest.Assertion) {
			t.Helper()
			a.Header["x5c"] = []string{selfSignedCertificate(t, f.attacker)}
		}),
		inject("x5t_header", func(t *testing.T, f *assertionFixture, a *jwttest.Assertion) {
			t.Helper()
			sum := sha256.Sum256(f.attacker.PublicKeyDER)
			a.Header["x5t#S256"] = base64.RawURLEncoding.EncodeToString(sum[:])
		}),
	})
}

// ── crit and other header extensions ───────────────────────────────────

func TestNonHumanIdentityAssertion_CriticalExtensionsAreRefused(t *testing.T) {
	setHeader := func(values map[string]any) func(t *testing.T, f *assertionFixture) string {
		return func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			return f.signed(t, func(a *jwttest.Assertion) {
				for k, v := range values {
					a.Header[k] = v
				}
			})
		}
	}
	runAssertionVectors(t, false, []assertionVector{
		{name: "crit_unknown_extension", token: setHeader(map[string]any{"crit": []string{"x-acme"}, "x-acme": true})},
		{name: "crit_names_a_registered_claim", token: setHeader(map[string]any{"crit": []string{"exp"}})},
		{name: "crit_empty", token: setHeader(map[string]any{"crit": []string{}})},
		{name: "crit_not_an_array", token: setHeader(map[string]any{"crit": "x-acme", "x-acme": true})},
		{name: "unencoded_payload_b64_false", token: setHeader(map[string]any{"crit": []string{"b64"}, "b64": false})},
		{name: "compressed_payload_zip", token: setHeader(map[string]any{"zip": "DEF"})},
	})
}

// ── Claims ─────────────────────────────────────────────────────────────

func TestNonHumanIdentityAssertion_IssuerAndSubjectAreTheKeysIdentity(t *testing.T) {
	set := func(edit func(a *jwttest.Assertion)) func(t *testing.T, f *assertionFixture) string {
		return func(t *testing.T, f *assertionFixture) string { t.Helper(); return f.signed(t, edit) }
	}
	runAssertionVectors(t, false, []assertionVector{
		{name: "iss_differs_from_sub", token: set(func(a *jwttest.Assertion) { a.Claims["iss"] = otherIdentity })},
		{name: "sub_differs_from_iss", token: set(func(a *jwttest.Assertion) { a.Claims["sub"] = otherIdentity })},
		{name: "iss_absent", token: set(func(a *jwttest.Assertion) { delete(a.Claims, "iss") })},
		{name: "sub_absent", token: set(func(a *jwttest.Assertion) { delete(a.Claims, "sub") })},
		{name: "sub_empty", token: set(func(a *jwttest.Assertion) { a.Claims["iss"], a.Claims["sub"] = "", "" })},
		{name: "sub_not_a_string", token: set(func(a *jwttest.Assertion) { a.Claims["sub"] = []string{assertionIdentity} })},
		{name: "iss_differs_from_sub_by_case", token: set(func(a *jwttest.Assertion) { a.Claims["iss"] = strings.ToUpper(assertionIdentity) })},
	})
}

func TestNonHumanIdentityAssertion_AudienceIsExactlyThisProject(t *testing.T) {
	setAud := func(aud func(f *assertionFixture) any) func(t *testing.T, f *assertionFixture) string {
		return func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			return f.signed(t, func(a *jwttest.Assertion) { a.Claims["aud"] = aud(f) })
		}
	}
	runAssertionVectors(t, false, []assertionVector{
		{name: "another_project", token: setAud(func(*assertionFixture) any {
			return jwttest.NonHumanIdentityAudience(assertionIssuer, "proj-other")
		})},
		{name: "another_issuer", token: setAud(func(*assertionFixture) any {
			return jwttest.NonHumanIdentityAudience("https://identity.attacker.example.test", assertionProject)
		})},
		{name: "the_issuer_alone", token: setAud(func(*assertionFixture) any { return assertionIssuer })},
		{name: "array_with_the_right_one_and_another", token: setAud(func(f *assertionFixture) any {
			return []string{f.audience(), jwttest.NonHumanIdentityAudience(assertionIssuer, "proj-other")}
		})},
		{name: "array_with_another_then_the_right_one", token: setAud(func(f *assertionFixture) any {
			return []string{"https://api.example.test", f.audience()}
		})},
		{name: "array_with_the_right_one_twice", token: setAud(func(f *assertionFixture) any { return []string{f.audience(), f.audience()} })},
		{name: "empty_string", token: setAud(func(*assertionFixture) any { return "" })},
		{name: "empty_array", token: setAud(func(*assertionFixture) any { return []string{} })},
		{name: "null", token: setAud(func(*assertionFixture) any { return nil })},
		{name: "number", token: setAud(func(*assertionFixture) any { return 1 })},
		{name: "trailing_slash", token: setAud(func(f *assertionFixture) any { return f.audience() + "/" })},
		{name: "different_case", token: setAud(func(f *assertionFixture) any { return strings.ToUpper(f.audience()) })},
		{name: "project_prefix_only", token: setAud(func(*assertionFixture) any {
			return jwttest.NonHumanIdentityAudience(assertionIssuer, assertionProject[:len(assertionProject)-1])
		})},
		{name: "absent", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			return f.signed(t, func(a *jwttest.Assertion) { delete(a.Claims, "aud") })
		}},
	})
}

func TestNonHumanIdentityAssertion_LifetimeIsAtMostAMinuteInWholeSeconds(t *testing.T) {
	set := func(edit func(f *assertionFixture, a *jwttest.Assertion)) func(t *testing.T, f *assertionFixture) string {
		return func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			return f.signed(t, func(a *jwttest.Assertion) { edit(f, a) })
		}
	}
	runAssertionVectors(t, false, []assertionVector{
		{name: "exp_61s_after_iat", token: set(func(f *assertionFixture, a *jwttest.Assertion) { a.Claims["exp"] = f.now.Add(61 * time.Second).Unix() })},
		{name: "exp_a_day_after_iat", token: set(func(f *assertionFixture, a *jwttest.Assertion) { a.Claims["exp"] = f.now.Add(24 * time.Hour).Unix() })},
		{name: "exp_equal_to_iat", token: set(func(f *assertionFixture, a *jwttest.Assertion) { a.Claims["exp"] = f.now.Unix() })},
		{name: "exp_before_iat", token: set(func(f *assertionFixture, a *jwttest.Assertion) { a.Claims["exp"] = f.now.Add(-time.Second).Unix() })},
		{name: "exp_absent", token: set(func(_ *assertionFixture, a *jwttest.Assertion) { delete(a.Claims, "exp") })},
		{name: "iat_absent", token: set(func(_ *assertionFixture, a *jwttest.Assertion) { delete(a.Claims, "iat") })},
		{name: "iat_fractional", token: set(func(f *assertionFixture, a *jwttest.Assertion) { a.Claims["iat"] = float64(f.now.Unix()) + 0.5 })},
		{name: "exp_fractional", token: set(func(f *assertionFixture, a *jwttest.Assertion) { a.Claims["exp"] = float64(f.now.Unix()) + 30.5 })},
		{name: "iat_a_string", token: set(func(f *assertionFixture, a *jwttest.Assertion) { a.Claims["iat"] = f.now.Format(time.RFC3339) })},
		{name: "exp_a_numeric_string", token: set(func(f *assertionFixture, a *jwttest.Assertion) { a.Claims["exp"] = "9999999999" })},
		{name: "iat_negative", token: set(func(_ *assertionFixture, a *jwttest.Assertion) { a.Claims["iat"], a.Claims["exp"] = -30, 0 })},
		{name: "exp_beyond_int64", token: set(func(_ *assertionFixture, a *jwttest.Assertion) { a.Claims["exp"] = 1e19 })},
		{name: "iat_zero", token: set(func(_ *assertionFixture, a *jwttest.Assertion) { a.Claims["iat"], a.Claims["exp"] = 0, 30 })},
		{name: "nbf_equal_to_exp", token: set(func(f *assertionFixture, a *jwttest.Assertion) { a.Claims["nbf"] = a.Claims["exp"] })},
		{name: "nbf_zero", token: set(func(_ *assertionFixture, a *jwttest.Assertion) { a.Claims["nbf"] = 0 })},
		{name: "exp_with_exponent", token: set(func(f *assertionFixture, a *jwttest.Assertion) { a.Claims["exp"] = json.Number("1.7e9") })},
		{name: "nbf_after_exp", token: set(func(f *assertionFixture, a *jwttest.Assertion) { a.Claims["nbf"] = f.now.Add(time.Minute).Unix() })},
		{name: "nbf_a_string", token: set(func(f *assertionFixture, a *jwttest.Assertion) { a.Claims["nbf"] = "0" })},
	})
}

func TestNonHumanIdentityAssertion_JTIHoldsEnoughEntropy(t *testing.T) {
	setJTI := func(jti any) func(t *testing.T, f *assertionFixture) string {
		return func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			return f.signed(t, func(a *jwttest.Assertion) { a.Claims["jti"] = jti })
		}
	}
	runAssertionVectors(t, false, []assertionVector{
		{name: "jti_absent", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			return f.signed(t, func(a *jwttest.Assertion) { delete(a.Claims, "jti") })
		}},
		{name: "jti_empty", token: setJTI("")},
		{name: "jti_of_21_characters", token: setJTI(strings.Repeat("A", jwttest.NonHumanIdentityJTIMinLength-1))},
		{name: "jti_of_129_characters", token: setJTI(strings.Repeat("A", jwttest.NonHumanIdentityJTIMaxLength+1))},
		{name: "jti_a_number", token: setJTI(uint64(12345678901234567890))},
		{name: "jti_with_plus", token: setJTI(strings.Repeat("A", 21) + "+")},
		{name: "jti_with_slash", token: setJTI(strings.Repeat("A", 21) + "/")},
		{name: "jti_with_padding", token: setJTI(strings.Repeat("A", 22) + "==")},
		{name: "jti_with_space", token: setJTI(strings.Repeat("A", 11) + " " + strings.Repeat("A", 11))},
		{name: "jti_with_nul", token: setJTI(strings.Repeat("A", 22) + "\x00")},
		{name: "jti_non_ascii", token: setJTI(strings.Repeat("é", 22))},
	})
}

// ── Encoding and parsing ───────────────────────────────────────────────

func TestNonHumanIdentityAssertion_OnlyStrictCompactSerializationParses(t *testing.T) {
	rawClaims := func(claims func(f *assertionFixture, valid []byte) []byte) func(t *testing.T, f *assertionFixture) string {
		return func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			a := f.valid()
			valid, err := json.Marshal(a.Claims)
			require.NoError(t, err)
			a.ClaimsJSON = claims(f, valid)
			return f.key.Sign(t, a)
		}
	}
	rawHeader := func(header func(valid []byte) []byte) func(t *testing.T, f *assertionFixture) string {
		return func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			a := f.valid()
			valid, err := json.Marshal(a.Header)
			require.NoError(t, err)
			a.HeaderJSON = header(valid)
			return f.key.Sign(t, a)
		}
	}
	runAssertionVectors(t, false, []assertionVector{
		{name: "oversize_claims", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			return f.signed(t, func(a *jwttest.Assertion) { a.Claims["pad"] = strings.Repeat("A", 64<<10) })
		}},
		{name: "deeply_nested_claim", token: rawClaims(func(_ *assertionFixture, valid []byte) []byte {
			nested := strings.Repeat("[", 10000) + strings.Repeat("]", 10000)
			return append(append(bytes.TrimSuffix(valid, []byte("}")), []byte(`,"deep":`+nested)...), '}')
		})},
		{name: "duplicate_sub_claim", token: rawClaims(func(_ *assertionFixture, valid []byte) []byte {
			return append([]byte(`{"sub":"`+otherIdentity+`",`), valid[1:]...)
		})},
		{name: "duplicate_aud_claim", token: rawClaims(func(_ *assertionFixture, valid []byte) []byte {
			return append(bytes.TrimSuffix(valid, []byte("}")), []byte(`,"aud":"https://api.example.test"}`)...)
		})},
		{name: "duplicate_alg_header", token: rawHeader(func(valid []byte) []byte {
			return append([]byte(`{"alg":"none",`), valid[1:]...)
		})},
		{name: "duplicate_typ_header", token: rawHeader(func(valid []byte) []byte {
			return append(bytes.TrimSuffix(valid, []byte("}")), []byte(`,"typ":"JWT"}`)...)
		})},
		{name: "claim_name_in_other_case_sub", token: rawClaims(func(_ *assertionFixture, valid []byte) []byte {
			return bytes.Replace(valid, []byte(`"sub":`), []byte(`"Sub":`), 1)
		})},
		{name: "claim_name_in_other_case_aud_beside_aud", token: rawClaims(func(_ *assertionFixture, valid []byte) []byte {
			return append(bytes.TrimSuffix(valid, []byte("}")), []byte(`,"AUD":"https://api.example.test"}`)...)
		})},
		{name: "header_name_in_other_case_typ", token: rawHeader(func(valid []byte) []byte {
			return bytes.Replace(valid, []byte(`"typ":`), []byte(`"TYP":`), 1)
		})},
		{name: "duplicate_alg_header_other_case", token: rawHeader(func(valid []byte) []byte {
			return append([]byte(`{"ALG":"none",`), valid[1:]...)
		})},
		{name: "trailing_data_after_claims", token: rawClaims(func(_ *assertionFixture, valid []byte) []byte { return append(valid, 'x') })},
		{name: "second_object_after_claims", token: rawClaims(func(_ *assertionFixture, valid []byte) []byte {
			return append(valid, []byte(`{"sub":"`+otherIdentity+`"}`)...)
		})},
		{name: "trailing_data_after_header", token: rawHeader(func(valid []byte) []byte { return append(valid, []byte("[]")...) })},
		{name: "byte_order_mark_before_claims", token: rawClaims(func(_ *assertionFixture, valid []byte) []byte {
			return append([]byte("\xef\xbb\xbf"), valid...)
		})},
		{name: "claims_not_json", token: rawClaims(func(*assertionFixture, []byte) []byte { return []byte("sub=" + assertionIdentity) })},
		{name: "claims_a_json_array", token: rawClaims(func(_ *assertionFixture, valid []byte) []byte { return append(append([]byte("["), valid...), ']') })},
		{name: "claims_a_json_string", token: rawClaims(func(*assertionFixture, []byte) []byte { return []byte(`"` + assertionIdentity + `"`) })},
		{name: "claims_null", token: rawClaims(func(*assertionFixture, []byte) []byte { return []byte("null") })},
		{name: "claims_a_number_too_large", token: rawClaims(func(_ *assertionFixture, valid []byte) []byte {
			return append(bytes.TrimSuffix(valid, []byte("}")), []byte(`,"big":1e400}`)...)
		})},
		{name: "claims_invalid_utf8", token: rawClaims(func(_ *assertionFixture, valid []byte) []byte {
			return append(bytes.TrimSuffix(valid, []byte("}")), []byte(",\"x\":\"\xff\xfe\"}")...)
		})},
		{name: "header_a_json_array", token: rawHeader(func(valid []byte) []byte { return append(append([]byte("["), valid...), ']') })},
		{name: "padded_base64", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			return reencodeSigned(t, f, base64.URLEncoding)
		}},
		{name: "standard_base64_alphabet", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			return reencodeSigned(t, f, base64.RawStdEncoding)
		}},
		{name: "malformed_base64_in_claims", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			parts := strings.Split(f.signed(t, nil), ".")
			parts[1] = parts[1][:len(parts[1])-1] + "!"
			return strings.Join(parts, ".")
		}},
		{name: "impossible_base64_length", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			parts := strings.Split(f.signed(t, nil), ".")
			if len(parts[1])%4 == 1 {
				parts[1] = parts[1][:len(parts[1])-1]
			}
			parts[1] += "A" + strings.Repeat("A", (5-len(parts[1])%4)%4)
			return strings.Join(parts, ".")
		}},
		{name: "four_segments", token: func(t *testing.T, f *assertionFixture) string { t.Helper(); return f.signed(t, nil) + ".AAAA" }},
		{name: "jwe_shaped_five_segments", token: func(t *testing.T, f *assertionFixture) string { t.Helper(); return f.signed(t, nil) + ".AAAA.AAAA" }},
		{name: "trailing_dot", token: func(t *testing.T, f *assertionFixture) string { t.Helper(); return f.signed(t, nil) + "." }},
		{name: "leading_whitespace", token: func(t *testing.T, f *assertionFixture) string { t.Helper(); return " " + f.signed(t, nil) }},
		{name: "trailing_newline", token: func(t *testing.T, f *assertionFixture) string { t.Helper(); return f.signed(t, nil) + "\n" }},
		{name: "newline_inside_the_signature", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			token := f.signed(t, nil)
			return token[:len(token)-4] + "\n" + token[len(token)-4:]
		}},
		{name: "carriage_return_inside_the_signature", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			token := f.signed(t, nil)
			return token[:len(token)-4] + "\r" + token[len(token)-4:]
		}},
		{name: "whitespace_inside", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			return strings.Replace(f.signed(t, nil), ".", ". ", 1)
		}},
		{name: "bearer_prefix", token: func(t *testing.T, f *assertionFixture) string { t.Helper(); return "Bearer " + f.signed(t, nil) }},
		{name: "json_serialization_flattened", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			parts := strings.Split(f.signed(t, nil), ".")
			out, _ := json.Marshal(map[string]string{"protected": parts[0], "payload": parts[1], "signature": parts[2]})
			return string(out)
		}},
		{name: "json_serialization_general", token: func(t *testing.T, f *assertionFixture) string {
			t.Helper()
			parts := strings.Split(f.signed(t, nil), ".")
			out, _ := json.Marshal(map[string]any{"payload": parts[1], "signatures": []map[string]string{{"protected": parts[0], "signature": parts[2]}}})
			return string(out)
		}},
	})
}

// ── Helpers ────────────────────────────────────────────────────────────

func unsignedWithAlg(alg string) func(t *testing.T, f *assertionFixture) string {
	return func(t *testing.T, f *assertionFixture) string {
		t.Helper()
		a := f.valid()
		a.Header["alg"] = alg
		return a.SigningInput(t) + "."
	}
}

func signingInputOf(token string) string { return token[:strings.LastIndex(token, ".")] }

func signatureOf(t *testing.T, token string) []byte {
	t.Helper()
	sig, err := base64.RawURLEncoding.DecodeString(token[strings.LastIndex(token, ".")+1:])
	require.NoError(t, err)
	return sig
}

func withSignature(token string, sig []byte) string {
	return signingInputOf(token) + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func splitES256(t *testing.T, sig []byte) (r, s *big.Int) {
	t.Helper()
	require.Len(t, sig, 64)
	return new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
}

// highSTwin is token with its ECDSA s replaced by n - s.
func highSTwin(t *testing.T, token string) string {
	t.Helper()
	r, s := splitES256(t, signatureOf(t, token))
	return withSignature(token, jwttest.ES256Signature(r, new(big.Int).Sub(elliptic.P256().Params().N, s)))
}

func es256Verifies(t *testing.T, key *jwttest.AssertionKey, token string) bool {
	t.Helper()
	r, s := splitES256(t, signatureOf(t, token))
	digest := sha256.Sum256([]byte(signingInputOf(token)))
	return ecdsa.Verify(&key.Private.(*ecdsa.PrivateKey).PublicKey, digest[:], r, s)
}

// ed25519Order is L, the order of Ed25519's base point.
var ed25519Order, _ = new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)

// ed25519SPlusL is sig with its scalar S replaced by S + L: the same value
// modulo L, in a non-canonical encoding.
func ed25519SPlusL(sig []byte) []byte {
	out := bytes.Clone(sig)
	s := new(big.Int).SetBytes(reversed(sig[32:]))
	s.Add(s, ed25519Order)
	le := reversed(s.FillBytes(make([]byte, 32)))
	copy(out[32:], le)
	return out
}

func reversed(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[len(b)-1-i] = b[i]
	}
	return out
}

func hmacSign(alg string, secret []byte, input string) []byte {
	var h func() hash.Hash
	switch alg {
	case "HS384":
		h = sha512.New384
	case "HS512":
		h = sha512.New
	default:
		h = sha256.New
	}
	mac := hmac.New(h, secret)
	mac.Write([]byte(input))
	return mac.Sum(nil)
}

// publicSecret is what an algorithm-confusion attacker keys HMAC with: the
// enrolled public key, as DER, as PEM, or as its raw point.
func publicSecret(t *testing.T, key *jwttest.AssertionKey, form string) []byte {
	t.Helper()
	switch form {
	case "pem":
		return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: key.PublicKeyDER})
	case "raw_point":
		switch public := key.Private.Public().(type) {
		case *ecdsa.PublicKey:
			ecdhKey, err := public.ECDH()
			require.NoError(t, err)
			return ecdhKey.Bytes()
		case ed25519.PublicKey:
			return public
		}
	}
	return key.PublicKeyDER
}

func otherAlgorithm(alg string) string {
	if alg == jwttest.AssertionAlgES256 {
		return jwttest.AssertionAlgEdDSA
	}
	return jwttest.AssertionAlgES256
}

func otherAlgorithmKey(t *testing.T, key *jwttest.AssertionKey) *jwttest.AssertionKey {
	t.Helper()
	if key.Algorithm == jwttest.AssertionAlgES256 {
		return jwttest.NewEdDSAAssertionKey(t, key.ID)
	}
	return jwttest.NewES256AssertionKey(t, key.ID)
}

func publicJWK(t *testing.T, key *jwttest.AssertionKey) map[string]any {
	t.Helper()
	switch public := key.Private.Public().(type) {
	case *ecdsa.PublicKey:
		ecdhKey, err := public.ECDH()
		require.NoError(t, err)
		point := ecdhKey.Bytes()
		return map[string]any{
			"kty": "EC", "crv": "P-256", "kid": key.ID,
			"x": base64.RawURLEncoding.EncodeToString(point[1:33]),
			"y": base64.RawURLEncoding.EncodeToString(point[33:]),
		}
	case ed25519.PublicKey:
		return map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": key.ID, "x": base64.RawURLEncoding.EncodeToString(public)}
	}
	t.Fatalf("unsupported key %T", key.Private)
	return nil
}

func selfSignedCertificate(t *testing.T, key *jwttest.AssertionKey) string {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: assertionIdentity},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Private.Public(), key.Private)
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(der)
}

// reencodeSigned is a valid assertion whose three segments are encoded, and
// signed, with enc instead of unpadded base64url. It retries until the
// encoding differs from base64url, so the vector is never a valid token.
func reencodeSigned(t *testing.T, f *assertionFixture, enc *base64.Encoding) string {
	t.Helper()
	for range 64 {
		a := f.valid()
		header, err := json.Marshal(a.Header)
		require.NoError(t, err)
		claims, err := json.Marshal(a.Claims)
		require.NoError(t, err)
		input := enc.EncodeToString(header) + "." + enc.EncodeToString(claims)
		token := input + "." + enc.EncodeToString(f.key.SignatureOver(t, []byte(input)))
		if strings.ContainsAny(token, "+/=") {
			return token
		}
	}
	t.Fatal("could not produce a token that differs from base64url")
	return ""
}
