package jwt

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func assertionKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)
	return key
}

func assertionClaims() NonHumanIdentityKeyAssertion {
	now := time.Now().Unix()
	return NonHumanIdentityKeyAssertion{KeyID: "key-1", Issuer: "https://auth.example.test", Project: "project", IssuedAt: now, ExpiresAt: now + 60, JWTID: "assertion-1"}
}

// signAssertionParts signs any header and payload with key in the ES256
// form, so a test can present an assertion the signer would not build.
func signAssertionParts(t *testing.T, key *ecdsa.PrivateKey, header, payload any) string {
	t.Helper()
	encode := func(v any) string {
		raw, err := json.Marshal(v)
		require.NoError(t, err)
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	signed := encode(header) + "." + encode(payload)
	digest := sha256.Sum256([]byte(signed))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	require.NoError(t, err)
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return signed + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func TestNonHumanIdentityKeyAssertionRoundTrip(t *testing.T) {
	key := assertionKey(t, elliptic.P256())
	claims := assertionClaims()
	raw, err := SignNonHumanIdentityKeyAssertion(key, claims)
	require.NoError(t, err)
	id, err := NonHumanIdentityKeyAssertionKeyID(raw)
	require.NoError(t, err)
	require.Equal(t, "key-1", id)
	actual, err := VerifyNonHumanIdentityKeyAssertion(raw, &key.PublicKey)
	require.NoError(t, err)
	require.Equal(t, claims, *actual)

	claims.NotBefore = claims.IssuedAt + 5
	raw, err = SignNonHumanIdentityKeyAssertion(key, claims)
	require.NoError(t, err)
	actual, err = VerifyNonHumanIdentityKeyAssertion(raw, &key.PublicKey)
	require.NoError(t, err)
	require.Equal(t, claims.NotBefore, actual.NotBefore)
}

func TestNonHumanIdentityKeyAssertionIsVerifiedByTheRegisteredKeyOnly(t *testing.T) {
	key := assertionKey(t, elliptic.P256())
	raw, err := SignNonHumanIdentityKeyAssertion(key, assertionClaims())
	require.NoError(t, err)
	_, err = VerifyNonHumanIdentityKeyAssertion(raw, &assertionKey(t, elliptic.P256()).PublicKey)
	require.Error(t, err)
	_, err = VerifyNonHumanIdentityKeyAssertion(raw, &assertionKey(t, elliptic.P384()).PublicKey)
	require.Error(t, err)
	_, err = VerifyNonHumanIdentityKeyAssertion(raw, nil)
	require.Error(t, err)

	parts := strings.Split(raw, ".")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	forged := base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(payload), "key-1", "key-2", 2)))
	_, err = VerifyNonHumanIdentityKeyAssertion(parts[0]+"."+forged+"."+parts[2], &key.PublicKey)
	require.Error(t, err)
	_, err = SignNonHumanIdentityKeyAssertion(assertionKey(t, elliptic.P384()), assertionClaims())
	require.Error(t, err)
}

func TestNonHumanIdentityKeyAssertionRefusesAnotherTypeAlgorithmOrShape(t *testing.T) {
	key := assertionKey(t, elliptic.P256())
	now := time.Now().Unix()
	header := map[string]any{"alg": "ES256", "typ": NonHumanIdentityKeyAssertionType}
	payload := func(change func(map[string]any)) map[string]any {
		claims := map[string]any{"iss": "key-1", "sub": "key-1", "aud": "https://auth.example.test", "project": "project", "iat": now, "exp": now + 60, "jti": "assertion-1"}
		change(claims)
		return claims
	}
	_, err := VerifyNonHumanIdentityKeyAssertion(signAssertionParts(t, key, header, payload(func(map[string]any) {})), &key.PublicKey)
	require.NoError(t, err)
	actual, err := VerifyNonHumanIdentityKeyAssertion(signAssertionParts(t, key, header, payload(func(c map[string]any) { c["aud"] = []string{"https://auth.example.test"} })), &key.PublicKey)
	require.NoError(t, err)
	require.Equal(t, "https://auth.example.test", actual.Issuer)

	for name, h := range map[string]map[string]any{
		"plain jwt":     {"alg": "ES256", "typ": "JWT"},
		"no type":       {"alg": "ES256"},
		"access token":  {"alg": "ES256", "typ": NonHumanIdentityAccessTokenType},
		"other alg":     {"alg": "ES384", "typ": NonHumanIdentityKeyAssertionType},
		"no alg":        {"alg": "none", "typ": NonHumanIdentityKeyAssertionType},
		"critical":      {"alg": "ES256", "typ": NonHumanIdentityKeyAssertionType, "crit": []string{"exp"}},
		"critical null": {"alg": "ES256", "typ": NonHumanIdentityKeyAssertionType, "crit": []string{}},
	} {
		_, err := VerifyNonHumanIdentityKeyAssertion(signAssertionParts(t, key, h, payload(func(map[string]any) {})), &key.PublicKey)
		require.Error(t, err, name)
	}
	for name, change := range map[string]func(map[string]any){
		"no key":            func(c map[string]any) { delete(c, "iss"); delete(c, "sub") },
		"sub differs":       func(c map[string]any) { c["sub"] = "key-2" },
		"no audience":       func(c map[string]any) { delete(c, "aud") },
		"two audiences":     func(c map[string]any) { c["aud"] = []string{"https://auth.example.test", "https://other.example.test"} },
		"no project":        func(c map[string]any) { delete(c, "project") },
		"no jti":            func(c map[string]any) { delete(c, "jti") },
		"no iat":            func(c map[string]any) { delete(c, "iat") },
		"no exp":            func(c map[string]any) { delete(c, "exp") },
		"fractional iat":    func(c map[string]any) { c["iat"] = 1.5 },
		"exp before iat":    func(c map[string]any) { c["exp"] = now - 1 },
		"exp at iat":        func(c map[string]any) { c["exp"] = now },
		"longer than a min": func(c map[string]any) { c["exp"] = now + 61 },
		"nbf of zero":       func(c map[string]any) { c["nbf"] = 0 },
		"nbf not a number":  func(c map[string]any) { c["nbf"] = "soon" },
	} {
		_, err := VerifyNonHumanIdentityKeyAssertion(signAssertionParts(t, key, header, payload(change)), &key.PublicKey)
		require.Error(t, err, name)
	}
}

func TestNonHumanIdentityKeyAssertionRefusesMalformedInput(t *testing.T) {
	key := assertionKey(t, elliptic.P256())
	raw, err := SignNonHumanIdentityKeyAssertion(key, assertionClaims())
	require.NoError(t, err)
	parts := strings.Split(raw, ".")
	// An assertion whose envelope decodes still says which key it claims to
	// be from, whatever its signature; only verification refuses it.
	readable := map[string]bool{"short signature": true, "der signature": true, "unsigned payload": true}
	for name, bad := range map[string]string{
		"empty":            "",
		"two parts":        parts[0] + "." + parts[1],
		"four parts":       raw + ".extra",
		"padded":           parts[0] + "=." + parts[1] + "." + parts[2],
		"empty signature":  parts[0] + "." + parts[1] + ".",
		"short signature":  parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(make([]byte, 63)),
		"der signature":    parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(make([]byte, 70)),
		"not json":         base64.RawURLEncoding.EncodeToString([]byte("header")) + "." + parts[1] + "." + parts[2],
		"oversized":        raw + strings.Repeat("A", maxNonHumanIdentityKeyAssertionBytes),
		"standard base64":  strings.ReplaceAll(strings.ReplaceAll(raw, "-", "+"), "_", "/") + "+",
		"whitespace":       parts[0] + " ." + parts[1] + "." + parts[2],
		"unsigned payload": parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"key-1"}`)) + "." + parts[2],
	} {
		_, err := VerifyNonHumanIdentityKeyAssertion(bad, &key.PublicKey)
		require.Error(t, err, name)
		if !readable[name] {
			_, err = NonHumanIdentityKeyAssertionKeyID(bad)
			require.Error(t, err, name)
		}
	}
	for _, incomplete := range []func(*NonHumanIdentityKeyAssertion){
		func(c *NonHumanIdentityKeyAssertion) { c.KeyID = "" },
		func(c *NonHumanIdentityKeyAssertion) { c.Issuer = "" },
		func(c *NonHumanIdentityKeyAssertion) { c.Project = "" },
		func(c *NonHumanIdentityKeyAssertion) { c.JWTID = "" },
		func(c *NonHumanIdentityKeyAssertion) { c.IssuedAt = 0 },
		func(c *NonHumanIdentityKeyAssertion) { c.ExpiresAt = c.IssuedAt + 61 },
	} {
		claims := assertionClaims()
		incomplete(&claims)
		_, err := SignNonHumanIdentityKeyAssertion(key, claims)
		require.Error(t, err)
	}
}
