package document

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// documentNow is the moment that the words of these tests are made for.
const documentNow = int64(1_800_000_000_000)

// documentSigners are private keys of each kind. They are made once, as an RSA key takes long to make.
var documentSigners = sync.OnceValues(func() (map[string]crypto.Signer, error) {
	made := map[string]crypto.Signer{}
	var errs []error
	for name, curve := range map[string]elliptic.Curve{
		"p256": elliptic.P256(), "other": elliptic.P256(), "p384": elliptic.P384(), "p521": elliptic.P521(),
	} {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		made[name], errs = key, append(errs, err)
	}
	bits2048, err := rsa.GenerateKey(rand.Reader, 2048)
	made["rsa"], errs = bits2048, append(errs, err)
	_, twisted, err := ed25519.GenerateKey(rand.Reader)
	made["ed25519"], errs = twisted, append(errs, err)
	return made, errors.Join(errs...)
})

// documentSigner is the private key of a name.
func documentSigner(t *testing.T, name string) crypto.Signer {
	t.Helper()
	signers, err := documentSigners()
	require.NoError(t, err)
	require.Contains(t, signers, name)
	return signers[name]
}

// documentFields are the fields of a key as a program would write them, with an id where there is one.
func documentFields(t *testing.T, key any, id string) map[string]any {
	t.Helper()
	made, err := jwk.FromRaw(key)
	require.NoError(t, err)
	written, err := json.Marshal(made)
	require.NoError(t, err)
	var fields map[string]any
	require.NoError(t, json.Unmarshal(written, &fields))
	if id != "" {
		fields["kid"] = id
	}
	return fields
}

// documentPublic are the fields of the public half of a key.
func documentPublic(t *testing.T, name, id string) map[string]any {
	t.Helper()
	return documentFields(t, documentSigner(t, name).Public(), id)
}

// documentWith is a key with some fields more.
func documentWith(key, more map[string]any) map[string]any {
	key = maps.Clone(key)
	maps.Copy(key, more)
	return key
}

// documentSet is a set of keys as a program serves it.
func documentSet(t *testing.T, keys ...map[string]any) []byte {
	t.Helper()
	written, err := json.Marshal(map[string]any{"keys": keys})
	require.NoError(t, err)
	return written
}

// documentRSA is a public RSA key of so many bits. Nobody has its private half, or ever had.
func documentRSA(bits int) map[string]any {
	modulus := make([]byte, (bits+7)/8)
	for i := range modulus {
		modulus[i] = 0xa5
	}
	modulus[0] = 1 << ((bits - 1) % 8)
	return map[string]any{"kty": "RSA", "n": base64.RawURLEncoding.EncodeToString(modulus), "e": "AQAB"}
}

func TestReadKeys(t *testing.T) {
	t.Parallel()

	many := make([]map[string]any, 0, mostKeys+1)
	for i := range mostKeys + 1 {
		many = append(many, documentPublic(t, "p256", strconv.Itoa(i)))
	}
	rsaKey, p256, p384, twisted := documentPublic(t, "rsa", "a"), documentPublic(t, "p256", "b"),
		documentPublic(t, "p384", "c"), documentPublic(t, "ed25519", "d")
	for says, keys := range map[string][]map[string]any{
		"each kind":            {rsaKey, p256, p384, twisted},
		"RSA of 2048 bits":     {documentRSA(2048)},
		"RSA of 8192 bits":     {documentRSA(8192)},
		"one with no id":       {documentPublic(t, "p256", "")},
		"ten":                  many[:mostKeys],
		"with their algorithm": {documentWith(rsaKey, map[string]any{"alg": "PS256"}), documentWith(p256, map[string]any{"alg": "ES256"})},
	} {
		t.Run("good: "+says, func(t *testing.T) {
			t.Parallel()
			read, err := ReadKeys(documentSet(t, keys...))
			require.NoError(t, err)
			assert.JSONEq(t, string(documentSet(t, keys...)), string(read))
			again, err := ReadKeys(read)
			require.NoError(t, err, "what comes back can be read again")
			assert.JSONEq(t, string(read), string(again))
		})
	}

	t.Run("what nobody needs of a key is left out", func(t *testing.T) {
		t.Parallel()
		more := map[string]any{"use": "sig", "key_ops": []string{"verify"}, "x-owner": "alice@acme.example"}
		read, err := ReadKeys(documentSet(t, documentWith(p256, more)))
		require.NoError(t, err)
		assert.JSONEq(t, string(documentSet(t, p256)), string(read))
	})

	private := map[string]map[string]any{}
	for _, name := range []string{"rsa", "p256", "p384", "ed25519"} {
		private[name] = documentFields(t, documentSigner(t, name), "a")
	}
	shared := map[string]any{"kty": "oct", "kid": "a", "k": base64.RawURLEncoding.EncodeToString([]byte("a-shared-word-of-32-characters-xx"))}
	offCurve := documentWith(p256, map[string]any{"x": p256["y"], "y": p256["x"]})
	const secret = "a private or a shared key"
	for says, tc := range map[string]struct {
		keys  []map[string]any
		wrong string
	}{
		"RSA of 1024 bits":           {[]map[string]any{documentRSA(1024)}, "of none of the kinds"},
		"RSA of 2047 bits":           {[]map[string]any{documentRSA(2047)}, "of none of the kinds"},
		"RSA of 8193 bits":           {[]map[string]any{documentRSA(8193)}, "of none of the kinds"},
		"RSA with 1 to raise to":     {[]map[string]any{documentWith(rsaKey, map[string]any{"e": "AQ"})}, "of none of the kinds"},
		"P-521":                      {[]map[string]any{documentPublic(t, "p521", "a")}, "of none of the kinds"},
		"X25519":                     {[]map[string]any{documentWith(twisted, map[string]any{"crv": "X25519"})}, "of none of the kinds"},
		"Ed25519 that is too short":  {[]map[string]any{documentWith(twisted, map[string]any{"x": "AAAA"})}, "of none of the kinds"},
		"a point of no curve":        {[]map[string]any{offCurve}, "of none of the kinds"},
		"a private RSA key":          {[]map[string]any{private["rsa"]}, secret},
		"a private P-256 key":        {[]map[string]any{private["p256"]}, secret},
		"a private P-384 key":        {[]map[string]any{private["p384"]}, secret},
		"a private Ed25519 key":      {[]map[string]any{private["ed25519"]}, secret},
		"one behind a public one":    {[]map[string]any{p384, private["p256"]}, "number 2: it is " + secret},
		"one half of what made one":  {[]map[string]any{documentWith(rsaKey, map[string]any{"p": private["rsa"]["p"]})}, secret},
		"a private part of null":     {[]map[string]any{documentWith(p256, map[string]any{"d": nil})}, secret},
		"a private part in capitals": {[]map[string]any{documentWith(p256, map[string]any{"D": private["p256"]["d"]})}, secret},
		"a shared one":               {[]map[string]any{shared}, secret},
		"a kind there is not":        {[]map[string]any{{"kty": "beta"}}, "no key that can be read"},
		"no kind":                    {[]map[string]any{{}}, "no key that can be read"},
		"half a key":                 {[]map[string]any{{"kty": "EC", "crv": "P-256", "x": p256["x"]}}, "its key number 1"},
		"for hiding":                 {[]map[string]any{documentWith(rsaKey, map[string]any{"use": "enc"})}, "not for signing"},
		"another algorithm":          {[]map[string]any{documentWith(rsaKey, map[string]any{"alg": "RS512"})}, "not for signing"},
		"one that hides":             {[]map[string]any{documentWith(rsaKey, map[string]any{"alg": "RSA-OAEP"})}, "not for signing"},
		"one of another kind":        {[]map[string]any{documentWith(p256, map[string]any{"alg": "ES384"})}, "not for signing"},
		"eleven":                     {many, "not a list of 1 to 10"},
		"two with one id":            {[]map[string]any{documentPublic(t, "p256", "a"), documentPublic(t, "p384", "a")}, "number 2 has no kid of its own"},
		"no id among two":            {[]map[string]any{p256, documentPublic(t, "p384", "")}, "number 2 has no kid of its own"},
		"no id among two, the first": {[]map[string]any{documentPublic(t, "p384", ""), p256}, "number 1 has no kid of its own"},
		"an id with a nought":        {[]map[string]any{documentPublic(t, "p256", "a\x00b")}, "its kid is too long, or"},
		"an id of 257 characters":    {[]map[string]any{documentPublic(t, "p256", strings.Repeat("a", 257))}, "its kid is too long, or"},
		"none":                       {[]map[string]any{}, "not a list of 1 to 10"},
	} {
		t.Run("wrong: "+says, func(t *testing.T) {
			t.Parallel()
			read, err := ReadKeys(documentSet(t, tc.keys...))
			require.ErrorIs(t, err, ErrDocument)
			assert.Nil(t, read)
			assert.ErrorContains(t, err, tc.wrong)
			for _, key := range tc.keys {
				for _, value := range key {
					if text, isText := value.(string); isText && len(text) > 8 {
						assert.NotContains(t, err.Error(), text)
					}
				}
			}
		})
	}

	one := string(documentSet(t, p256))
	for says, sent := range map[string]string{
		"nothing":              "",
		"a list":               "[" + one + "]",
		"a key and no list":    string(documentSet(t, p256)[len(`{"keys":[`) : len(one)-len("]}")]),
		"keys that are a word": `{"keys":"a"}`,
		"a key that is a word": `{"keys":["a"]}`,
		"keys twice":           strings.TrimSuffix(one, "}") + `,"keys":[]}`,
		"a field twice":        strings.Replace(one, `"kid":"b"`, `"kid":"a","kid":"b"`, 1),
		"keys in capitals":     strings.Replace(one, `"keys"`, `"KEYS"`, 1),
	} {
		t.Run("wrong: "+says, func(t *testing.T) {
			t.Parallel()
			require.NotEqual(t, one, sent)
			read, err := ReadKeys([]byte(sent))
			require.ErrorIs(t, err, ErrDocument)
			assert.Nil(t, read)
		})
	}
}

func FuzzReadKeys(f *testing.F) {
	for _, seed := range []string{
		`{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`,
		`{"keys":[{"kty":"OKP","crv":"Ed25519","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`,
		`{"keys":[{"kty":"OKP","crv":"Ed25519","D":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`,
		`{"keys":[{"kty":"oct","k":"YQ"}]}`, `{"keys":[{"kty":"RSA","n":"AQ","e":"AQAB"}]}`, `{"keys":[]}`, `{}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		read, err := ReadKeys(raw)
		if err != nil {
			require.ErrorIs(t, err, ErrDocument)
			require.Nil(t, read)
			return
		}
		var set struct{ Keys []map[string]any }
		require.NoError(t, json.Unmarshal(read, &set))
		require.NotEmpty(t, set.Keys)
		for _, key := range set.Keys {
			for name := range key {
				require.Contains(t, []string{"kty", "crv", "x", "y", "n", "e", "kid", "alg"}, name)
			}
		}
	})
}

func TestAlgorithmsOf(t *testing.T) {
	t.Parallel()

	var all []string
	for name, can := range map[string][]string{
		"rsa": {"RS256", "PS256"}, "p256": {"ES256"}, "p384": {"ES384"}, "ed25519": {"EdDSA"}, "p521": nil,
	} {
		assert.Equal(t, can, algorithmsOf(documentSigner(t, name).Public()), name)
		assert.Nil(t, algorithmsOf(documentSigner(t, name)), "a private key is taken for none")
		all = append(all, can...)
	}
	assert.ElementsMatch(t, KeyAlgorithms, all, "what is said to be taken is what is taken")
	assert.Nil(t, algorithmsOf([]byte("a shared key")))
	assert.Nil(t, algorithmsOf(nil))
}

// The client id, the issuer and the address that the words of these tests are made for.
const (
	documentClient = "https://notes.example.com/client.json"
	documentIssuer = "https://login.example.com"
	documentToken  = "https://login.example.com/oauth/token"
)

// documentClaims are the claims of a good word with some of them changed. One that is nil is left out.
func documentClaims(changes map[string]any) map[string]any {
	claims := map[string]any{
		"iss": documentClient, "sub": documentClient, "aud": documentIssuer, "jti": "word-1",
		"iat": documentNow / 1000, "exp": documentNow/1000 + 60,
	}
	for name, value := range changes {
		if value == nil {
			delete(claims, name)
			continue
		}
		claims[name] = value
	}
	return claims
}

// documentSigned is a word that a key signed.
func documentSigned(t *testing.T, key string, algorithm jwa.SignatureAlgorithm, header, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	fields := jws.NewHeaders()
	for name, value := range header {
		require.NoError(t, fields.Set(name, value))
	}
	word, err := jws.Sign(payload, jws.WithKey(algorithm, documentSigner(t, key), jws.WithProtectedHeaders(fields)))
	require.NoError(t, err)
	return string(word)
}

// documentUnsigned is the first two parts of a word, written by hand, with the dot after them.
func documentUnsigned(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	var word strings.Builder
	for _, part := range []map[string]any{header, claims} {
		written, err := json.Marshal(part)
		require.NoError(t, err)
		word.WriteString(base64.RawURLEncoding.EncodeToString(written) + ".")
	}
	return word.String()
}

func TestProof(t *testing.T) {
	t.Parallel()

	keys, err := ReadKeys(documentSet(t, documentPublic(t, "rsa", "r"), documentPublic(t, "p256", "a"),
		documentPublic(t, "p384", "b"), documentPublic(t, "ed25519", "c")))
	require.NoError(t, err)
	alone, err := ReadKeys(documentSet(t, documentPublic(t, "p256", "")))
	require.NoError(t, err)
	onlyPS, err := ReadKeys(documentSet(t, documentWith(documentPublic(t, "rsa", "r"), map[string]any{"alg": "PS256"})))
	require.NoError(t, err)
	audiences := []string{documentIssuer, documentToken}
	seconds := documentNow / 1000

	for says, tc := range map[string]struct {
		key       string
		algorithm jwa.SignatureAlgorithm
		keys      json.RawMessage
		kid       string
		claims    map[string]any
		until     int64
	}{
		"RS256":                      {"rsa", jwa.RS256, keys, "r", nil, 60_000},
		"PS256":                      {"rsa", jwa.PS256, keys, "r", nil, 60_000},
		"ES256":                      {"p256", jwa.ES256, keys, "a", nil, 60_000},
		"ES384":                      {"p384", jwa.ES384, keys, "b", nil, 60_000},
		"EdDSA":                      {"ed25519", jwa.EdDSA, keys, "c", nil, 60_000},
		"the only key and no kid":    {"p256", jwa.ES256, alone, "", nil, 60_000},
		"no kid, and one that has":   {"rsa", jwa.PS256, onlyPS, "", nil, 60_000},
		"for the address":            {"p256", jwa.ES256, keys, "a", map[string]any{"aud": documentToken}, 60_000},
		"a list of one audience":     {"p256", jwa.ES256, keys, "a", map[string]any{"aud": []string{documentIssuer}}, 60_000},
		"five minutes long":          {"p256", jwa.ES256, keys, "a", map[string]any{"exp": seconds + 300}, 300_000},
		"half a second left":         {"p256", jwa.ES256, keys, "a", map[string]any{"exp": float64(seconds) + 0.5}, 500},
		"no iat":                     {"p256", jwa.ES256, keys, "a", map[string]any{"iat": nil}, 60_000},
		"a clock a minute ahead":     {"p256", jwa.ES256, keys, "a", map[string]any{"iat": seconds + 60, "nbf": seconds + 60}, 60_000},
		"made long ago":              {"p256", jwa.ES256, keys, "a", map[string]any{"iat": seconds - 86400, "nbf": seconds - 86400}, 60_000},
		"an id of 256 characters":    {"p256", jwa.ES256, keys, "a", map[string]any{"jti": strings.Repeat("\u00fc", 256)}, 60_000},
		"claims that nobody asks of": {"p256", jwa.ES256, keys, "a", map[string]any{"scope": "notes:read", "ISS": "beta"}, 60_000},
	} {
		t.Run("good: "+says, func(t *testing.T) {
			t.Parallel()
			header := map[string]any{}
			if tc.kid != "" {
				header["kid"] = tc.kid
			}
			claims := documentClaims(tc.claims)
			jti, untilMs, err := Proof(documentSigned(t, tc.key, tc.algorithm, header, claims), tc.keys, documentClient, audiences, documentNow)
			require.NoError(t, err)
			assert.Equal(t, claims["jti"], jti)
			assert.Equal(t, documentNow+tc.until, untilMs)
		})
	}

	kid := map[string]any{"kid": "a"}
	for says, tc := range map[string]struct {
		claims map[string]any
		wrong  string
	}{
		"no iss":                       {map[string]any{"iss": nil}, "iss and sub"},
		"no sub":                       {map[string]any{"sub": nil}, "iss and sub"},
		"iss of another program":       {map[string]any{"iss": "https://beta.example/a"}, "iss and sub"},
		"sub of another program":       {map[string]any{"sub": "https://beta.example/a"}, "iss and sub"},
		"both of another program":      {map[string]any{"iss": "https://beta.example/a", "sub": "https://beta.example/a"}, "iss and sub"},
		"no audience":                  {map[string]any{"aud": nil}, "aud is not"},
		"an empty audience":            {map[string]any{"aud": ""}, "aud is not"},
		"the audience of another":      {map[string]any{"aud": "https://login.beta.example"}, "aud is not"},
		"a slash more":                 {map[string]any{"aud": documentIssuer + "/"}, "aud is not"},
		"two audiences":                {map[string]any{"aud": []string{documentIssuer, "https://login.beta.example"}}, "aud is not"},
		"two audiences, both this one": {map[string]any{"aud": []string{documentIssuer, documentToken}}, "aud is not"},
		"a list of none":               {map[string]any{"aud": []string{}}, "aud is not"},
		"an audience that is a number": {map[string]any{"aud": 5}, "aud is not"},
		"no end":                       {map[string]any{"exp": nil}, "it has no exp"},
		"run out":                      {map[string]any{"exp": seconds - 1}, "exp is past"},
		"run out now":                  {map[string]any{"exp": seconds}, "exp is past"},
		"ten minutes long":             {map[string]any{"exp": seconds + 600}, "exp is past, or more"},
		"a second more than five":      {map[string]any{"exp": seconds + 301}, "exp is past, or more"},
		"no end that there is":         {map[string]any{"exp": 1e300}, "exp is past, or more"},
		"an end in milliseconds":       {map[string]any{"exp": documentNow + 60_000}, "exp is past, or more"},
		"an end that is a text":        {map[string]any{"exp": "soon"}, "not what the standard says"},
		"from tomorrow":                {map[string]any{"nbf": seconds + 86400}, "still to come"},
		"made tomorrow":                {map[string]any{"iat": seconds + 86400}, "still to come"},
		"made in 61 seconds":           {map[string]any{"iat": seconds + 61}, "still to come"},
		"no id":                        {map[string]any{"jti": nil}, "it has no jti"},
		"an empty id":                  {map[string]any{"jti": ""}, "it has no jti"},
		"an id of 257 characters":      {map[string]any{"jti": strings.Repeat("a", 257)}, "it has no jti"},
		"an id that is a number":       {map[string]any{"jti": 7}, "not what the standard says"},
	} {
		t.Run("wrong claims: "+says, func(t *testing.T) {
			t.Parallel()
			word := documentSigned(t, "p256", jwa.ES256, kid, documentClaims(tc.claims))
			documentProvesNothing(t, word, keys, audiences, tc.wrong)
		})
	}

	good := documentSigned(t, "p256", jwa.ES256, kid, documentClaims(nil))
	parts := strings.Split(good, ".")
	other := documentUnsigned(t, map[string]any{"alg": "ES256", "kid": "a"}, documentClaims(map[string]any{"jti": "word-2"}))
	public, err := x509.MarshalPKIXPublicKey(documentSigner(t, "p256").Public())
	require.NoError(t, err)
	shared := documentUnsigned(t, map[string]any{"alg": "HS256", "kid": "a"}, documentClaims(nil))
	mac := hmac.New(sha256.New, public)
	mac.Write([]byte(strings.TrimSuffix(shared, ".")))
	header := func(more map[string]any) map[string]any { return documentWith(kid, more) }
	for says, tc := range map[string]struct{ word, wrong string }{
		"nothing":          {"", "three parts"},
		"two parts":        {parts[0] + "." + parts[1], "three parts"},
		"four parts":       {good + ".", "three parts"},
		"more than 8 KiB":  {good + strings.Repeat("A", mostProof), "too long"},
		"no signature":     {parts[0] + "." + parts[1] + ".", "its signature is not"},
		"dots alone":       {"..", "no signed word"},
		"as JSON":          {`{"payload":"` + parts[1] + `","protected":"` + parts[0] + `","signature":"a.b.c"}`, "no signed word"},
		"alg none":         {documentUnsigned(t, map[string]any{"alg": "none"}, documentClaims(nil)), "its kid names none"},
		"alg none and kid": {documentUnsigned(t, map[string]any{"alg": "none", "kid": "a"}, documentClaims(nil)), "its alg is none"},
		"no alg":           {documentUnsigned(t, map[string]any{"kid": "a"}, documentClaims(nil)), "its alg is none"},
		"HS256 with the public key for its secret": {
			shared + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), "its alg is none",
		},
		"the signature of another word":    {other + parts[2], "its signature is not"},
		"a letter changed in what is said": {parts[0] + "." + "A" + parts[1][1:] + "." + parts[2], "its signature is not"},
		"the key of another program": {
			documentSigned(t, "other", jwa.ES256, kid, documentClaims(nil)), "its signature is not",
		},
		"that key in the header too": {
			documentSigned(t, "other", jwa.ES256, header(map[string]any{"jwk": documentOther(t)}), documentClaims(nil)), "its signature is not",
		},
		"another key of the program": {
			documentSigned(t, "p384", jwa.ES384, kid, documentClaims(nil)), "its alg is none",
		},
		"the kid of no key": {
			documentSigned(t, "p256", jwa.ES256, map[string]any{"kid": "z"}, documentClaims(nil)), "its kid names none",
		},
		"no kid, and several keys": {
			documentSigned(t, "p256", jwa.ES256, nil, documentClaims(nil)), "its kid names none",
		},
		"another way with the same RSA key": {
			documentSigned(t, "rsa", jwa.RS512, map[string]any{"kid": "r"}, documentClaims(nil)), "its alg is none",
		},
		"something it must be read with": {
			documentSigned(t, "p256", jwa.ES256, header(map[string]any{"crit": []string{"beta"}, "beta": true}), documentClaims(nil)), "its crit names",
		},
	} {
		t.Run("wrong word: "+says, func(t *testing.T) {
			t.Parallel()
			documentProvesNothing(t, tc.word, keys, audiences, tc.wrong)
		})
	}

	t.Run("an algorithm the key is not for", func(t *testing.T) {
		t.Parallel()
		word := documentSigned(t, "rsa", jwa.RS256, map[string]any{"kid": "r"}, documentClaims(nil))
		documentProvesNothing(t, word, onlyPS, audiences, "its alg is none")
	})
	t.Run("no audience there is", func(t *testing.T) {
		t.Parallel()
		documentProvesNothing(t, good, keys, nil, "aud is not")
	})
	t.Run("a program with no id", func(t *testing.T) {
		t.Parallel()
		word := documentSigned(t, "p256", jwa.ES256, kid, documentClaims(map[string]any{"iss": "", "sub": ""}))
		_, _, err := Proof(word, keys, "", audiences, documentNow)
		require.ErrorIs(t, err, ErrProof)
	})
	t.Run("keys that cannot be read are no fault of the word", func(t *testing.T) {
		t.Parallel()
		_, _, err := Proof(good, json.RawMessage(`{"keys":`), documentClient, audiences, documentNow)
		require.Error(t, err)
		assert.NotErrorIs(t, err, ErrProof)
	})
}

// documentOther is the public half of the key of another program, for the header of a word.
func documentOther(t *testing.T) jwk.Key {
	t.Helper()
	key, err := jwk.FromRaw(documentSigner(t, "other").Public())
	require.NoError(t, err)
	return key
}

// documentProvesNothing holds a word to prove nothing, for a rule that is named, with nothing of the word in the error.
func documentProvesNothing(t *testing.T, word string, keys json.RawMessage, audiences []string, wrong string) {
	t.Helper()
	jti, untilMs, err := Proof(word, keys, documentClient, audiences, documentNow)
	require.ErrorIs(t, err, ErrProof)
	assert.ErrorContains(t, err, wrong)
	assert.Empty(t, jti)
	assert.Zero(t, untilMs)
	said := slices.DeleteFunc(strings.Split(word, "."), func(part string) bool { return len(part) < 8 })
	for _, sent := range append(said, "beta", "example.com", "word-1") {
		assert.NotContains(t, err.Error(), sent)
	}
}
