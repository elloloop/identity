package jwt

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const programIssuer = "https://login.example.com"

// programTokenNow is the clock of these tests.
var programTokenNow = time.Unix(1_800_000_000, 0)

// programTokenClaims are the claims of a token of a non-human identity in a company, which has every claim there is.
// change may take some away or change them.
func programTokenClaims(change ...func(claims map[string]any)) map[string]any {
	claims := map[string]any{
		"iss": programIssuer, "sub": "builder", "aud": "https://tasks.example.com", "client_id": "https://editor.example.com/program.json",
		"act": map[string]string{"sub": "https://editor.example.com/program.json"}, "grant": "grant", "scope": "tasks:read tasks:write",
		"kind": "non_human", "owner": "alice", "tenant": "acme", "tenant_role": "member", "tenant_duties": []string{"billing"},
		"iat": programTokenNow.Unix(), "exp": programTokenNow.Unix() + 300, "jti": "token",
	}
	for _, apply := range change {
		apply(claims)
	}
	return claims
}

// programSigned signs a payload as it stands, under the type of a program's token.
func programSigned(tb testing.TB, signer *memSigner, payload []byte, alg jwa.SignatureAlgorithm, key any) string {
	tb.Helper()
	headers := jws.NewHeaders()
	require.NoError(tb, headers.Set(jws.TypeKey, ProgramTokenType))
	require.NoError(tb, headers.Set(jws.KeyIDKey, signer.activeKID))
	token, err := jws.Sign(payload, jws.WithKey(alg, key, jws.WithProtectedHeaders(headers)))
	require.NoError(tb, err)
	return string(token)
}

func TestVerifyProgramToken(t *testing.T) {
	t.Parallel()
	signer := newMemSigner(t, "kid")
	keys := clockedKeys{signer, programTokenNow}
	var private rsa.PrivateKey
	require.NoError(t, signer.byKID["kid"].jwk.Raw(&private))

	signed := func(profile string, change ...func(claims map[string]any)) string {
		token, err := signer.signClaims(t.Context(), programTokenClaims(change...), profile)
		require.NoError(t, err)
		return token
	}
	with := func(name string, value any) func(claims map[string]any) {
		return func(claims map[string]any) { claims[name] = value }
	}

	claims, err := VerifyProgramToken(signed(ProgramTokenType), keys, programIssuer)
	require.NoError(t, err)
	assert.Equal(t, &ProgramClaims{
		Issuer: programIssuer, Sub: "builder", Audience: "https://tasks.example.com",
		ClientID: "https://editor.example.com/program.json",
		Act:      map[string]string{"sub": "https://editor.example.com/program.json"},
		Grant:    "grant", Scope: "tasks:read tasks:write", Kind: "non_human", Owner: "alice",
		Tenant: "acme", TenantRole: "member", TenantDuties: []string{"billing"},
		IssuedAt: programTokenNow.Unix(), ExpiresAt: programTokenNow.Unix() + 300, ID: "token",
	}, claims)
	_, err = VerifyProgramToken(signed(ProgramTokenType, func(claims map[string]any) {
		for _, name := range []string{"owner", "tenant", "tenant_role", "tenant_duties"} {
			delete(claims, name)
		}
		claims["kind"], claims["sub"] = "person", "alice"
	}), keys, programIssuer)
	require.NoError(t, err)

	good, err := json.Marshal(programTokenClaims())
	require.NoError(t, err)
	public, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	require.NoError(t, err)
	session, err := signer.signClaims(t.Context(), Claims{Sub: "alice", SID: "sid", Opens: OpensAccount}.ClaimsMap(programTokenNow, time.Minute), "JWT")
	require.NoError(t, err)
	parts := strings.Split(signed(ProgramTokenType), ".")
	none := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"at+jwt","kid":"kid"}`))

	for name, token := range map[string]string{
		"nothing":                      "",
		"a session's token":            session,
		"as a session's token":         signed("JWT"),
		"as an unnamed kind":           signed(""),
		"as a ticket to sign out":      signed(OIDCLogoutTicketType),
		"as the word that one ended":   signed(LogoutTokenType),
		"two audiences":                signed(ProgramTokenType, with("aud", []string{"https://tasks.example.com", "https://notes.example.com"})),
		"no audience":                  signed(ProgramTokenType, func(claims map[string]any) { delete(claims, "aud") }),
		"another issuer":               signed(ProgramTokenType, with("iss", "https://login.example.org")),
		"made a minute from now":       signed(ProgramTokenType, with("iat", programTokenNow.Unix()+60)),
		"it says what a session opens": signed(ProgramTokenType, with("opens", OpensAccount)),
		"it names a session":           signed(ProgramTokenType, with("sid", "sid")),
		"another algorithm":            programSigned(t, signer, good, jwa.PS256, &private),
		"the public key as a secret":   programSigned(t, signer, good, jwa.HS256, public),
		"no algorithm":                 none + "." + parts[1] + ".",
		"no algorithm, and signed":     none + "." + parts[1] + "." + parts[2],
		"no signature":                 parts[0] + "." + parts[1] + ".",
		"another one's signature":      parts[0] + "." + parts[1] + "." + strings.Split(session, ".")[2],
		"a line break at its end":      signed(ProgramTokenType) + "\n",
		"two signatures": `{"payload":"` + parts[1] + `","signatures":[{"protected":"` + parts[0] + `","signature":"` + parts[2] +
			`"},{"protected":"` + parts[0] + `","signature":"` + parts[2] + `"}]}`,
		"more than 32768 bytes": signed(ProgramTokenType, with("note", strings.Repeat("a", 32768))),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			claims, err := VerifyProgramToken(token, keys, programIssuer)
			require.Error(t, err)
			assert.Nil(t, claims)
			assert.NotErrorIs(t, err, ErrTokenExpired)
			if len(token) > 100 {
				assert.NotContains(t, err.Error(), token[len(token)-20:], "no error has the token in it")
			}
		})
	}

	t.Run("it runs out", func(t *testing.T) {
		t.Parallel()
		token := signed(ProgramTokenType)
		_, err := VerifyProgramToken(token, clockedKeys{signer, programTokenNow.Add(299 * time.Second)}, programIssuer)
		require.NoError(t, err)
		_, err = VerifyProgramToken(token, clockedKeys{signer, programTokenNow.Add(300 * time.Second)}, programIssuer)
		require.ErrorIs(t, err, ErrTokenExpired)
	})
	t.Run("another key, and nobody's issuer", func(t *testing.T) {
		t.Parallel()
		_, err := VerifyProgramToken(signed(ProgramTokenType), clockedKeys{newMemSigner(t, "kid"), programTokenNow}, programIssuer)
		require.Error(t, err)
		_, err = VerifyProgramToken(signed(ProgramTokenType), clockedKeys{newMemSigner(t, "other"), programTokenNow}, programIssuer)
		require.Error(t, err)
		_, err = VerifyProgramToken(signed(ProgramTokenType, with("iss", "")), keys, "")
		require.Error(t, err)
	})
}

func FuzzVerifyProgramToken(f *testing.F) {
	signer := newMemSigner(f, "kid")
	keys := clockedKeys{signer, programTokenNow}
	key := signer.byKID["kid"].jwk
	good, err := json.Marshal(programTokenClaims())
	require.NoError(f, err)
	token, err := signer.signClaims(context.Background(), programTokenClaims(), ProgramTokenType)
	require.NoError(f, err)
	f.Add(token, good)
	f.Add("", []byte(`{}`))
	f.Add("a.b.c", []byte(`{"aud":["https://tasks.example.com"],"act":{"sub":null}}`))
	f.Add(token+".", []byte(`null`))

	f.Fuzz(func(t *testing.T, token string, payload []byte) {
		// What is sent is tried as it is, and as the claims of a token that this issuer signed.
		all := []string{token}
		if len(payload) > 0 {
			all = append(all, programSigned(t, signer, payload, jwa.RS256, key))
		}
		for _, sent := range all {
			claims, err := VerifyProgramToken(sent, keys, programIssuer)
			if err != nil {
				require.Nil(t, claims)
				continue
			}
			for _, value := range []string{claims.Grant, claims.Sub, claims.ClientID, claims.Audience, claims.Scope, claims.ID} {
				require.NotEmpty(t, value)
			}
			require.Equal(t, claims.ClientID, claims.Act["sub"])
			require.Equal(t, programIssuer, claims.Issuer)
		}
	})
}

func TestProgramClaims(t *testing.T) {
	t.Parallel()
	read := func(t *testing.T, change ...func(claims map[string]any)) (*ProgramClaims, error) {
		t.Helper()
		payload, err := json.Marshal(programTokenClaims(change...))
		require.NoError(t, err)
		return programClaims(payload)
	}

	claims, err := read(t)
	require.NoError(t, err)
	assert.Equal(t, "https://tasks.example.com", claims.Audience)
	assert.Equal(t, "acme", claims.Tenant)
	inAList, err := read(t, func(claims map[string]any) { claims["aud"] = []string{"https://tasks.example.com"} })
	require.NoError(t, err)
	assert.Equal(t, claims, inAList)

	for _, name := range []string{"iss", "sub", "aud", "client_id", "act", "grant", "scope", "kind", "owner", "iat", "exp", "jti"} {
		_, err := read(t, func(claims map[string]any) { delete(claims, name) })
		require.Error(t, err, name)
	}
	for _, name := range []string{"tenant_role", "tenant_duties"} {
		_, err := read(t, func(claims map[string]any) { delete(claims, name) })
		require.NoError(t, err, name)
	}
	for name, others := range map[string]map[string]any{
		"act of another program":              {"act": map[string]string{"sub": "https://other.example.com/program.json"}},
		"act of nobody":                       {"act": map[string]string{}},
		"an identity with no owner":           {"owner": ""},
		"a role in no company":                {"tenant": ""},
		"a list of no audience":               {"aud": []string{}},
		"a list of two":                       {"aud": []string{"https://tasks.example.com", "https://notes.example.com"}},
		"an audience that is a number":        {"aud": 7},
		"an end that is a word":               {"exp": "tomorrow"},
		"a beginning before there were any":   {"iat": -1},
		"nothing opened, but it speaks of it": {"opens": nil},
		"no session, but it speaks of one":    {"sid": nil},
	} {
		_, err := read(t, func(claims map[string]any) { maps.Copy(claims, others) })
		require.Error(t, err, name)
	}
	for _, payload := range []string{"", "null", "[]", `"text"`, "{"} {
		_, err := programClaims(json.RawMessage(payload))
		require.Error(t, err, payload)
	}
}
