package kmsaws

import (
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/jwt"
)

// The token of a program and the word that a session ended say of themselves what they are, under a published key, so
// that neither is taken for the access token of a session.
func TestProgramAndLogoutTokensSayWhatTheyAre(t *testing.T) {
	t.Parallel()
	keys := newFakeKMS()
	keys.addKey(t, "arn:kid")
	now := time.Now()
	signer, err := New(t.Context(), Config{API: keys, Keys: []KeyRef{
		{KID: "kid", KeyARN: "arn:kid", NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)},
	}})
	require.NoError(t, err)
	const issuer = "https://login.acme.example"
	issued := time.Now().Unix()
	claims := map[string]any{
		"iss": issuer, "sub": "user-1", "aud": "https://files.acme.example", "client_id": "desktop",
		"act": map[string]any{"sub": "desktop"}, "grant": "grant", "scope": "files:read", "kind": jwt.SubjectHuman,
		"iat": issued, "exp": issued + 60, "jti": "jti",
	}
	header := func(token string) jws.Headers {
		t.Helper()
		key, ok := signer.Get("kid")
		require.True(t, ok)
		_, err := jws.Verify([]byte(token), jws.WithKey(jwa.RS256, key))
		require.NoError(t, err)
		message, err := jws.Parse([]byte(token))
		require.NoError(t, err)
		require.Len(t, message.Signatures(), 1)
		return message.Signatures()[0].ProtectedHeaders()
	}

	program, err := signer.SignProgramToken(t.Context(), claims)
	require.NoError(t, err)
	assert.Equal(t, jwt.ProgramTokenType, header(program).Type())
	assert.Equal(t, "kid", header(program).KeyID())
	read, err := jwt.VerifyProgramToken(program, signer, issuer)
	require.NoError(t, err)
	assert.Equal(t, "user-1", read.Sub)
	_, err = jwt.VerifyAccessToken(program, signer, "", "", false)
	assert.Error(t, err)

	logout, err := signer.SignLogoutToken(t.Context(), claims)
	require.NoError(t, err)
	assert.Equal(t, jwt.LogoutTokenType, header(logout).Type())
	assert.Equal(t, "kid", header(logout).KeyID())
	_, err = jwt.VerifyAccessToken(logout, signer, "", "", false)
	assert.Error(t, err)
	_, err = jwt.VerifyProgramToken(logout, signer, issuer)
	assert.Error(t, err)
}
