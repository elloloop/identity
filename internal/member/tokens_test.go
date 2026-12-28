package member

import (
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewToken(t *testing.T) {
	t.Parallel()
	token, hash := newToken()
	assert.Len(t, token, 43)
	secret, err := base64.RawURLEncoding.DecodeString(token)
	require.NoError(t, err, "a link holds it as it is")
	assert.Len(t, secret, 32)
	assert.Equal(t, tokenHash(token), hash)

	another, anotherHash := newToken()
	assert.NotEqual(t, token, another)
	assert.NotEqual(t, hash, anotherHash)
}

func TestTokenHash(t *testing.T) {
	t.Parallel()
	const digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" // Of "abc", as FIPS 180-2 gives it.
	assert.Equal(t, digest, tokenHash("abc"))
	for name, token := range map[string]string{"a space before": " abc", "a space after": "abc ", "a capital": "Abc", "none": ""} {
		assert.NotEqual(t, digest, tokenHash(token), name)
		assert.Len(t, tokenHash(token), 64, name)
	}
}
