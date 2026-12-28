package service

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// An S256 code challenge is the SHA-256 of the verifier in URL-safe base64 without padding: 43 characters.
func TestValidS256Challenge(t *testing.T) {
	sum := sha256.Sum256([]byte("a code verifier of a client"))
	assert.True(t, ValidS256Challenge(base64.RawURLEncoding.EncodeToString(sum[:])))
	assert.True(t, ValidS256Challenge(strings.Repeat("aZ09-_x", 6)+"Q"), "every character of the alphabet")

	whole := strings.Repeat("A", 43)
	for name, challenge := range map[string]string{
		"nothing":               "",
		"one short":             whole[1:],
		"one long":              whole + "A",
		"with padding":          base64.URLEncoding.EncodeToString(sum[:]),
		"standard base64 plus":  whole[1:] + "+",
		"standard base64 slash": whole[1:] + "/",
		"a dot":                 whole[1:] + ".",
		"a space":               whole[1:] + " ",
		"a sign past z":         whole[1:] + "{",
		"a letter beyond ASCII": whole[2:] + "é",
	} {
		assert.False(t, ValidS256Challenge(challenge), name)
	}
}
