package member

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
)

// tokenBytes is how much of a link's secret is random.
const tokenBytes = 32

// newToken makes the secret of a link, and what is kept of it. The token goes into one mail, or into the one answer of a
// project that sends none, and is in no log line, row or event.
func newToken() (token, hash string) {
	secret := make([]byte, tokenBytes)
	_, _ = rand.Read(secret) // It never returns an error: without randomness the program ends.
	token = base64.RawURLEncoding.EncodeToString(secret)
	return token, tokenHash(token)
}

// tokenHash is what is kept of a token. A token is long and random, so one plain digest is enough to keep it from
// whoever reads the table.
func tokenHash(token string) string {
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}
