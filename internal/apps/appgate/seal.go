package appgate

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"golang.org/x/crypto/chacha20poly1305"
)

// What a gate seals, each for a use of its own, so that one is never taken for another.
const (
	insideUse  = "inside"
	startedUse = "started"
	idTokenUse = "id token"
)

// maxSealedBytes is what every browser keeps in one cookie, whose name counts too. A longer one it would drop without a
// word. The name of idTokenCookie is the longest beside a sealed text.
const maxSealedBytes = 4096 - len(idTokenCookie)

// errTooLong says that no browser would carry what was to be sealed.
var errTooLong = errors.New("it is too long for a browser to carry")

// inText is how sealed bytes are written. It takes one spelling only, so that a text that was changed is never the same.
var inText = base64.RawURLEncoding.Strict()

// sealer seals what a browser carries for a gate, so that nobody can read it or make one up.
type sealer struct{ aead cipher.AEAD }

// newSealer returns a sealer for a key of 32 bytes.
func newSealer(key []byte) (sealer, error) {
	// The nonces of this one are long enough to be random, and gates that share a key need not agree on them.
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return sealer{}, fmt.Errorf("taking the key of the gate: %w", err)
	}
	return sealer{aead: aead}, nil
}

// seal returns value as text for a cookie or an address, for one use in one tool.
func (s sealer) seal(use, tool string, value any) (string, error) {
	var plain bytes.Buffer
	encoder := json.NewEncoder(&plain)
	// It stands on no page, and an "&" of an address would take six characters.
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return "", fmt.Errorf("writing what is to be sealed: %w", err)
	}
	nonce := make([]byte, s.aead.NonceSize())
	_, _ = rand.Read(nonce) // It never fails: it ends the process when the system has no randomness.
	text := inText.EncodeToString(s.aead.Seal(nonce, nonce, plain.Bytes(), tiedTo(use, tool)))
	if len(text) > maxSealedBytes {
		return "", fmt.Errorf("sealing for the use %q: %w", use, errTooLong)
	}
	return text, nil
}

// open reads back what seal made for the same use and tool, and says false for anything else. What it says of time is
// for the caller to look at.
func (s sealer) open(use, tool, text string, into any) bool {
	if len(text) > maxSealedBytes {
		return false
	}
	sealed, err := inText.DecodeString(text)
	if err != nil || len(sealed) < s.aead.NonceSize() {
		return false
	}
	nonce, rest := sealed[:s.aead.NonceSize()], sealed[s.aead.NonceSize():]
	plain, err := s.aead.Open(nil, nonce, rest, tiedTo(use, tool))
	if err != nil {
		return false
	}
	return json.Unmarshal(plain, into) == nil
}

// tiedTo returns what a sealed text is tied to: the use and the tool, each with its length before it, so that no two
// pairs read alike.
func tiedTo(use, tool string) []byte {
	return []byte(strconv.Itoa(len(use)) + ":" + use + strconv.Itoa(len(tool)) + ":" + tool)
}
