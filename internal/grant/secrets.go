package grant

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/netip"
	"strings"
)

// The code that a program shows: shownLetters of shownAlphabet, with a dash in the middle.
const (
	shownAlphabet = "BCDFGHJKLMNPQRSTVWXZ"
	shownLetters  = 8
)

// The shortest and the longest verifier, as RFC 7636 has them.
const (
	leastVerifier = 43
	mostVerifier  = 128
)

// digest is what is kept of a code or a token. Each holds 256 random bits, so a plain digest cannot be guessed back.
func digest(secret string) []byte {
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}

// newSecret makes a code or a token: 256 random bits behind a beginning that says what it is, with the digest that is
// kept.
func newSecret(beginning string) (secret string, kept []byte) {
	var bits [32]byte
	_, _ = rand.Read(bits[:]) // It never fails: it ends the process when the system has no randomness.
	secret = beginning + base64.RawURLEncoding.EncodeToString(bits[:])
	return secret, digest(secret)
}

// newShown makes the code a program shows and a person types: eight letters of an alphabet with no vowels, so that it
// spells nothing, and with none that look alike, with a dash in the middle.
//
// A byte past the last whole round of the alphabet is thrown away, as it would make the first letters likelier.
func newShown() string {
	const rounds = 256 / len(shownAlphabet) * len(shownAlphabet)
	letters := make([]byte, 0, shownLetters)
	for len(letters) < shownLetters {
		var one [1]byte
		_, _ = rand.Read(one[:]) // As in newSecret.
		if int(one[0]) < rounds {
			letters = append(letters, shownAlphabet[int(one[0])%len(shownAlphabet)])
		}
	}
	return dashed(string(letters))
}

// readShown reads the code as somebody typed it: upper and lower case, spaces and dashes make no difference. It returns
// the code as newShown wrote it, which is what the digest is of. It is false for anything else, so that it is counted as
// wrong and never looked up.
func readShown(typed string) (string, bool) {
	letters := make([]byte, 0, shownLetters)
	for _, r := range typed {
		if r == ' ' || r == '-' {
			continue
		}
		if 'a' <= r && r <= 'z' {
			r += 'A' - 'a'
		}
		if len(letters) == shownLetters || !strings.ContainsRune(shownAlphabet, r) {
			return "", false
		}
		letters = append(letters, byte(r)) //nolint:gosec // G115: a letter of the alphabet, which is ASCII.
	}
	if len(letters) != shownLetters {
		return "", false
	}
	return dashed(string(letters)), true
}

// dashed is the letters of a code with the dash in the middle.
func dashed(letters string) string {
	return letters[:shownLetters/2] + "-" + letters[shownLetters/2:]
}

// solves says whether a verifier solves an S256 challenge (RFC 7636). The comparison takes the same time whatever
// differs.
func solves(challenge, verifier string) bool {
	if len(verifier) < leastVerifier || len(verifier) > mostVerifier {
		return false
	}
	for _, c := range []byte(verifier) {
		if !isUnreserved(c) {
			return false
		}
	}
	sum := sha256.Sum256([]byte(verifier))
	solved := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(solved), []byte(challenge)) == 1
}

// isUnreserved says whether a byte is one of the characters a verifier is made of.
func isUnreserved(c byte) bool {
	switch {
	case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		return true
	default:
		return strings.IndexByte("-._~", c) >= 0
	}
}

// networkKey is what a limit counts a network by: an IPv4 address whole, and an IPv6 address by its first 64 bits, as one
// household has all of those. A text that is no address is a key of its own.
func networkKey(network string) string {
	address, err := netip.ParseAddr(network)
	if err != nil {
		return network
	}
	address = address.Unmap().WithZone("")
	if address.Is4() {
		return address.String()
	}
	return netip.PrefixFrom(address, 64).Masked().String()
}
