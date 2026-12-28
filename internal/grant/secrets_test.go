package grant

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewSecret(t *testing.T) {
	t.Parallel()
	secret, kept := newSecret("pgc_")
	require.True(t, strings.HasPrefix(secret, "pgc_"))
	rest := strings.TrimPrefix(secret, "pgc_")
	assert.Len(t, rest, 43, "256 bits, with no padding")
	assert.Regexp(t, `^[A-Za-z0-9_-]+$`, rest, "it goes into an address as it is")

	sum := sha256.Sum256([]byte(secret))
	assert.Equal(t, sum[:], kept, "of the whole text")
	assert.Equal(t, kept, digest(secret))

	seen := map[string]bool{}
	for range 1000 {
		another, _ := newSecret("")
		assert.False(t, seen[another], "two are never the same")
		seen[another] = true
	}
}

func TestNewShown(t *testing.T) {
	t.Parallel()
	for _, letter := range "AEIOUY" {
		assert.NotContains(t, shownAlphabet, string(letter), "no vowel, so that it spells nothing")
	}

	const codes = 100_000
	count := map[rune]int{}
	for range codes {
		code := newShown()
		require.Len(t, code, shownLetters+1)
		require.Equal(t, byte('-'), code[shownLetters/2])
		for _, letter := range strings.ReplaceAll(code, "-", "") {
			count[letter]++
		}
	}
	require.Len(t, count, len(shownAlphabet), "all of the alphabet and nothing beside it")
	usual := codes * shownLetters / len(shownAlphabet)
	for _, letter := range shownAlphabet {
		// Chance moves such a count by about 200. Were the last bytes not thrown away, some letters would lack 2500.
		assert.InDelta(t, usual, count[letter], 1250, "%c", letter)
	}
}

func TestReadShown(t *testing.T) {
	t.Parallel()
	for _, typed := range []string{
		"BCDF-GHJK", "BCDFGHJK", "bcdf-ghjk", "bCdFgHjK", " BCDF - GHJK ", "B C D F G H J K", "BC-DF-GH-JK", "--BCDFGHJK--",
	} {
		code, ok := readShown(typed)
		assert.True(t, ok, typed)
		assert.Equal(t, "BCDF-GHJK", code, typed)
	}
	for says, typed := range map[string]string{
		"nothing":                          "",
		"a dash alone":                     "-",
		"seven letters":                    "BCDF-GHJ",
		"nine letters":                     "BCDF-GHJKL",
		"a vowel":                          "BCDF-GHJA",
		"a digit":                          "BCDF-GHJ1",
		"a letter of another script":       "\u0412CDF-GHJK", // Cyrillic, drawn as a B.
		"a letter that is wide":            "\uff22CDF-GHJK",
		"a letter that another's small is": "BCDF-GHJ\u212a", // The sign of Kelvin, whose small letter is k.
		"a dash that is another":           "BCDF\u2013GHJK",
		"a new line":                       "BCDF\nGHJK",
		"a NUL":                            "BCDF-GHJK\x00",
		"no UTF-8":                         "BCDF-GHJ\xff",
		"very many letters":                strings.Repeat("B", 100_000),
	} {
		code, ok := readShown(typed)
		assert.False(t, ok, says)
		assert.Empty(t, code, says)
	}

	code := newShown()
	read, ok := readShown(strings.ToLower(code))
	assert.True(t, ok)
	assert.Equal(t, digest(code), digest(read), "what is typed is found by the digest of what was shown")
}

func FuzzReadShown(f *testing.F) {
	for _, typed := range []string{"BCDF-GHJK", "bcdfghjk", "", "BCDF-GHJA", "\u0412CDF-GHJK", "\xff", "- - -"} {
		f.Add(typed)
	}
	f.Fuzz(func(t *testing.T, typed string) {
		code, ok := readShown(typed)
		if !ok {
			assert.Empty(t, code)
			return
		}
		assert.Regexp(t, "^["+shownAlphabet+"]{4}-["+shownAlphabet+"]{4}$", code)
		again, ok := readShown(code)
		assert.True(t, ok)
		assert.Equal(t, code, again)
	})
}

func TestSolves(t *testing.T) {
	t.Parallel()
	// The example of RFC 7636, appendix B.
	const (
		verifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
		challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	)
	assert.True(t, solves(challenge, verifier))
	assert.False(t, solves(challenge, verifier[:42]+"l"), "one letter of the verifier")
	assert.False(t, solves("F"+challenge[1:], verifier), "one letter of the challenge")
	assert.False(t, solves(challenge+"=", verifier), "with padding")
	assert.False(t, solves(challenge[:42], verifier))
	assert.False(t, solves(verifier, verifier), "a plain challenge is none")
	assert.False(t, solves("", verifier), "an empty challenge is solved by nothing")
	assert.False(t, solves("", ""))
	assert.False(t, solves(challenge, ""))

	of := func(verifier string) string { return base64.RawURLEncoding.EncodeToString(digest(verifier)) }
	for says, c := range map[string]struct {
		verifier string
		want     bool
	}{
		"43 characters":             {strings.Repeat("a", 43), true},
		"128 characters":            {strings.Repeat("a", 128), true},
		"42 characters":             {strings.Repeat("a", 42), false},
		"129 characters":            {strings.Repeat("a", 129), false},
		"every sign there may be":   {strings.Repeat("a", 39) + "-._~", true},
		"a sign there may not be":   {strings.Repeat("a", 42) + "+", false},
		"a letter that is no ASCII": {strings.Repeat("a", 42) + "é", false},
		"a space":                   {strings.Repeat("a", 42) + " ", false},
	} {
		assert.Equal(t, c.want, solves(of(c.verifier), c.verifier), says)
	}
}

func TestNetworkKey(t *testing.T) {
	t.Parallel()
	for says, c := range map[string]struct {
		one, other string
		same       bool
	}{
		"two addresses of one /64":          {"2001:db8:1:2::1", "2001:db8:1:2:ffff:ffff:ffff:ffff", true},
		"two /64 of one /48":                {"2001:db8:1:2::1", "2001:db8:1:3::1", false},
		"one address in two writings":       {"2001:db8::1", "2001:0DB8:0:0:0:0:0:1", true},
		"IPv4 in IPv6":                      {"192.0.2.7", "::ffff:192.0.2.7", true},
		"two IPv4 in IPv6":                  {"::ffff:192.0.2.7", "::ffff:192.0.2.8", false},
		"two IPv4 addresses side by side":   {"192.0.2.7", "192.0.2.8", false},
		"one address by way of two devices": {"fe80::1%eth0", "fe80::1%eth1", true},
		"nothing and nonsense":              {"", "somewhere", false},
		"nonsense and other nonsense":       {"somewhere", "elsewhere", false},
	} {
		assert.Equal(t, c.same, networkKey(c.one) == networkKey(c.other), says)
	}
	assert.Equal(t, "192.0.2.7", networkKey("::ffff:192.0.2.7"))
	assert.Equal(t, "2001:db8:1:2::/64", networkKey("2001:db8:1:2::1"))
	assert.Empty(t, networkKey(""))
	assert.Equal(t, "192.0.2.7:443", networkKey("192.0.2.7:443"), "an address with a port is none")
}
