package appgate

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// gateKey returns a key of 32 bytes that are all the same.
func gateKey(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

// gateSealer returns a sealer with one of the keys of gateKey.
func gateSealer(tb testing.TB, b byte) sealer {
	tb.Helper()
	s, err := newSealer(gateKey(b))
	require.NoError(tb, err)
	return s
}

func TestNewSealer(t *testing.T) {
	t.Parallel()
	_, err := newSealer(gateKey(1))
	require.NoError(t, err)
	for _, length := range []int{0, 16, 31, 33} {
		_, err := newSealer(make([]byte, length))
		require.Error(t, err, length)
	}
}

func TestSeal(t *testing.T) {
	t.Parallel()
	s := gateSealer(t, 1)
	want := started{Verifier: "a verifier", Nonce: "a nonce", Back: "/reports?from=1&to=2", Browser: "a digest", ExpiresAt: 1000}

	first, err := s.seal(startedUse, "reports", want)
	require.NoError(t, err)
	second, err := s.seal(startedUse, "reports", want)
	require.NoError(t, err)
	assert.NotEqual(t, first, second)
	for _, text := range []string{first, second} {
		assert.Regexp(t, `^[A-Za-z0-9_-]+$`, text)
		var got started
		require.True(t, s.open(startedUse, "reports", text, &got))
		assert.Equal(t, want, got)
	}
}

// TestTheLongestStateIsTaken holds a state to the 1024 characters that the identity service takes.
func TestTheLongestStateIsTaken(t *testing.T) {
	t.Parallel()
	longest := started{
		Verifier: strings.Repeat("V", 52), Nonce: strings.Repeat("N", 26), Browser: digest("a secret"),
		Back: "/?" + strings.Repeat("&", maxBackBytes-2), ExpiresAt: 1_924_992_000_000,
	}
	require.Equal(t, longest.Back, goodBack(longest.Back))
	text, err := gateSealer(t, 1).seal(startedUse, strings.Repeat("a", 63), longest)
	require.NoError(t, err)
	assert.LessOrEqual(t, len(text), 1024)
}

func TestSealTooLong(t *testing.T) {
	t.Parallel()
	_, err := gateSealer(t, 1).seal(idTokenUse, "reports", strings.Repeat("kept from the log ", 200))
	require.ErrorIs(t, err, errTooLong)
	assert.NotContains(t, err.Error(), "kept from the log")
}

func TestSealWhatJSONCannotSay(t *testing.T) {
	t.Parallel()
	_, err := gateSealer(t, 1).seal(idTokenUse, "reports", make(chan int))
	require.Error(t, err)
}

func TestOpen(t *testing.T) {
	t.Parallel()
	s := gateSealer(t, 1)
	sealed, err := s.seal(insideUse, "reports", "somebody")
	require.NoError(t, err)

	for name, tt := range map[string]struct {
		by              sealer
		use, tool, text string
		opens           bool
	}{
		"right":        {s, insideUse, "reports", sealed, true},
		"another tool": {s, insideUse, "wiki", sealed, false},
		"another use":  {s, startedUse, "reports", sealed, false},
		// The two run on into the same letters, and are told apart by their lengths.
		"a letter moved from the tool to the use": {s, insideUse + "r", "eports", sealed, false},
		"another key":          {gateSealer(t, 2), insideUse, "reports", sealed, false},
		"empty":                {s, insideUse, "reports", "", false},
		"shorter than a nonce": {s, insideUse, "reports", sealed[:20], false},
		"a letter less":        {s, insideUse, "reports", sealed[:len(sealed)-1], false},
		"a letter more":        {s, insideUse, "reports", sealed + "A", false},
		"not of the letters":   {s, insideUse, "reports", "!" + sealed[1:], false},
		"too long":             {s, insideUse, "reports", strings.Repeat("A", maxSealedBytes+4), false},
		"the longest there is": {s, insideUse, "reports", strings.Repeat("A", maxSealedBytes), false},
	} {
		var got string
		assert.Equal(t, tt.opens, tt.by.open(tt.use, tt.tool, tt.text, &got), name)
		if tt.opens {
			assert.Equal(t, "somebody", got, name)
		} else {
			assert.Empty(t, got, name)
		}
	}

	for i := range sealed {
		other := byte('A')
		if sealed[i] == other {
			other = 'B'
		}
		var got string
		assert.False(t, s.open(insideUse, "reports", sealed[:i]+string(other)+sealed[i+1:], &got), "letter %d", i)
	}

	var number int
	assert.False(t, s.open(insideUse, "reports", sealed, &number), "it holds a text and no number")
}

func FuzzOpen(f *testing.F) {
	s := gateSealer(f, 1)
	sealed, err := s.seal(insideUse, "reports", answer{SessionID: "a session"})
	require.NoError(f, err)
	other, err := gateSealer(f, 2).seal(insideUse, "reports", answer{SessionID: "a session"})
	require.NoError(f, err)
	for _, text := range []string{"", "A", sealed, other, sealed[1:], sealed + sealed, "{}", "\x00"} {
		f.Add(text)
	}
	// A line break inside the text is passed over by the decoder, and changes nothing that was sealed.
	unbroken := strings.NewReplacer("\r", "", "\n", "")
	f.Fuzz(func(t *testing.T, text string) {
		var got answer
		if !s.open(insideUse, "reports", text, &got) {
			return
		}
		// The engine runs the target in more than one process, and each seals with a nonce of its own: the text that
		// another of them sealed with this key opens here too, and is none of ours. So what opens is held to what
		// every sealed text has: it says what was sealed, and it is written the one way seal writes it, with no other
		// spelling of the same bytes.
		written := unbroken.Replace(text)
		bytesOf, err := inText.DecodeString(written)
		if err != nil || inText.EncodeToString(bytesOf) != written || got.SessionID != "a session" {
			t.Fatal("it opened a text that was not sealed")
		}
	})
}
