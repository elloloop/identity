package grant

import (
	"encoding/base64"
	"math"
	"strings"
	"testing"
	"unicode/utf8"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/refusal"
)

// questionRaw is a cursor that holds a text.
func questionRaw(text string) string { return base64.RawURLEncoding.EncodeToString([]byte(text)) }

func TestWriteCursor(t *testing.T) {
	t.Parallel()
	for says, place := range map[string]struct {
		atMs int64
		word string
	}{
		"an id":                 {questionNow, "0b7e7c1e-6d5c-4c0e-9a35-4b1f0f6d2a11"},
		"an address with dots":  {questionNow, "https://agent.example/client.v2.json"},
		"the first of all":      {0, "a"},
		"the last of all":       {math.MaxInt64, "a"},
		"a word of dots":        {1, "..1."},
		"a word that is blank":  {1, " "},
		"a word of any script":  {1, "Команда"},
		"the longest word read": {1, strings.Repeat("é", mostCursorWord)},
	} {
		cursor := writeCursor(place.atMs, place.word)
		assert.Regexp(t, `^[A-Za-z0-9_-]+$`, cursor, "it goes into an address as it is: %s", says)
		atMs, word, err := readCursor(cursor)
		require.NoError(t, err, says)
		assert.Equal(t, place.atMs, atMs, says)
		assert.Equal(t, place.word, word, says)
	}
}

func TestReadCursor(t *testing.T) {
	t.Parallel()
	atMs, word, err := readCursor("")
	require.NoError(t, err, "an empty one is the beginning")
	assert.Zero(t, atMs)
	assert.Empty(t, word)

	for says, cursor := range map[string]string{
		"no base64url":      "1000.acme",
		"with padding":      base64.URLEncoding.EncodeToString([]byte("1000.acm")),
		"with a line break": questionRaw("1000.acme") + "\n",
		"the same bytes, written another way": func() string {
			// The last letter of ten bytes has four bits that mean nothing, and are 0 where writeCursor wrote them.
			whole := questionRaw("1000.acme!")
			return whole[:len(whole)-1] + string(whole[len(whole)-1]+1)
		}(),
		"no dot":                questionRaw("1000acme"),
		"no time":               questionRaw(".acme"),
		"a time that is a word": questionRaw("soon.acme"),
		"a time below 0":        questionRaw("-1.acme"),
		"a time with a sign":    questionRaw("+1000.acme"),
		"a time with a 0 first": questionRaw("01000.acme"),
		"a time past any":       questionRaw("9223372036854775808.acme"),
		"no word":               questionRaw("1000."),
		"a word too long":       writeCursor(1000, strings.Repeat("a", mostCursorWord+1)),
		"no UTF-8":              questionRaw("1000.ac\xffme"),
		"a NUL":                 questionRaw("1000.ac\x00me"),
	} {
		atMs, word, err := readCursor(cursor)
		refused := benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramCursorInvalid)
		assert.NotContains(t, refused.Say, "acme", says)
		assert.Zero(t, atMs, says)
		assert.Empty(t, word, says)
	}
}

func FuzzReadCursor(f *testing.F) {
	f.Add(int64(1000), "https://agent.example/client.json", "")
	f.Add(int64(0), "a.b", writeCursor(1000, "acme"))
	f.Add(int64(-1), "", questionRaw("0010.acme"))
	f.Add(int64(1), "ac\x00me", "MTAwMC5hY21l\n")
	f.Fuzz(func(t *testing.T, atMs int64, word, cursor string) {
		if atMs >= 0 && word != "" && len(word) <= mostCursorWord && utf8.ValidString(word) && !strings.Contains(word, "\x00") {
			readMs, readWord, err := readCursor(writeCursor(atMs, word))
			require.NoError(t, err)
			assert.Equal(t, atMs, readMs)
			assert.Equal(t, word, readWord)
		}
		readMs, readWord, err := readCursor(cursor)
		if err != nil {
			benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramCursorInvalid)
			return
		}
		if cursor != "" {
			assert.Equal(t, cursor, writeCursor(readMs, readWord), "only what is written is read")
		}
	})
}

func TestPageOf(t *testing.T) {
	t.Parallel()
	for asked, want := range map[int]int{math.MinInt: 50, -1: 50, 0: 50, 1: 1, 50: 50, 100: 100, 101: 100, math.MaxInt: 100} {
		assert.Equal(t, want, pageOf(asked), "%d", asked)
	}
}
