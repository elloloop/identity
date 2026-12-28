package tenant

import (
	"encoding/base64"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// makingRefused checks that err is a refusal with this code and this reason.
func makingRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code, refused.Code)
	assert.Equal(t, reason, refused.Reason)
	assert.NotEmpty(t, refused.Say)
}

// makingRaw is a cursor that holds a text.
func makingRaw(text string) string { return base64.RawURLEncoding.EncodeToString([]byte(text)) }

func TestWriteCursor(t *testing.T) {
	t.Parallel()
	cursor := writeCursor(1_800_000_000_000, "acme.1")
	assert.NotContains(t, cursor, "=")
	atMs, id, err := readCursor(cursor)
	require.NoError(t, err)
	assert.EqualValues(t, 1_800_000_000_000, atMs)
	assert.Equal(t, "acme.1", id)
}

func TestReadCursor(t *testing.T) {
	t.Parallel()
	atMs, id, err := readCursor("")
	require.NoError(t, err, "an empty one is the beginning")
	assert.Zero(t, atMs)
	assert.Empty(t, id)

	for name, cursor := range map[string]string{
		"no base64url":          "1000.acme",
		"with padding":          base64.URLEncoding.EncodeToString([]byte("1000.acm")),
		"with a line break":     makingRaw("1000.acme") + "\n",
		"no dot":                makingRaw("1000acme"),
		"no time":               makingRaw(".acme"),
		"a time that is a word": makingRaw("soon.acme"),
		"a time below 0":        makingRaw("-1.acme"),
		"a time with a sign":    makingRaw("+1000.acme"),
		"a time past any":       makingRaw("9223372036854775808.acme"),
		"no id":                 makingRaw("1000."),
		"a blank id":            makingRaw("1000.  "),
		"an id too long":        writeCursor(1000, strings.Repeat("a", 129)),
		"no UTF-8":              makingRaw("1000.ac\xffme"),
		"a NUL":                 makingRaw("1000.ac\x00me"),
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := readCursor(cursor)
			makingRefused(t, err, connect.CodeInvalidArgument, refusal.TenantCursorInvalid)
		})
	}

	_, id, err = readCursor(writeCursor(0, strings.Repeat("a", 128)))
	require.NoError(t, err)
	assert.Len(t, id, 128)
}

func FuzzReadCursor(f *testing.F) {
	f.Add(int64(1000), "acme", "")
	f.Add(int64(0), "a.b", writeCursor(1000, "acme"))
	f.Add(int64(-1), "", makingRaw("0010.acme"))
	f.Add(int64(1), "ac\x00me", "MTAwMC5hY21l\n")
	f.Fuzz(func(t *testing.T, atMs int64, id, cursor string) {
		if atMs >= 0 && strings.TrimSpace(id) != "" && len(id) <= 128 && storable(id) {
			readMs, readID, err := readCursor(writeCursor(atMs, id))
			require.NoError(t, err)
			assert.Equal(t, atMs, readMs)
			assert.Equal(t, id, readID)
		}
		readMs, readID, err := readCursor(cursor)
		if err != nil {
			makingRefused(t, err, connect.CodeInvalidArgument, refusal.TenantCursorInvalid)
			return
		}
		if cursor != "" {
			assert.Equal(t, cursor, writeCursor(readMs, readID), "only what is written is read")
		}
	})
}

func TestWriteTextCursor(t *testing.T) {
	t.Parallel()
	for name, place := range map[string]struct{ text, id string }{
		"an address":      {"alice@acme.example", "one"},
		"a text of dots":  {"4..1.", "one"},
		"without an id":   {"Everybody", ""},
		"another script":  {"Команда", "one"},
		"a text of blank": {" ", "one"},
	} {
		t.Run(name, func(t *testing.T) {
			text, id, err := readTextCursor(writeTextCursor(place.text, place.id))
			require.NoError(t, err)
			assert.Equal(t, place.text, text)
			assert.Equal(t, place.id, id)
		})
	}
}

func TestReadTextCursor(t *testing.T) {
	t.Parallel()
	text, id, err := readTextCursor("")
	require.NoError(t, err, "an empty one is the beginning")
	assert.Empty(t, text)
	assert.Empty(t, id)

	for name, cursor := range map[string]string{
		"no base64url":               "4.acmeone",
		"no length":                  makingRaw("acmeone"),
		"a length that is a word":    makingRaw("four.acmeone"),
		"a length with a sign":       makingRaw("+4.acmeone"),
		"a length past the end":      makingRaw("8.acmeone"),
		"a length of 0":              makingRaw("0.acmeone"),
		"a length below 0":           makingRaw("-1.acmeone"),
		"a length inside a letter":   makingRaw("1.éone"),
		"more than anybody writes":   writeTextCursor(strings.Repeat("a", 1000), ""),
		"no UTF-8":                   makingRaw("4.ac\xffeone"),
		"a NUL in the text":          makingRaw("4.ac\x00eone"),
		"a NUL in the id":            makingRaw("4.acmeo\x00e"),
		"a cursor of the other kind": writeCursor(1_800_000_000_000, "acme"),
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := readTextCursor(cursor)
			makingRefused(t, err, connect.CodeInvalidArgument, refusal.TenantCursorInvalid)
		})
	}
}

func FuzzReadTextCursor(f *testing.F) {
	f.Add("alice@acme.example", "one", "")
	f.Add("4..1.", "", writeTextCursor("acme", "one"))
	f.Add("", "one", makingRaw("04.acmeone"))
	f.Add("é", "\xff", makingRaw("1.éone"))
	f.Fuzz(func(t *testing.T, text, id, cursor string) {
		if text != "" && len(text)+len(id) < 900 && storable(text) && storable(id) {
			readText, readID, err := readTextCursor(writeTextCursor(text, id))
			require.NoError(t, err)
			assert.Equal(t, text, readText)
			assert.Equal(t, id, readID)
		}
		readText, readID, err := readTextCursor(cursor)
		if err != nil {
			makingRefused(t, err, connect.CodeInvalidArgument, refusal.TenantCursorInvalid)
			return
		}
		if cursor != "" {
			assert.Equal(t, cursor, writeTextCursor(readText, readID), "only what is written is read")
		}
	})
}

func TestPageOf(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct{ asked, want int }{
		"none asked for": {0, 50},
		"below none":     {-1, 50},
		"one":            {1, 1},
		"the most":       {200, 200},
		"one more":       {201, 200},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, test.want, pageOf(test.asked, 50, 200))
		})
	}
}
