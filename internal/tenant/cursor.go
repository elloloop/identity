package tenant

import (
	"encoding/base64"
	"strconv"
	"strings"
	"unicode/utf8"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// How much of a cursor is read. No id and no text of a list is as long.
const (
	cursorIDMost   = 128
	cursorTextMost = 1000
)

// writeCursor keeps the place in a list that is ordered by a time and an id. A cursor grants nothing: it says where to
// go on, and the list it is used in decides what is read.
func writeCursor(atMs int64, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(atMs, 10) + "." + id))
}

// readCursor reads what writeCursor wrote, and refuses everything else. An empty one is the beginning.
func readCursor(cursor string) (atMs int64, id string, err error) {
	if cursor == "" {
		return 0, "", nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return 0, "", cursorRefused()
	}
	at, id, _ := strings.Cut(string(raw), ".")
	atMs, err = strconv.ParseInt(at, 10, 64)
	if err != nil || atMs < 0 || strings.TrimSpace(id) == "" || len(id) > cursorIDMost || !storable(id) ||
		writeCursor(atMs, id) != cursor {
		return 0, "", cursorRefused()
	}
	return atMs, id, nil
}

// writeTextCursor keeps the place in a list that is ordered by a text and an id, such as addresses or names. It says
// how long the text is, so whatever is in the text, it is known where the id begins.
func writeTextCursor(text, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(len(text)) + "." + text + id))
}

// readTextCursor reads what writeTextCursor wrote, and refuses everything else. An empty one is the beginning.
func readTextCursor(cursor string) (text, id string, err error) {
	if cursor == "" {
		return "", "", nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || len(raw) > cursorTextMost {
		return "", "", cursorRefused()
	}
	length, rest, _ := strings.Cut(string(raw), ".")
	ends, err := strconv.Atoi(length)
	if err != nil || ends < 1 || ends > len(rest) {
		return "", "", cursorRefused()
	}
	text, id = rest[:ends], rest[ends:]
	if !storable(text) || !storable(id) || writeTextCursor(text, id) != cursor {
		return "", "", cursorRefused()
	}
	return text, id, nil
}

// storable says whether the database takes a text as an argument. It refuses one that is not UTF-8 or holds a NUL.
func storable(text string) bool {
	return utf8.ValidString(text) && !strings.Contains(text, "\x00")
}

func cursorRefused() error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.TenantCursorInvalid, "cursor is not one this list gave")
}

// pageOf is how many lines a list answers with: usual where none was asked for, and never over most.
func pageOf(asked, usual, most int) int {
	if asked <= 0 {
		return usual
	}
	return min(asked, most)
}
