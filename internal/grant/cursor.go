package grant

import (
	"encoding/base64"
	"strconv"
	"strings"
	"unicode/utf8"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// mostCursorWord is the longest word of a cursor that is read. No id and no address of a program is as long.
const mostCursorWord = 600

// writeCursor keeps the place in a list that is ordered by a time and a word. A cursor grants nothing: it says where to go
// on, and the list it is used in decides what is read.
func writeCursor(atMs int64, word string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(atMs, 10) + "." + word))
}

// readCursor reads what writeCursor wrote, and refuses everything else. An empty one is the beginning.
//
// The word goes to the database, which takes no text that is not UTF-8 or holds a NUL.
func readCursor(cursor string) (atMs int64, word string, err error) {
	if cursor == "" {
		return 0, "", nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return 0, "", cursorRefused()
	}
	at, word, _ := strings.Cut(string(raw), ".")
	atMs, err = strconv.ParseInt(at, 10, 64)
	if err != nil || atMs < 0 || word == "" || utf8.RuneCountInString(word) > mostCursorWord ||
		!utf8.ValidString(word) || strings.Contains(word, "\x00") || writeCursor(atMs, word) != cursor {
		return 0, "", cursorRefused()
	}
	return atMs, word, nil
}

func cursorRefused() error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramCursorInvalid, "cursor is not one this list gave")
}

// pageOf is how many lines a list answers with: 50 where none was asked for, and never over 100.
func pageOf(asked int) int {
	if asked <= 0 {
		return 50
	}
	return min(asked, 100)
}
