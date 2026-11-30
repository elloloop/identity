package service

import (
	"fmt"
	"strconv"
)

// errMalformedCursor refuses a cursor that is not one a listing handed out.
// It is refused rather than read as the start: a client that restarts on a
// bad cursor would page forever.
var errMalformedCursor = fmt.Errorf("%w: malformed cursor", ErrInvalidArgument)

// parseOffsetCursor reads the cursor of a listing paged by offset: empty is
// the start, anything else a non-negative integer.
func parseOffsetCursor(cursor string) (int, error) {
	if cursor == "" {
		return 0, nil
	}
	offset, err := strconv.Atoi(cursor)
	if err != nil || offset < 0 {
		return 0, errMalformedCursor
	}
	return offset, nil
}

// pageByOffset is the page of items that starts at the cursor's offset and
// holds at most limit of them, with the cursor of the next page, empty on the
// last. A cursor past the end of items is refused: no listing hands one out.
func pageByOffset[T any](items []T, cursor string, limit int) ([]T, string, error) {
	offset, err := parseOffsetCursor(cursor)
	if err != nil {
		return nil, "", err
	}
	if offset > len(items) {
		return nil, "", fmt.Errorf("%w: cursor is past the end of the listing", ErrInvalidArgument)
	}
	end := min(limit, len(items)-offset) + offset
	next := ""
	if end < len(items) {
		next = strconv.Itoa(end)
	}
	return items[offset:end], next, nil
}
