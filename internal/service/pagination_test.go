package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseOffsetCursor(t *testing.T) {
	for cursor, want := range map[string]int{"": 0, "0": 0, "7": 7} {
		got, err := parseOffsetCursor(cursor)
		require.NoError(t, err, cursor)
		assert.Equal(t, want, got, cursor)
	}
	for _, cursor := range []string{"-1", "-9223372036854775808", "abc", "1.5", " 1", "99999999999999999999"} {
		_, err := parseOffsetCursor(cursor)
		assert.ErrorIs(t, err, ErrInvalidArgument, "cursor %q", cursor)
	}
}

func TestPageByOffset(t *testing.T) {
	items := []int{0, 1, 2, 3, 4}

	page, next, err := pageByOffset(items, "", 2)
	require.NoError(t, err)
	assert.Equal(t, []int{0, 1}, page)
	assert.Equal(t, "2", next)

	page, next, err = pageByOffset(items, next, 2)
	require.NoError(t, err)
	assert.Equal(t, []int{2, 3}, page)
	assert.Equal(t, "4", next)

	page, next, err = pageByOffset(items, next, 2)
	require.NoError(t, err)
	assert.Equal(t, []int{4}, page)
	assert.Empty(t, next, "the last page has no next cursor")

	page, next, err = pageByOffset(items, "5", 2)
	require.NoError(t, err)
	assert.Empty(t, page, "a cursor at the end is an empty page")
	assert.Empty(t, next)

	page, next, err = pageByOffset([]int(nil), "", 2)
	require.NoError(t, err)
	assert.Empty(t, page)
	assert.Empty(t, next)
}

func TestPageByOffset_RefusesACursorThatIsNotAPosition(t *testing.T) {
	items := []int{0, 1, 2}
	for _, cursor := range []string{"-1", "abc", "4", "9223372036854775807"} {
		assert.NotPanics(t, func() {
			_, _, err := pageByOffset(items, cursor, 2)
			assert.ErrorIs(t, err, ErrInvalidArgument, "cursor %q", cursor)
		})
	}
}

// Each listing that pages by offset refuses a cursor that is not a position,
// as an invalid argument, rather than slicing with it.
func TestOffsetListings_RefuseABadCursor(t *testing.T) {
	ctx := context.Background()
	db := newFakeDB()
	db.addUser("admin-1", "a@example.test", "A", "admin", "active")
	db.addGroup("g0", "G", "")
	listings := map[string]func(cursor string) error{
		"admin users": func(cursor string) error {
			_, _, _, err := newTestAdminService(db).ListUsers(ctx, "admin-1", "", "", cursor, 10, UserKindsHuman)
			return err
		},
		"groups": func(cursor string) error {
			_, _, err := newTestGroupService(db).ListGroups(ctx, "admin-1", cursor, 10)
			return err
		},
		"help requests": func(cursor string) error {
			_, _, _, err := newTestHelpService(db).ListHelpRequests(ctx, "admin-1", "", cursor, 10)
			return err
		},
		"audit events": func(cursor string) error {
			_, _, err := newTestProfileService(db).ListAuditEvents(ctx, "admin-1", AuditEventFilter{}, cursor, 10)
			return err
		},
	}
	for name, list := range listings {
		for _, cursor := range []string{"-1", "not-a-number", "1000"} {
			assert.NotPanics(t, func() {
				assert.ErrorIs(t, list(cursor), ErrInvalidArgument, "%s with cursor %q", name, cursor)
			})
		}
		assert.NoError(t, list(""), "%s from the start", name)
	}
}
