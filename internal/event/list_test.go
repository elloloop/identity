package event

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const listAuditStart = int64(1_800_000_000_000)

// listAuditLine is a line of the project of ctx whose id sorts by n.
func listAuditLine(ctx context.Context, n int, atMs int64) identity.AuditEvent {
	project := identity.ProjectOf(ctx).ID
	return identity.AuditEvent{
		ID: fmt.Sprintf("%s-%05d", project, n), ProjectID: project, EventType: "entered", Actor: "ann", Target: "ann",
		Success: true, Details: json.RawMessage(`{}`), OccurredAtMs: atMs,
	}
}

func listAuditIDs(lines []identity.AuditEvent) []string {
	ids := make([]string, len(lines))
	for i, line := range lines {
		ids[i] = line.ID
	}
	return ids
}

func listAuditRefused(t *testing.T, err error) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, connect.CodeInvalidArgument, refused.Code)
	assert.Equal(t, refusal.AuditCursorInvalid, refused.Reason)
}

func TestServiceListAudit(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	audits := store.NewAuditEvents(db)
	s := New(Deps{DB: db, Audits: audits})

	t.Run("two pages with nothing twice while new lines come in", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		var lines []identity.AuditEvent
		for n := range 5 {
			lines = append(lines, listAuditLine(ctx, n, listAuditStart)) // all in one millisecond
		}
		require.NoError(t, audits.Insert(ctx, lines))
		want := listAuditIDs(lines)
		slices.Reverse(want)

		first, err := s.ListAudit(ctx, AuditAsked{Limit: 3})
		require.NoError(t, err)
		assert.Equal(t, want[:3], listAuditIDs(first.Lines))
		require.NotEmpty(t, first.Next)

		require.NoError(t, audits.Insert(ctx, []identity.AuditEvent{listAuditLine(ctx, 9, listAuditStart), listAuditLine(ctx, 10, listAuditStart+1)}))
		second, err := s.ListAudit(ctx, AuditAsked{Limit: 3, Cursor: first.Next})
		require.NoError(t, err)
		assert.Equal(t, want[3:], listAuditIDs(second.Lines))
		assert.Empty(t, second.Next)
	})

	t.Run("a page that ends the list names no next one", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		none, err := s.ListAudit(ctx, AuditAsked{})
		require.NoError(t, err)
		assert.Empty(t, none.Lines)
		assert.Empty(t, none.Next)

		require.NoError(t, audits.Insert(ctx, []identity.AuditEvent{listAuditLine(ctx, 1, 1), listAuditLine(ctx, 2, 2)}))
		page, err := s.ListAudit(ctx, AuditAsked{Limit: 2})
		require.NoError(t, err)
		assert.Len(t, page.Lines, 2)
		assert.Empty(t, page.Next)
	})

	t.Run("each filter", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		lines := make([]identity.AuditEvent, 5)
		for n := range lines {
			lines[n] = listAuditLine(ctx, n, listAuditStart+int64(n))
		}
		lines[1].Actor = "ben"
		lines[2].Target = "ben"
		lines[3].EventType = "a type of an older version"
		require.NoError(t, audits.Insert(ctx, lines))
		for _, tc := range []struct {
			name string
			a    AuditAsked
			want []int
		}{
			{"none", AuditAsked{}, []int{4, 3, 2, 1, 0}},
			{"who did it", AuditAsked{ActorID: "ben"}, []int{1}},
			{"whom it is about", AuditAsked{TargetID: "ben"}, []int{2}},
			{"its type", AuditAsked{Type: "a type of an older version"}, []int{3}},
			{"a type nobody writes", AuditAsked{Type: "nothing"}, nil},
			{"from a time, that one too", AuditAsked{FromMs: listAuditStart + 3}, []int{4, 3}},
			{"up to a time, that one too", AuditAsked{ToMs: listAuditStart + 1}, []int{1, 0}},
			{"between two times", AuditAsked{FromMs: listAuditStart + 1, ToMs: listAuditStart + 3}, []int{3, 2, 1}},
			{"two at once", AuditAsked{ActorID: "ann", ToMs: listAuditStart + 1}, []int{0}},
		} {
			page, err := s.ListAudit(ctx, tc.a)
			require.NoError(t, err, tc.name)
			want := make([]string, len(tc.want))
			for i, n := range tc.want {
				want[i] = lines[n].ID
			}
			assert.Equal(t, want, listAuditIDs(page.Lines), tc.name)
		}
	})

	t.Run("how many", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		lines := make([]identity.AuditEvent, 502)
		for n := range lines {
			lines[n] = listAuditLine(ctx, n, listAuditStart+int64(n))
		}
		require.NoError(t, audits.Insert(ctx, lines))
		for limit, want := range map[int]int{-1: 50, 0: 50, 1: 1, 500: 500, 501: 500} {
			page, err := s.ListAudit(ctx, AuditAsked{Limit: limit})
			require.NoError(t, err)
			assert.Len(t, page.Lines, want, "limit %d", limit)
			assert.NotEmpty(t, page.Next)
		}
	})

	t.Run("a cursor of another list", func(t *testing.T) {
		t.Parallel()
		_, err := s.ListAudit(ctx, AuditAsked{Cursor: base64.RawURLEncoding.EncodeToString([]byte("1800000000000.somebody"))})
		listAuditRefused(t, err)
	})

	t.Run("no project", func(t *testing.T) {
		t.Parallel()
		_, err := s.ListAudit(t.Context(), AuditAsked{})
		require.ErrorIs(t, err, store.ErrNoProject)
	})
}

func TestCursorAfter(t *testing.T) {
	t.Parallel()
	for _, line := range []identity.AuditEvent{
		{ID: "0123456789abcdef0123456789abcdef", OccurredAtMs: listAuditStart},
		{ID: "an.id.with.dots", OccurredAtMs: 1},
		{ID: "before-1970", OccurredAtMs: -5},
	} {
		cursor := cursorAfter(line)
		assert.NotContains(t, cursor, "=")
		at, id, err := startAfter(cursor)
		require.NoError(t, err, line.ID)
		assert.Equal(t, line.OccurredAtMs, at)
		assert.Equal(t, line.ID, id)
	}
}

func TestStartAfter(t *testing.T) {
	t.Parallel()
	whole := cursorAfter(identity.AuditEvent{ID: "0123456789abcdef0123456789abcdef", OccurredAtMs: listAuditStart})
	encoded := func(check uint32, place string) string {
		return base64.RawURLEncoding.EncodeToString(append(binary.BigEndian.AppendUint32(nil, check), place...))
	}

	at, id, err := startAfter("")
	require.NoError(t, err)
	assert.Zero(t, at)
	assert.Empty(t, id)

	for name, cursor := range map[string]string{
		"cut short by one":                   whole[:len(whole)-1],
		"cut short by four":                  whole[:len(whole)-4],
		"cut to nothing but its check":       whole[:6],
		"something behind it":                whole + "AAAA",
		"another time under the same check":  encoded(checkOf("1800000000000.somebody"), "1800000000001.somebody"),
		"a number, as an older version gave": "50",
		"a long one":                         "1000000000",
		"no base64":                          "not a cursor!",
		"made up":                            encoded(7, "1800000000000.somebody"),
		"no id":                              encoded(checkOf("1800000000000."), "1800000000000."),
		"no time":                            encoded(checkOf("yesterday.somebody"), "yesterday.somebody"),
		"neither":                            encoded(checkOf("1800000000000"), "1800000000000"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			at, id, err := startAfter(cursor)
			listAuditRefused(t, err)
			assert.Zero(t, at)
			assert.Empty(t, id)
		})
	}
}
