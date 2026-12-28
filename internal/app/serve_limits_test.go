package app

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

const servedMinuteMs = 60_000

// servedIn is the context of a call to a project.
func servedIn(t *testing.T, projectID string) context.Context {
	t.Helper()
	return identity.WithProject(t.Context(), identity.Project{ID: projectID})
}

// servedWindows are windows over a clock that the test moves by the number returned with them.
func servedWindows() (*windows, *int64) {
	nowMs := hostTime.UnixMilli()
	return newWindows(func() int64 { return nowMs }), &nowMs
}

func TestWindowsTake(t *testing.T) {
	t.Parallel()

	t.Run("the last one and the next", func(t *testing.T) {
		t.Parallel()
		w, _ := servedWindows()
		ctx := servedIn(t, "acme")
		for range 3 {
			assert.True(t, w.take(ctx, "alice", 1, 3, servedMinuteMs))
		}
		assert.False(t, w.take(ctx, "alice", 1, 3, servedMinuteMs))
		assert.True(t, w.take(ctx, "bob", 1, 3, servedMinuteMs), "another key has its own")
	})

	t.Run("several at once, all or none", func(t *testing.T) {
		t.Parallel()
		w, _ := servedWindows()
		ctx := servedIn(t, "acme")
		assert.True(t, w.take(ctx, "alice", 3, 5, servedMinuteMs))
		assert.False(t, w.take(ctx, "alice", 3, 5, servedMinuteMs))
		assert.True(t, w.take(ctx, "alice", 2, 5, servedMinuteMs), "those that did not fit took nothing")
		assert.False(t, w.take(ctx, "alice", 1, 5, servedMinuteMs))
	})

	t.Run("after the window", func(t *testing.T) {
		t.Parallel()
		w, nowMs := servedWindows()
		ctx := servedIn(t, "acme")
		require.True(t, w.take(ctx, "alice", 1, 1, servedMinuteMs))
		*nowMs += servedMinuteMs - 1
		assert.False(t, w.take(ctx, "alice", 1, 1, servedMinuteMs))
		*nowMs++
		assert.True(t, w.take(ctx, "alice", 1, 1, servedMinuteMs))
		assert.False(t, w.take(ctx, "alice", 1, 1, servedMinuteMs))
	})

	t.Run("one key in two projects", func(t *testing.T) {
		t.Parallel()
		w, _ := servedWindows()
		acme, beta := servedIn(t, "acme"), servedIn(t, "beta")
		assert.True(t, w.take(acme, "alice", 1, 1, servedMinuteMs))
		assert.True(t, w.take(beta, "alice", 1, 1, servedMinuteMs))
		assert.False(t, w.take(acme, "alice", 1, 1, servedMinuteMs))
	})

	t.Run("two lengths count apart", func(t *testing.T) {
		t.Parallel()
		w, nowMs := servedWindows()
		ctx := servedIn(t, "acme")
		assert.True(t, w.take(ctx, "alice", 1, 1, servedMinuteMs))
		assert.True(t, w.take(ctx, "alice", 1, 1, 2*servedMinuteMs))
		*nowMs += servedMinuteMs
		assert.True(t, w.take(ctx, "alice", 1, 1, servedMinuteMs))
		assert.False(t, w.take(ctx, "alice", 1, 1, 2*servedMinuteMs), "the longer one runs still")
	})

	t.Run("no limit", func(t *testing.T) {
		t.Parallel()
		w, _ := servedWindows()
		ctx := servedIn(t, "acme")
		for range 20 {
			assert.True(t, w.take(ctx, "alice", 1, 0, servedMinuteMs))
			assert.True(t, w.take(ctx, "alice", 1, 1, 0))
		}
		assert.Empty(t, w.byLength, "nothing is counted")
	})
}

func TestWindowsGiveBack(t *testing.T) {
	t.Parallel()

	t.Run("one more fits", func(t *testing.T) {
		t.Parallel()
		w, _ := servedWindows()
		ctx := servedIn(t, "acme")
		require.True(t, w.take(ctx, "alice", 2, 2, servedMinuteMs))
		w.giveBack(ctx, "alice", servedMinuteMs)
		assert.True(t, w.take(ctx, "alice", 1, 2, servedMinuteMs))
		assert.False(t, w.take(ctx, "alice", 1, 2, servedMinuteMs))
	})

	t.Run("in one project alone", func(t *testing.T) {
		t.Parallel()
		w, _ := servedWindows()
		acme, beta := servedIn(t, "acme"), servedIn(t, "beta")
		require.True(t, w.take(acme, "alice", 1, 1, servedMinuteMs))
		require.True(t, w.take(beta, "alice", 1, 1, servedMinuteMs))
		w.giveBack(acme, "alice", servedMinuteMs)
		assert.False(t, w.take(beta, "alice", 1, 1, servedMinuteMs))
		assert.True(t, w.take(acme, "alice", 1, 1, servedMinuteMs))
	})

	t.Run("after the window", func(t *testing.T) {
		t.Parallel()
		w, nowMs := servedWindows()
		ctx := servedIn(t, "acme")
		require.True(t, w.take(ctx, "alice", 1, 1, servedMinuteMs))
		*nowMs += servedMinuteMs
		w.giveBack(ctx, "alice", servedMinuteMs)
		assert.True(t, w.take(ctx, "alice", 1, 1, servedMinuteMs))
		assert.False(t, w.take(ctx, "alice", 1, 1, servedMinuteMs), "the next window has no more than its own")
	})

	t.Run("of a length nobody asked for", func(t *testing.T) {
		t.Parallel()
		w, _ := servedWindows()
		ctx := servedIn(t, "acme")
		require.True(t, w.take(ctx, "alice", 1, 1, servedMinuteMs))
		w.giveBack(ctx, "alice", 2*servedMinuteMs)
		assert.False(t, w.take(ctx, "alice", 1, 1, servedMinuteMs))
		assert.Len(t, w.byLength, 1, "no count is made to give back to")
	})
}

func TestWindowsAllow(t *testing.T) {
	t.Parallel()
	w, _ := servedWindows()
	ctx := servedIn(t, "acme")
	for _, want := range []bool{true, true, false} {
		allowed, err := w.Allow(ctx, "alice", 2, servedMinuteMs)
		require.NoError(t, err)
		assert.Equal(t, want, allowed)
	}
}

func TestKeyedAllow(t *testing.T) {
	t.Parallel()
	w, _ := servedWindows()
	ctx := servedIn(t, "acme")
	phones := keyed{windows: w, name: "phones", size: fixed(3, time.Minute)}
	names := keyed{windows: w, name: "names", size: fixed(3, time.Minute)}
	for _, tc := range []struct {
		name  string
		limit keyed
		n     int
		want  bool
	}{
		{"those that fit", phones, 2, true},
		{"more than are left", phones, 2, false},
		{"the last one", phones, 1, true},
		{"one more", phones, 1, false},
		{"the same key under another limit", names, 3, true},
	} {
		allowed, err := tc.limit.Allow(ctx, "alice", tc.n)
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.want, allowed, tc.name)
	}
}

func TestFixed(t *testing.T) {
	t.Parallel()
	most, windowMs := fixed(7, 90*time.Second)(t.Context())
	assert.Equal(t, 7, most)
	assert.Equal(t, int64(90_000), windowMs)
}
