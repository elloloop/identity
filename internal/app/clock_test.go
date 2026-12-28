package app

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/identity"
)

// hostTime is what the clock of the host shows in these tests, years away from
// the one of the machine that runs them.
var hostTime = time.Date(2040, time.March, 4, 5, 6, 7, 0, time.UTC)

func TestClocked(t *testing.T) {
	t.Parallel()

	t.Run("follows the clock", func(t *testing.T) {
		t.Parallel()
		ms := hostTime.UnixMilli()
		now := clocked(func() int64 { return ms })
		assert.True(t, hostTime.Equal(now()))
		ms += 1500
		assert.True(t, hostTime.Add(1500*time.Millisecond).Equal(now()))
	})

	t.Run("is in UTC", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, time.UTC, clocked(hostTime.UnixMilli)().Location())
	})
}

func TestDepsClock(t *testing.T) {
	t.Parallel()

	t.Run("one that is given is read", func(t *testing.T) {
		t.Parallel()
		now := Deps{Clock: func() time.Time { return hostTime }}.clock()
		assert.Equal(t, hostTime, now())
	})

	t.Run("none is the one of the server", func(t *testing.T) {
		t.Parallel()
		before := identity.NowMs()
		read := Deps{}.clock()().UnixMilli()
		assert.GreaterOrEqual(t, read, before)
		assert.LessOrEqual(t, read, identity.NowMs())
	})
}
