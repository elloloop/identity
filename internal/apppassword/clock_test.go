package apppassword

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/identity"
)

func TestNewTakesItsClock(t *testing.T) {
	t.Parallel()

	t.Run("a clock that is given is read", func(t *testing.T) {
		t.Parallel()
		s := New(Deps{Now: func() int64 { return 42 }})
		assert.Equal(t, int64(42), s.now())
	})

	t.Run("none is the server's own", func(t *testing.T) {
		t.Parallel()
		s := New(Deps{})
		before := identity.NowMs()
		read := s.now()
		assert.GreaterOrEqual(t, read, before)
		assert.LessOrEqual(t, read, identity.NowMs())
	})
}
