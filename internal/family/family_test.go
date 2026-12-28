package family

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/identity"
)

func TestNew(t *testing.T) {
	t.Parallel()
	t.Run("the clock it is given", func(t *testing.T) {
		t.Parallel()
		s := New(Deps{Now: func() int64 { return 7 }})
		assert.EqualValues(t, 7, s.now())
		assert.EqualValues(t, 7, s.Now())
	})
	t.Run("the server's own where it is given none", func(t *testing.T) {
		t.Parallel()
		before := identity.NowMs()
		s := New(Deps{})
		assert.GreaterOrEqual(t, s.now(), before)
		assert.LessOrEqual(t, s.now(), identity.NowMs())
	})
}
