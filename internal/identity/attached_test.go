package identity

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestAttachedLoginStopsAfterItsDays(t *testing.T) {
	t.Parallel()
	used := time.Date(2026, 1, 31, 9, 30, 0, 0, time.UTC)
	a := AttachedLogin{LastUsedAtMs: used.UnixMilli()}
	for name, tc := range map[string]struct {
		days int
		want time.Time
	}{
		"a day":                       {1, time.Date(2026, 2, 1, 9, 30, 0, 0, time.UTC)},
		"ninety days":                 {90, time.Date(2026, 5, 1, 9, 30, 0, 0, time.UTC)},
		"more than an int32 can hold": {365, time.Date(2027, 1, 31, 9, 30, 0, 0, time.UTC)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, time.UnixMilli(a.StopsAtMs(tc.days)).UTC())
		})
	}
}
