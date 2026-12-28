package words

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
)

// Whoever serves a project's pages asks for this list, so each page a link goes to is on it, once.
func TestPages(t *testing.T) {
	t.Parallel()
	got := Pages()
	assert.True(t, slices.IsSorted(got))
	assert.Len(t, slices.Compact(slices.Clone(got)), len(got))
	for kind, page := range pages {
		assert.Contains(t, got, page, "%s", kind)
	}
}
