package grant

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/identity"
)

// A company knows somebody by the name their place there hangs on, and by no other they have.
func TestNameThere(t *testing.T) {
	t.Parallel()
	v := identity.Visitor{Identifiers: []identity.Identifier{
		{ID: "private", Value: "ann@example.com"},
		{ID: "work", Value: "ann@acme.example"},
	}}
	v.Membership.IdentifierID = "work"
	assert.Equal(t, "ann@acme.example", nameThere(v))
	v.Membership.IdentifierID = ""
	assert.Empty(t, nameThere(v))
	v.Membership.IdentifierID = "gone"
	assert.Empty(t, nameThere(v))
}
