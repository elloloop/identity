package connect

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/session"
)

// A project that is closed is told of before anything about the account, as nobody may learn from a closed project what
// it would have asked of them.
func TestProjectGates(t *testing.T) {
	t.Parallel()
	gates := ProjectGates()
	assert.Equal(t, []session.Gate{projectOpen{}, namelessAllowed{}}, gates)

	gates[0] = nil
	assert.NotNil(t, ProjectGates()[0], "a caller that adds its own gates changes nobody else's")
}
