package proof_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/connection"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/internal/ways"
)

func TestEveryWayHasOneProver(t *testing.T) {
	t.Parallel()
	provers := append(ways.New(ways.Deps{}).Provers(), connection.New(connection.Deps{}))
	proved := make([]string, len(provers))
	for i, prover := range provers {
		proved[i] = prover.Way()
	}
	// A way with two provers would be in the list twice, and the default allows each way once.
	assert.ElementsMatch(t, settings.DefaultWays().Allowed, proved)
}
