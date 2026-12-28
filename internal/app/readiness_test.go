package app

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The server takes requests as long as its database answers.
func TestTheServerIsReadyWhileItsDatabaseAnswers(t *testing.T) {
	deps, built := onDatabase(t, Deps{Config: newTestConfig()})
	probe := dbProbe{storeOf(deps.Repo)}
	require.NoError(t, probe.Ready(t.Context()))

	built.Close()
	assert.Error(t, probe.Ready(t.Context()))
}
