//go:build integration

package integration

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
)

// The variables v6.0.0 removed refuse boot, naming what replaces each, so a
// deployment that still sets one learns of it at once rather than run with a
// setting nothing reads.
func TestRemovedEnvironmentVariables_RefuseBoot(t *testing.T) {
	for _, name := range []string{
		"GATEWAY_NON_HUMAN_IDENTITY_KEYS_ENABLED",
		"GATEWAY_AGENTS_MAX_PER_OWNER",
		"GATEWAY_AGENT_MACHINE_ENABLED",
		"GATEWAY_AGENT_MACHINE_CHALLENGE_PER_IP",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "true")
			err := config.Load().Validate()
			require.Error(t, err)
			require.Contains(t, err.Error(), name)
		})
	}
}
