package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAVariableThatWentStopsTheStart(t *testing.T) {
	t.Run("not set", func(t *testing.T) {
		require.NoError(t, detectRemovedEnvVars())
	})

	t.Run("set, and the sentence names what to do", func(t *testing.T) {
		t.Setenv("GATEWAY_CAPTCHA_ENABLED", "")
		err := Load().Validate()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "GATEWAY_CAPTCHA_ENABLED")
		assert.Contains(t, err.Error(), "use GATEWAY_ASSURANCE_ENABLED")
	})
}
