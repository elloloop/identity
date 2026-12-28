package app

import (
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
)

func TestAVariableThatWentIsNamedOnce(t *testing.T) {
	const name, value = "GATEWAY_WEBHOOKS_MAX_ATTEMPTS", "value-that-no-line-repeats"
	for _, tt := range []struct {
		name string
		set  bool
		want int
	}{
		{"set", true, 1},
		{"not set", false, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(name, value) // Puts the variable back after the test, whatever it was.
			if !tt.set {
				require.NoError(t, os.Unsetenv(name))
			}
			core, lines := observer.New(zap.DebugLevel)

			logBootNotices(config.Load(), service.ProjectAccessConfig{Mode: service.AccessModeOpen}, zap.New(core))

			named := lines.FilterMessage("variable_not_read").FilterField(zap.String("variable", name))
			assert.Equal(t, tt.want, named.Len())
			for _, line := range lines.All() {
				assert.NotContains(t, fmt.Sprint(line.Message, line.ContextMap()), value)
			}
		})
	}
}
