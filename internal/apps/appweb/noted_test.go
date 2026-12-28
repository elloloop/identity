package appweb

import (
	"errors"
	"fmt"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

func TestNoted(t *testing.T) {
	t.Parallel()
	ended := identity.Refuse(connect.CodeUnauthenticated, refusal.AppSessionEnded, "this access token is not valid")

	for name, tt := range map[string]struct {
		err    error
		reason refusal.Reason // None: no line says that somebody was refused.
		why    string
	}{
		"a refusal":                        {err: fmt.Errorf("asking who it is: %w", ended), reason: refusal.AppSessionEnded},
		"one in the words of the protocol": {err: errUnserved, reason: refusal.AppRequestInvalid, why: "invalid_request"},
		"a fault":                          {err: errors.New("the database is gone")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			core, logs := observer.New(zapcore.DebugLevel)
			outcome := &observability.RequestOutcome{}
			ctx := observability.WithRequestOutcome(t.Context(), outcome)

			noted(ctx, zap.New(core), apps.TokenPath, tt.err)

			assert.Equal(t, string(tt.reason), outcome.Snapshot().RefusalCode, "the line of the request says it too")
			if tt.reason == "" {
				assert.Zero(t, logs.Len())
				return
			}
			lines := logs.All()
			require.Len(t, lines, 1)
			assert.Equal(t, refusal.MsgRPC, lines[0].Message)
			says := lines[0].ContextMap()
			assert.Equal(t, string(tt.reason), says["reason"])
			assert.Equal(t, apps.TokenPath, says["path"])
			if tt.why == "" {
				assert.NotContains(t, says, "why")
			} else {
				assert.Equal(t, tt.why, says["why"])
			}

			noted(ctx, zap.New(core), apps.TokenPath, tt.err)
			assert.Equal(t, 1, logs.Len(), "whoever refused it wrote its line already")
		})
	}
}
