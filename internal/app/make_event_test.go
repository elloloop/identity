package app

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

func TestMakeEvent(t *testing.T) {
	t.Parallel()

	t.Run("made", func(t *testing.T) {
		t.Parallel()
		peopleMade(t, "event", makeEvent)
	})

	for name, tc := range map[string]struct {
		on     bool
		code   connect.Code
		reason refusal.Reason
	}{
		"nobody listens where the host sends nothing": {false, connect.CodeFailedPrecondition, refusal.ListenersOff},
		"nobody listens on the network of the host":   {true, connect.CodeInvalidArgument, refusal.ListenerURLUnreachable},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h, _ := peopleHost(t, store.New(nil), func(deps *Deps) {
				deps.Config.WebhooksEnabled = tc.on
				deps.Outside.Resolver = hostNames{"inside.acme.example": "10.0.0.5"}
			})
			a := peopleAreas(t, h)
			ctx := identity.WithProject(t.Context(), identity.Project{ID: "acme-project"})
			_, secret, err := a.event.AddListener(ctx, "https://inside.acme.example/events", nil, false)
			peopleRefused(t, err, tc.code, tc.reason)
			assert.Empty(t, secret)
		})
	}
}

func TestSendingOf(t *testing.T) {
	t.Parallel()
	assert.Equal(t, event.Sending{}, sendingOf(&config.Config{}))
	assert.Equal(t, event.Sending{On: true, FirstWaitMs: 30_000, LongestWaitMs: 3_600_000, EveryMs: 5_000, AtOnce: 20},
		sendingOf(&config.Config{
			WebhooksEnabled: true, WebhooksBackoffBaseSeconds: 30, WebhooksBackoffMaxSeconds: 3600,
			WebhooksWorkerIntervalSeconds: 5, WebhooksBatchSize: 20,
		}))
}
