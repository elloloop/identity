package app

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/events"
)

func TestListenersOf(t *testing.T) {
	t.Parallel()
	assert.Empty(t, listenersOf(nil))
	assert.Equal(t, []events.Subscription{
		{ProjectID: "acme", URL: "https://acme.example/events", Secret: "one", EventTypes: []events.EventType{events.EventUserCreated}},
		{URL: "https://beta.example/events", Secret: "two"},
	}, listenersOf([]config.WebhookSubscription{
		{ProjectID: "acme", URL: "https://acme.example/events", Secret: "one", EventTypes: []events.EventType{events.EventUserCreated}},
		{URL: "https://beta.example/events", Secret: "two"},
	}), "one that names no project stays so: the import puts it into the default project")
}

func TestMailHasNoAddress(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		cfg  config.Config
		look string
		want bool
	}{
		"no mail at all":                 {},
		"one relay":                      {cfg: config.Config{SMTPHost: "mail.example.com"}, want: true},
		"several relays":                 {cfg: config.Config{SMTPProviders: "[{}]"}, want: true},
		"the address of the relay":       {cfg: config.Config{SMTPHost: "mail.example.com", SMTPFrom: "no-reply@example.com"}},
		"the address of the host's look": {cfg: config.Config{SMTPProviders: "[{}]"}, look: "no-reply@example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := &host{cfg: &tc.cfg}
			h.defaults.Look.SenderAddress = tc.look
			assert.Equal(t, tc.want, mailHasNoAddress(h))
		})
	}
}
