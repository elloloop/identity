package app

import (
	"fmt"
	"time"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/store"
)

// makeEvent makes what happened: the list an auditor reads, and what is sent to a project's listeners.
func makeEvent(h *host, a *areas) error {
	meters, err := event.NewMeters(observability.MeterFor(h.meters))
	if err != nil {
		return fmt.Errorf("counting events: %w", err)
	}
	return put("event", &a.event.Service, event.New, event.Deps{
		DB:         h.db,
		Deliveries: store.NewEventDeliveries(h.db),
		Listeners:  store.NewWebhookSubscriptions(h.db),
		Audits:     store.NewAuditEvents(h.db),
		Requests:   store.NewClientRequests(h.db),
		Teller:     &a.message,
		Domains:    &a.message,
		Projects:   &a.settings,
		Seals:      h.secrets,
		Hosts:      h.out,
		Owners:     h.own,
		Sender:     h.events,
		Sending:    sendingOf(h.cfg),
		Meters:     meters,
		Now:        h.now,
		Log:        h.log,
	})
}

// sendingOf reads how events are sent to listeners. The host says it in seconds.
func sendingOf(cfg *config.Config) event.Sending {
	ms := func(seconds int) int64 { return (time.Duration(seconds) * time.Second).Milliseconds() }
	return event.Sending{
		On:            cfg.WebhooksEnabled,
		FirstWaitMs:   ms(cfg.WebhooksBackoffBaseSeconds),
		LongestWaitMs: ms(cfg.WebhooksBackoffMaxSeconds),
		EveryMs:       ms(cfg.WebhooksWorkerIntervalSeconds),
		AtOnce:        cfg.WebhooksBatchSize,
	}
}
