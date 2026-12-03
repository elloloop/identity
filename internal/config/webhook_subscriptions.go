package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/elloloop/identity/pkg/events"
)

// WebhookSubscription is one declared webhook endpoint of one project, parsed
// from the GATEWAY_WEBHOOK_SUBSCRIPTIONS JSON array (see
// Config.WebhookSubscriptions for how each driver reads it). Secret is the
// HMAC-SHA256 signing key the endpoint verifies against; it is sensitive and
// never logged.
type WebhookSubscription struct {
	// URL is the HTTPS endpoint the signed webhook is POSTed to. Plain HTTP is
	// accepted only for a loopback host (local development, on a driver
	// without a control plane), which the outbound address guard reaches only
	// when GATEWAY_OUTBOUND_ALLOW_CIDRS allows loopback.
	URL string `json:"url"`
	// Secret is the HMAC-SHA256 signing key. Required; never logged.
	Secret string `json:"secret"`
	// EventTypes filters which events reach this endpoint; empty ⇒ all types.
	// Every entry must be a known events.EventType.
	EventTypes []events.EventType `json:"event_types"`
	// ProjectID is the one project the subscription belongs to. Empty ⇒ the
	// default project, the one such an entry has always served.
	ProjectID string `json:"project_id,omitempty"`
}

// WebhookSubscriptionList parses and validates GATEWAY_WEBHOOK_SUBSCRIPTIONS.
// It returns the declared subscriptions, or an error when the JSON is
// malformed or any entry is invalid (empty/non-HTTPS URL, empty secret, or an
// unknown event type). An empty env var yields no subscriptions and no error:
// enabling webhooks without any subscription is a supported (if inert)
// configuration.
func (c *Config) WebhookSubscriptionList() ([]WebhookSubscription, error) {
	raw := strings.TrimSpace(c.WebhookSubscriptions)
	if raw == "" {
		return nil, nil
	}
	var subs []WebhookSubscription
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&subs); err != nil {
		return nil, fmt.Errorf(
			"config: GATEWAY_WEBHOOK_SUBSCRIPTIONS must be a JSON array of "+
				"{url,secret,event_types,project_id}: %w", err,
		)
	}
	for i := range subs {
		if err := subs[i].validate(); err != nil {
			return nil, fmt.Errorf("config: GATEWAY_WEBHOOK_SUBSCRIPTIONS[%d]: %w", i, err)
		}
	}
	return subs, nil
}

// validate enforces one subscription's invariants: an HTTPS URL (HTTP only
// for a loopback host), a non-empty secret, and only known event types.
func (s WebhookSubscription) validate() error {
	if _, err := parseHTTPSOrLoopbackURL(s.URL); err != nil {
		return err
	}
	if s.Secret == "" {
		return errors.New("secret must not be empty")
	}
	for _, t := range s.EventTypes {
		if !t.Valid() {
			return fmt.Errorf("unknown event type %q", t)
		}
	}
	return nil
}
