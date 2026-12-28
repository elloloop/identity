package events

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// Subscription is one project's webhook endpoint, which receives the events of
// that project whose type is in EventTypes. Secret is the project's own HMAC
// key for this endpoint, so a subscriber can verify that the webhook came from
// this server, and no other project's key produces a signature it accepts.
type Subscription struct {
	ID         string
	ProjectID  string
	URL        string
	Secret     string
	EventTypes []EventType // empty ⇒ all types
}

// Delivery is one event on its way to one subscription. The payload is the
// exact bytes every attempt sends, so a retry re-sends an identical body,
// which is what makes delivery idempotent by event id on the receiving end.
type Delivery struct {
	EventID        string
	ProjectID      string
	SubscriptionID string
	Payload        []byte
}

// Sender delivers one signed webhook to sub. Deliver returns nil on a 2xx
// acknowledgement and an error otherwise, so that the delivery is tried again.
type Sender interface {
	Deliver(ctx context.Context, d *Delivery, sub Subscription) error
}

// maxResponseDrain bounds how much of a subscriber's response body is read,
// and discarded, so the connection can be reused. The body is never kept,
// logged or returned: a subscriber's server cannot make this server repeat
// what it answered.
const maxResponseDrain = 64 << 10

// httpSender is the production Sender. It POSTs the payload with the HMAC
// signature and event-id headers and treats any 2xx as success.
type httpSender struct {
	client *http.Client
}

// NewHTTPSender returns a Sender that posts through client. The client
// decides which addresses may be reached and whether a redirect is followed.
// For endpoints a project supplied it must dial through the outbound guard
// and follow no redirect (netguard.Policy.NewHTTPClient), so that a 3xx is
// answered as the failure it is.
func NewHTTPSender(client *http.Client) Sender {
	return &httpSender{client: client}
}

// Deliver implements Sender.
func (s *httpSender) Deliver(ctx context.Context, d *Delivery, sub Subscription) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sub.URL, bytes.NewReader(d.Payload))
	if err != nil {
		return fmt.Errorf("events: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(SignatureHeader, sign(sub.Secret, d.Payload))
	req.Header.Set(EventIDHeader, d.EventID)
	resp, err := s.client.Do(req)
	if err != nil {
		return deliveryError(req.URL, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseDrain))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("events: non-2xx response: %d", resp.StatusCode)
	}
	return nil
}

// deliveryError describes a delivery that failed before an answer by the
// endpoint's host, the operation and its cause only. The client's own error
// (a *url.Error) repeats the whole URL, whose path or query may carry a
// token the project put there; it is logged and stored as the delivery's
// last error, so it is not passed on.
func deliveryError(endpoint *url.URL, err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return fmt.Errorf("events: deliver to %s: %s: %w", endpoint.Host, urlErr.Op, urlErr.Err)
	}
	return fmt.Errorf("events: deliver to %s: %w", endpoint.Host, err)
}
