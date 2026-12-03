package events

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"
)

// DeliveryStatus is the lifecycle of one outbox row — one (event,
// subscription) delivery attempt-set.
type DeliveryStatus string

const (
	// StatusPending means the delivery is awaiting its first attempt or a
	// retry whose NextAttemptAt has not yet arrived.
	StatusPending DeliveryStatus = "pending"
	// StatusDelivered means the subscriber acknowledged the webhook (2xx).
	StatusDelivered DeliveryStatus = "delivered"
	// StatusFailed means the delivery will not be attempted again: it
	// exhausted its retry budget, or its subscription was deleted. An
	// exhausted budget is surfaced to the operator (audit/log), never
	// silently dropped.
	StatusFailed DeliveryStatus = "failed"
)

// ErrDeliveryExists is returned by EnqueueDelivery when an outbox row for
// the same (EventID, SubscriptionID) pair already exists. It makes
// enqueueing idempotent by event id: re-emitting an event that was already
// fanned out to a subscription is a no-op rather than a duplicate.
var ErrDeliveryExists = errors.New("events: delivery already enqueued for this event/subscription")

// Subscription is one project's webhook endpoint. The delivery engine fans
// an event out to every subscription of the event's project whose
// EventTypes filter matches (an empty filter matches all types). Secret is
// the project's own HMAC key for this endpoint, so a subscriber can verify
// that the webhook came from this server, and no other project's key
// produces a signature it accepts.
type Subscription struct {
	ID         string
	ProjectID  string
	URL        string
	Secret     string
	EventTypes []EventType // empty ⇒ all types
}

// matches reports whether this subscription should receive e. A
// subscription never receives another project's event, whatever store
// returned it.
func (s Subscription) matches(e Event) bool {
	if s.ProjectID == "" || s.ProjectID != e.ProjectID {
		return false
	}
	if len(s.EventTypes) == 0 {
		return true
	}
	for _, t := range s.EventTypes {
		if t == e.Type {
			return true
		}
	}
	return false
}

// Subscriptions is where the delivery engine reads a project's
// subscriptions. Both reads are scoped to one project: an id that belongs to
// another project is not found. The publisher reads ProjectSubscriptions
// when an event is emitted; the worker reads ProjectSubscription before
// every attempt, so a deleted subscription stops receiving at once and a
// rotated secret signs the next attempt.
type Subscriptions interface {
	// ProjectSubscriptions returns every subscription of projectID, for the
	// fan-out. It need not carry Secret, which the fan-out does not use.
	ProjectSubscriptions(ctx context.Context, projectID string) ([]Subscription, error)
	// ProjectSubscription returns projectID's subscription id, or nil when
	// the project has none by that id.
	ProjectSubscription(ctx context.Context, projectID, id string) (*Subscription, error)
}

// Delivery is one durable outbox row: a single event bound to a single
// subscription, with its attempt bookkeeping. The payload is the exact bytes
// every attempt sends, so a retry re-sends an identical body, which is what
// makes delivery idempotent by event id on the receiving end. The row holds
// neither the endpoint nor the secret: each attempt reads the subscription
// afresh from the delivery's project (Subscriptions.ProjectSubscription).
type Delivery struct {
	ID             string
	EventID        string
	ProjectID      string
	SubscriptionID string
	Payload        []byte
	Status         DeliveryStatus
	Attempts       int
	LastError      string
	NextAttemptAt  time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// OutboxStore is the persistence boundary for the delivery engine. An
// in-memory implementation (MemoryOutbox) backs tests and single-node
// runs; a SQL-backed store (postgres/sqlite) implements the same contract
// for durable, multi-replica delivery. All methods must be safe for
// concurrent use.
type OutboxStore interface {
	// EnqueueDelivery durably stores a pending delivery. It returns
	// ErrDeliveryExists when a row for the same (EventID, SubscriptionID)
	// already exists, so the caller's fan-out is idempotent.
	EnqueueDelivery(ctx context.Context, d *Delivery) error

	// ClaimDue returns up to limit pending deliveries whose NextAttemptAt
	// is at or before now, marking each claimed so a concurrent worker
	// does not pick the same row. The engine processes the returned batch
	// and reports the outcome via MarkDelivered / Reschedule / MarkFailed.
	ClaimDue(ctx context.Context, now time.Time, limit int) ([]*Delivery, error)

	// MarkDelivered records a successful delivery (2xx ack).
	MarkDelivered(ctx context.Context, id string, at time.Time) error

	// Reschedule records a failed attempt and sets the next retry time.
	Reschedule(ctx context.Context, id string, attempts int, lastErr string, nextAttemptAt time.Time) error

	// MarkFailed records a delivery that will not be attempted again.
	MarkFailed(ctx context.Context, id string, attempts int, lastErr string) error
}

// MemoryOutbox is an in-process OutboxStore. It is the differential
// reference the SQL stores are held to and backs unit tests + single-node
// deployments.
type MemoryOutbox struct {
	mu sync.Mutex
	// deliveries keyed by delivery ID.
	deliveries map[string]*Delivery
	// dedupe keyed by eventID + "\x00" + subscriptionID.
	dedupe map[string]string
	// claimed tracks delivery IDs currently in-flight in a worker so
	// ClaimDue does not hand the same row to two workers.
	claimed map[string]bool
}

// NewMemoryOutbox returns an empty in-memory outbox.
func NewMemoryOutbox() *MemoryOutbox {
	return &MemoryOutbox{
		deliveries: make(map[string]*Delivery),
		dedupe:     make(map[string]string),
		claimed:    make(map[string]bool),
	}
}

func dedupeKey(eventID, subID string) string { return eventID + "\x00" + subID }

// EnqueueDelivery implements OutboxStore.
func (m *MemoryOutbox) EnqueueDelivery(_ context.Context, d *Delivery) error {
	if d == nil {
		return errors.New("events: EnqueueDelivery: nil delivery")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	key := dedupeKey(d.EventID, d.SubscriptionID)
	if _, ok := m.dedupe[key]; ok {
		return ErrDeliveryExists
	}
	cp := *d
	cp.Payload = append([]byte(nil), d.Payload...)
	m.deliveries[cp.ID] = &cp
	m.dedupe[key] = cp.ID
	return nil
}

// ClaimDue implements OutboxStore.
func (m *MemoryOutbox) ClaimDue(_ context.Context, now time.Time, limit int) ([]*Delivery, error) {
	if limit <= 0 {
		return nil, errors.New("events: ClaimDue: limit must be > 0")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	due := make([]*Delivery, 0, limit)
	for id, d := range m.deliveries {
		if d.Status != StatusPending || m.claimed[id] {
			continue
		}
		if d.NextAttemptAt.After(now) {
			continue
		}
		due = append(due, d)
	}
	// Deterministic order (oldest NextAttemptAt first) so behaviour is
	// stable and testable.
	sort.Slice(due, func(i, j int) bool {
		if due[i].NextAttemptAt.Equal(due[j].NextAttemptAt) {
			return due[i].ID < due[j].ID
		}
		return due[i].NextAttemptAt.Before(due[j].NextAttemptAt)
	})
	if len(due) > limit {
		due = due[:limit]
	}
	out := make([]*Delivery, 0, len(due))
	for _, d := range due {
		m.claimed[d.ID] = true
		cp := *d
		cp.Payload = append([]byte(nil), d.Payload...)
		out = append(out, &cp)
	}
	return out, nil
}

// MarkDelivered implements OutboxStore.
func (m *MemoryOutbox) MarkDelivered(_ context.Context, id string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.deliveries[id]
	if !ok {
		return errors.New("events: MarkDelivered: unknown delivery")
	}
	d.Status = StatusDelivered
	d.UpdatedAt = at
	delete(m.claimed, id)
	return nil
}

// Reschedule implements OutboxStore.
func (m *MemoryOutbox) Reschedule(_ context.Context, id string, attempts int, lastErr string, nextAttemptAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.deliveries[id]
	if !ok {
		return errors.New("events: Reschedule: unknown delivery")
	}
	d.Status = StatusPending
	d.Attempts = attempts
	d.LastError = lastErr
	d.NextAttemptAt = nextAttemptAt
	d.UpdatedAt = nextAttemptAt
	delete(m.claimed, id)
	return nil
}

// MarkFailed implements OutboxStore.
func (m *MemoryOutbox) MarkFailed(_ context.Context, id string, attempts int, lastErr string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.deliveries[id]
	if !ok {
		return errors.New("events: MarkFailed: unknown delivery")
	}
	d.Status = StatusFailed
	d.Attempts = attempts
	d.LastError = lastErr
	delete(m.claimed, id)
	return nil
}

// Pending returns how many deliveries still await an attempt or a retry.
func (m *MemoryOutbox) Pending() int { return m.count(StatusPending) }

// Failed returns how many deliveries the worker gave up on.
func (m *MemoryOutbox) Failed() int { return m.count(StatusFailed) }

func (m *MemoryOutbox) count(status DeliveryStatus) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, d := range m.deliveries {
		if d.Status == status {
			n++
		}
	}
	return n
}

// Get returns a copy of a delivery by ID — a test/inspection seam.
func (m *MemoryOutbox) Get(id string) (Delivery, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.deliveries[id]
	if !ok {
		return Delivery{}, false
	}
	return *d, true
}

var _ OutboxStore = (*MemoryOutbox)(nil)
