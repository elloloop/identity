package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// EventDeliveries keeps each event for each listener that wants it, until it was taken and for some days after.
//
// Table: event_deliveries
type EventDeliveries struct{ db *DB }

// NewEventDeliveries returns the store.
func NewEventDeliveries(db *DB) *EventDeliveries { return &EventDeliveries{db: db} }

// NewEvent is one event to keep.
type NewEvent struct {
	ID      string
	Type    string
	Payload []byte
	AtMs    int64
}

// DueDelivery is one event for one listener that a server has just taken to send.
type DueDelivery struct {
	EventID        string `db:"event_id"`
	SubscriptionID string `db:"subscription_id"`
	Payload        []byte `db:"payload"`
	CreatedAtMs    int64  `db:"created_at_ms"`
	// Tries counts this one too.
	Tries int32 `db:"tries"`
}

// EventUser is an account as an event about it shows it.
type EventUser struct {
	ID                 string `db:"id"`
	Email              string `db:"email"`
	EmailVerified      bool   `db:"email_verified"`
	Name               string `db:"name"`
	Status             string `db:"status"`
	MergedIntoUserID   string `db:"merged_into_user_id"`
	Kind               string `db:"identity_kind"`
	OwnerUserID        string `db:"owner_user_id"`
	PendingOwnerUserID string `db:"pending_owner_user_id"`
}

// Keep writes one row for each event and each listener of the project that wants its type, and says how many. It is one
// statement, so a listener added or removed at the same moment gets all of the events or none of them.
func (e *EventDeliveries) Keep(ctx context.Context, list []NewEvent) (int, error) {
	if len(list) == 0 {
		return 0, nil
	}
	ids, types := make([]string, len(list)), make([]string, len(list))
	payloads, at := make([]string, len(list)), make([]int64, len(list))
	for i, event := range list {
		ids[i], types[i], payloads[i], at[i] = event.ID, event.Type, string(event.Payload), event.AtMs
	}
	tag, err := e.db.Exec(ctx, `
		INSERT INTO event_deliveries (event_id, subscription_id, project_id, payload, created_at_ms, next_try_at_ms)
		SELECT e.id, s.id, s.project_id, e.payload::jsonb, e.at_ms, e.at_ms
		FROM unnest($2::text[], $3::text[], $4::text[], $5::bigint[]) AS e (id, type, payload, at_ms)
		JOIN project_webhook_subscriptions AS s
			ON s.project_id = $1 AND (cardinality(s.event_types) = 0 OR e.type = ANY(s.event_types))
		ON CONFLICT (event_id, subscription_id) DO NOTHING`,
		identity.ProjectOf(ctx).ID, ids, types, payloads, at)
	return int(tag.RowsAffected()), err
}

// Claim takes deliveries that are due, the oldest first, and moves their next try to untilMs, so nobody else takes them
// before. Several servers claim at once: each passes over what another one is taking.
func (e *EventDeliveries) Claim(ctx context.Context, nowMs, untilMs int64, limit int) ([]DueDelivery, error) {
	return all[DueDelivery](ctx, e.db, `
		WITH due AS (
			SELECT event_id, subscription_id, next_try_at_ms
			FROM event_deliveries
			WHERE project_id = $1 AND delivered_at_ms = 0 AND next_try_at_ms <= $2
			ORDER BY next_try_at_ms, event_id
			LIMIT $4
			FOR UPDATE SKIP LOCKED
		), claimed AS (
			UPDATE event_deliveries AS d
			SET tries = d.tries + 1, next_try_at_ms = $3
			FROM due
			WHERE d.project_id = $1 AND d.event_id = due.event_id AND d.subscription_id = due.subscription_id
			RETURNING d.event_id, d.subscription_id, d.payload, d.created_at_ms, d.tries, due.next_try_at_ms AS due_at_ms
		)
		SELECT `+columns[DueDelivery]()+`
		FROM claimed
		ORDER BY due_at_ms, event_id, subscription_id`,
		identity.ProjectOf(ctx).ID, nowMs, untilMs, limit)
}

// Taken marks a delivery as taken by its listener. Marked before, it keeps the first time.
func (e *EventDeliveries) Taken(ctx context.Context, eventID, subscriptionID string, atMs int64) error {
	_, err := e.db.Exec(ctx, `
		UPDATE event_deliveries
		SET delivered_at_ms = $4
		WHERE project_id = $1 AND event_id = $2 AND subscription_id = $3 AND delivered_at_ms = 0`,
		identity.ProjectOf(ctx).ID, eventID, subscriptionID, atMs)
	return err
}

// Again sets when a delivery is tried next. Where another server has taken it since, as this one was slower than its
// lease, nothing is moved.
func (e *EventDeliveries) Again(ctx context.Context, d DueDelivery, atMs int64) error {
	_, err := e.db.Exec(ctx, `
		UPDATE event_deliveries
		SET next_try_at_ms = $4
		WHERE project_id = $1 AND event_id = $2 AND subscription_id = $3 AND delivered_at_ms = 0 AND tries = $5`,
		identity.ProjectOf(ctx).ID, d.EventID, d.SubscriptionID, atMs, d.Tries)
	return err
}

// Drop deletes what still waits for one listener, and says how many. What the listener took stays for its days.
func (e *EventDeliveries) Drop(ctx context.Context, subscriptionID string) (int, error) {
	tag, err := e.db.Exec(ctx, `
		DELETE FROM event_deliveries
		WHERE project_id = $1 AND subscription_id = $2 AND delivered_at_ms = 0`,
		identity.ProjectOf(ctx).ID, subscriptionID)
	return int(tag.RowsAffected()), err
}

// Oldest says when the oldest event was written that some listener has not taken yet, or 0.
func (e *EventDeliveries) Oldest(ctx context.Context) (int64, error) {
	var at int64
	err := e.db.QueryRow(ctx, `
		SELECT COALESCE(min(created_at_ms), 0)
		FROM event_deliveries
		WHERE project_id = $1 AND delivered_at_ms = 0`,
		identity.ProjectOf(ctx).ID).Scan(&at)
	return at, err
}

// DeleteTaken deletes rows that were taken before a time, limit at most, and says how many.
func (e *EventDeliveries) DeleteTaken(ctx context.Context, beforeMs int64, limit int) (int, error) {
	tag, err := e.db.Exec(ctx, `
		DELETE FROM event_deliveries
		WHERE project_id = $1 AND (event_id, subscription_id) IN (
			SELECT event_id, subscription_id
			FROM event_deliveries
			WHERE project_id = $1 AND delivered_at_ms > 0 AND delivered_at_ms < $2
			ORDER BY delivered_at_ms
			LIMIT $3
		)`,
		identity.ProjectOf(ctx).ID, beforeMs, limit)
	return int(tag.RowsAffected()), err
}

// Users returns accounts as events about them show them, by id, as the transaction of the context sees them. The email
// is the main one, and empty where the account's main name is no email. The kind is empty for a person, as listeners
// always had it.
func (e *EventDeliveries) Users(ctx context.Context, userIDs []string) (map[string]EventUser, error) {
	found, err := all[EventUser](ctx, e.db, `
		SELECT u.id, COALESCE(i.address, '') AS email, COALESCE(i.proved_at_ms, 0) > 0 AS email_verified,
			u.name, u.status, u.merged_into_user_id,
			CASE WHEN u.identity_kind = 'human' THEN '' ELSE u.identity_kind END AS identity_kind,
			u.owner_user_id, u.pending_owner_user_id
		FROM users AS u
		LEFT JOIN identifiers AS i
			ON i.project_id = u.project_id AND i.user_id = u.id
			AND i.kind = 'email' AND i.is_main AND i.state <> 'taken_back'
		WHERE u.project_id = $1 AND u.id = ANY($2)`,
		identity.ProjectOf(ctx).ID, userIDs)
	if err != nil {
		return nil, err
	}
	users := make(map[string]EventUser, len(found))
	for _, user := range found {
		users[user.ID] = user
	}
	return users, nil
}
