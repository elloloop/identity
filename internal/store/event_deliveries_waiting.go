package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// Waiting says how many deliveries of the project no listener has taken yet, those whose next try is later among them.
// The index event_deliveries_due serves it.
func (e *EventDeliveries) Waiting(ctx context.Context) (int, error) {
	var n int
	err := e.db.QueryRow(ctx, `SELECT count(*) FROM event_deliveries WHERE project_id = $1 AND delivered_at_ms = 0`,
		identity.ProjectOf(ctx).ID).Scan(&n)
	return n, err
}

// PutOff moves the next try of everything that is due for one listener to untilMs. What a server is sending just then
// is not due, and is left to it.
func (e *EventDeliveries) PutOff(ctx context.Context, subscriptionID string, nowMs, untilMs int64) error {
	_, err := e.db.Exec(ctx, `
		WITH due AS (
			SELECT event_id
			FROM event_deliveries
			WHERE project_id = $1 AND subscription_id = $2 AND delivered_at_ms = 0 AND next_try_at_ms <= $3
			FOR UPDATE SKIP LOCKED
		)
		UPDATE event_deliveries AS d
		SET next_try_at_ms = $4
		FROM due
		WHERE d.project_id = $1 AND d.subscription_id = $2 AND d.event_id = due.event_id`,
		identity.ProjectOf(ctx).ID, subscriptionID, nowMs, untilMs)
	return err
}
