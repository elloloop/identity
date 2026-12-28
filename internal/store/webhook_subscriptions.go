package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// WebhookSubscriptions reads and writes where a project's events are sent.
//
// Table: project_webhook_subscriptions
type WebhookSubscriptions struct{ db *DB }

// NewWebhookSubscriptions returns the store.
func NewWebhookSubscriptions(db *DB) *WebhookSubscriptions { return &WebhookSubscriptions{db: db} }

// WebhookSubscription is one listener. An empty EventTypes is all of them. SecretEnc is the signing secret, encrypted.
type WebhookSubscription struct {
	ID            string   `db:"id"`
	URL           string   `db:"url"`
	EventTypes    []string `db:"event_types"`
	SecretEnc     string   `db:"secret_enc"`
	CreatedAtMs   int64    `db:"created_at_ms"`
	SecretSetAtMs int64    `db:"secret_set_at_ms"`
}

// Insert adds a listener unless the project has as many as it may, and says whether it did. One with an id that is
// there already is not added again, and is no error.
//
// Until the transaction ends nobody else adds a listener to the project, so of two at once for the last place the second
// counts the first. Outside a transaction it has one of its own.
func (w *WebhookSubscriptions) Insert(ctx context.Context, row WebhookSubscription, most int) (bool, error) {
	projectID, types := identity.ProjectOf(ctx).ID, row.EventTypes
	if types == nil { // It would be sent as NULL, which the column does not take.
		types = []string{}
	}
	var added bool
	err := w.db.InTx(ctx, func(ctx context.Context) error {
		if err := hold(ctx, w.db, "listeners|"+projectID); err != nil {
			return err
		}
		tag, err := w.db.Exec(ctx, `
			INSERT INTO project_webhook_subscriptions (project_id, `+columns[WebhookSubscription]()+`)
			SELECT $1, $2::text, $3::text, $4::text[], $5::text, $6::bigint, $7::bigint
			WHERE (SELECT count(*) FROM project_webhook_subscriptions WHERE project_id = $1) < $8
			ON CONFLICT (project_id, id) DO NOTHING`,
			projectID, row.ID, row.URL, types, row.SecretEnc, row.CreatedAtMs, row.SecretSetAtMs, most)
		added = tag.RowsAffected() == 1
		return err
	})
	return added && err == nil, err
}

// Of returns the project's listeners, the oldest first. By the primary key.
func (w *WebhookSubscriptions) Of(ctx context.Context) ([]WebhookSubscription, error) {
	return all[WebhookSubscription](ctx, w.db, `SELECT `+columns[WebhookSubscription]()+`
		FROM project_webhook_subscriptions WHERE project_id = $1 ORDER BY created_at_ms, id`, identity.ProjectOf(ctx).ID)
}

// Some returns those of some listeners that are still there, by id. By the primary key.
func (w *WebhookSubscriptions) Some(ctx context.Context, ids []string) (map[string]WebhookSubscription, error) {
	found, err := all[WebhookSubscription](ctx, w.db, `SELECT `+columns[WebhookSubscription]()+`
		FROM project_webhook_subscriptions WHERE project_id = $1 AND id = ANY($2)`, identity.ProjectOf(ctx).ID, ids)
	if err != nil {
		return nil, err
	}
	some := make(map[string]WebhookSubscription, len(found))
	for _, row := range found {
		some[row.ID] = row
	}
	return some, nil
}

// SetSecret replaces a listener's secret, and returns the row as it then is, or nil. By the primary key.
func (w *WebhookSubscriptions) SetSecret(ctx context.Context, id, secretEnc string, atMs int64) (*WebhookSubscription, error) {
	return one[WebhookSubscription](ctx, w.db, `
		UPDATE project_webhook_subscriptions
		SET secret_enc = $3, secret_set_at_ms = $4
		WHERE project_id = $1 AND id = $2
		RETURNING `+columns[WebhookSubscription](), identity.ProjectOf(ctx).ID, id, secretEnc, atMs)
}

// Delete deletes a listener, and says whether it was there. By the primary key.
func (w *WebhookSubscriptions) Delete(ctx context.Context, id string) (bool, error) {
	tag, err := w.db.Exec(ctx, `DELETE FROM project_webhook_subscriptions WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, id)
	return tag.RowsAffected() == 1, err
}
