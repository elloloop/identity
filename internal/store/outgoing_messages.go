package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// OutgoingMessages reads and writes outgoing_messages: every message to a person, from when it is written until 30
// days after it was sent.
type OutgoingMessages struct{ db *DB }

// NewOutgoingMessages returns the store.
func NewOutgoingMessages(db *DB) *OutgoingMessages { return &OutgoingMessages{db: db} }

// Add keeps one message, and says false where the same news of the same event already waits for, or went to, that
// address. The unique index outgoing_messages_once decides, so an event told twice, or at the same moment by two
// servers, is one message. A message of no event is always a row of its own.
func (o *OutgoingMessages) Add(ctx context.Context, m identity.Outgoing) (bool, error) {
	added, err := insertNew(ctx, o.db, "outgoing_messages",
		"(project_id, event_id, kind, to_digest) WHERE event_id <> ''", m)
	return added == 1, err
}

// Claim takes up to limit messages that are due, the one due longest before the others, and keeps every other server
// off them until leaseEndsMs. A server that dies while it holds one has done nothing else to it, so the message is
// simply due again when the lease ends. Each claim counts as one try.
//
// Two servers that claim at once get different messages and neither waits for the other. The answer has no order.
func (o *OutgoingMessages) Claim(ctx context.Context, projectID string, nowMs, leaseEndsMs int64, limit int) ([]identity.Outgoing, error) {
	return all[identity.Outgoing](ctx, o.db, `
		WITH due AS (
			SELECT id
			FROM outgoing_messages
			WHERE project_id = $1 AND sent_at_ms = 0 AND next_try_at_ms <= $2
			ORDER BY next_try_at_ms, id
			LIMIT $4
			FOR UPDATE SKIP LOCKED
		)
		UPDATE outgoing_messages AS m
		SET tries = m.tries + 1, next_try_at_ms = $3
		FROM due
		WHERE m.project_id = $1 AND m.id = due.id
		RETURNING `+columns[identity.Outgoing]("m"),
		projectID, nowMs, leaseEndsMs, limit)
}

// Sent says that the relay took a message, under which From line and in which language, and empties its address and the
// values of its words, which may name people: from here on only the digest is kept. Said again, by a server that sent it
// too after a lease ran out, it changes nothing.
func (o *OutgoingMessages) Sent(ctx context.Context, projectID, id string, nowMs int64, sentFrom, language string) error {
	_, err := o.db.Exec(ctx, `
		UPDATE outgoing_messages
		SET sent_at_ms = $3, sent_from = $4, language = $5, to_address = '', fields = '{}'
		WHERE project_id = $1 AND id = $2 AND sent_at_ms = 0`,
		projectID, id, nowMs, sentFrom, language)
	return err
}

// Later sets when a message the relay did not take is tried again. One that was sent meanwhile stays sent.
func (o *OutgoingMessages) Later(ctx context.Context, projectID, id string, nextTryAtMs int64) error {
	_, err := o.db.Exec(ctx, `
		UPDATE outgoing_messages
		SET next_try_at_ms = $3
		WHERE project_id = $1 AND id = $2 AND sent_at_ms = 0`,
		projectID, id, nextTryAtMs)
	return err
}

// Drop deletes a message that waits and will not be sent. One that was sent stays, as a bounce may still name it.
func (o *OutgoingMessages) Drop(ctx context.Context, projectID, id string) error {
	_, err := o.db.Exec(ctx, `
		DELETE FROM outgoing_messages
		WHERE project_id = $1 AND id = $2 AND sent_at_ms = 0`,
		projectID, id)
	return err
}

// Report writes what the relay said became of a message, once, and returns the message. Nil for one this project never
// sent and for one that was reported before, so the same report twice counts once whoever sends it when: of two at the
// same moment the second waits for the row and then finds its outcome set.
func (o *OutgoingMessages) Report(ctx context.Context, projectID, id, outcome string) (*identity.Outgoing, error) {
	return one[identity.Outgoing](ctx, o.db, `
		UPDATE outgoing_messages
		SET outcome = $3
		WHERE project_id = $1 AND id = $2 AND sent_at_ms > 0 AND outcome = ''
		RETURNING `+columns[identity.Outgoing](),
		projectID, id, outcome)
}

// CountSent says how many messages of one kind a company's people sent since a moment.
func (o *OutgoingMessages) CountSent(ctx context.Context, projectID, tenantID, kind string, sinceMs int64) (int, error) {
	var n int
	err := o.db.QueryRow(ctx, `
		SELECT count(*)
		FROM outgoing_messages
		WHERE project_id = $1 AND tenant_id = $2 AND kind = $3 AND sent_at_ms > 0 AND sent_at_ms >= $4`,
		projectID, tenantID, kind, sinceMs).Scan(&n)
	return n, err
}

// OldestWaiting returns when the oldest message that still waits was written, or 0 when none does.
func (o *OutgoingMessages) OldestWaiting(ctx context.Context, projectID string) (int64, error) {
	var at int64
	err := o.db.QueryRow(ctx, `
		SELECT COALESCE(min(created_at_ms), 0)
		FROM outgoing_messages
		WHERE project_id = $1 AND sent_at_ms = 0`,
		projectID).Scan(&at)
	return at, err
}

// DeleteSent deletes up to limit messages sent before a moment, and says how many.
func (o *OutgoingMessages) DeleteSent(ctx context.Context, projectID string, beforeMs int64, limit int) (int, error) {
	tag, err := o.db.Exec(ctx, `
		WITH old AS (
			SELECT id
			FROM outgoing_messages
			WHERE project_id = $1 AND sent_at_ms > 0 AND sent_at_ms < $2
			ORDER BY sent_at_ms
			LIMIT $3
			FOR UPDATE SKIP LOCKED
		)
		DELETE FROM outgoing_messages AS m
		USING old
		WHERE m.project_id = $1 AND m.id = old.id`,
		projectID, beforeMs, limit)
	return int(tag.RowsAffected()), err
}

// DeleteWaiting deletes the messages that were written before a moment and never taken, and returns them. A server that
// is sending one of them just now finds no row to mark afterwards, and changes nothing.
func (o *OutgoingMessages) DeleteWaiting(ctx context.Context, projectID string, beforeMs int64) ([]identity.Outgoing, error) {
	return all[identity.Outgoing](ctx, o.db, `
		WITH old AS (
			SELECT id
			FROM outgoing_messages
			WHERE project_id = $1 AND sent_at_ms = 0 AND created_at_ms < $2
			ORDER BY id
			FOR UPDATE SKIP LOCKED
		)
		DELETE FROM outgoing_messages AS m
		USING old
		WHERE m.project_id = $1 AND m.id = old.id
		RETURNING `+columns[identity.Outgoing]("m"),
		projectID, beforeMs)
}
