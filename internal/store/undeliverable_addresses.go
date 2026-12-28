package store

import (
	"context"
	"time"

	"github.com/elloloop/identity/internal/identity"
)

// BouncesCountFor is how long a report counts with the next one of the same address.
const BouncesCountFor = 30 * 24 * time.Hour

const (
	// bouncesBeforeLong is how many reports hold an address back for long and not for a day.
	bouncesBeforeLong = 3
	bouncedFor        = 24 * time.Hour
	bouncedLongFor    = 30 * 24 * time.Hour
)

// UndeliverableAddresses reads and writes undeliverable_addresses: those that mail does not reach, and those whose
// reader does not want it. No address is in it, only a digest.
type UndeliverableAddresses struct{ db *DB }

// NewUndeliverableAddresses returns the store.
func NewUndeliverableAddresses(db *DB) *UndeliverableAddresses {
	return &UndeliverableAddresses{db: db}
}

// Of returns what is known against an address, or nil. digests are the same address under each key in use, and of two
// rows the one reported last is returned. By the primary key.
func (u *UndeliverableAddresses) Of(ctx context.Context, projectID string, digests [][]byte) (*identity.Undeliverable, error) {
	return one[identity.Undeliverable](ctx, u.db, `
		SELECT `+columns[identity.Undeliverable]()+`
		FROM undeliverable_addresses
		WHERE project_id = $1 AND to_digest = ANY($2)
		ORDER BY updated_at_ms DESC, to_digest
		LIMIT 1`,
		projectID, digests)
}

// Mark writes that an address was reported, counts it with the reports of the last 30 days, and returns the row. One
// statement counts and writes, so two reports of two messages at the same moment are both counted.
//
// A bounce holds the address back for a day, and from the third for 30 days. A mark as unwanted has no end in time: it
// ends when the person signs in. Times and UntilMs of row are not read.
func (u *UndeliverableAddresses) Mark(ctx context.Context, row identity.Undeliverable) (identity.Undeliverable, error) {
	marked, err := one[identity.Undeliverable](ctx, u.db, `
		WITH reported AS (
			SELECT $1::text AS project_id, $2::bytea AS to_digest, $3::text AS domain, $4::text AS reason,
				$5::text AS detail, $6::bigint AS at_ms
		)
		INSERT INTO undeliverable_addresses AS held (project_id, to_digest, domain, reason, times, until_ms, detail, updated_at_ms)
		SELECT project_id, to_digest, domain, reason, 1,
			CASE WHEN reason = 'bounced' THEN at_ms + $7::bigint ELSE 0 END, detail, at_ms
		FROM reported
		ON CONFLICT (project_id, to_digest) DO UPDATE
		SET domain = excluded.domain, reason = excluded.reason, detail = excluded.detail, updated_at_ms = excluded.updated_at_ms,
			times = CASE WHEN held.updated_at_ms > excluded.updated_at_ms - $8::bigint THEN held.times + 1 ELSE 1 END,
			until_ms = CASE
				WHEN excluded.reason <> 'bounced' THEN 0
				WHEN held.updated_at_ms > excluded.updated_at_ms - $8::bigint AND held.times + 1 >= $9::integer
					THEN excluded.updated_at_ms + $10::bigint
				ELSE excluded.until_ms
			END
		RETURNING `+columns[identity.Undeliverable]("held"),
		row.ProjectID, row.ToDigest, row.Domain, row.Reason, row.Detail, row.UpdatedAtMs,
		bouncedFor.Milliseconds(), BouncesCountFor.Milliseconds(), bouncesBeforeLong, bouncedLongFor.Milliseconds())
	if err != nil {
		return identity.Undeliverable{}, err
	}
	return *marked, nil
}

// DeleteOld deletes bounces that no longer count: those that ran out and were last reported before a moment. A mark as
// unwanted stays until the address is reported again.
func (u *UndeliverableAddresses) DeleteOld(ctx context.Context, projectID string, beforeMs, nowMs int64) (int, error) {
	tag, err := u.db.Exec(ctx, `
		DELETE FROM undeliverable_addresses
		WHERE project_id = $1 AND reason = 'bounced' AND until_ms <= $3 AND updated_at_ms < $2`,
		projectID, beforeMs, nowMs)
	return int(tag.RowsAffected()), err
}
