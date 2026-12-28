package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// SenderDomains reads and writes sender_domains: whether mailboxes will take mail from a project's own address.
type SenderDomains struct{ db *DB }

// NewSenderDomains returns the store.
func NewSenderDomains(db *DB) *SenderDomains { return &SenderDomains{db: db} }

// Of returns what the last check of a domain found, or nil where it was never checked. By the primary key.
func (s *SenderDomains) Of(ctx context.Context, projectID, domain string) (*identity.SenderDomain, error) {
	return one[identity.SenderDomain](ctx, s.db, `
		SELECT `+columns[identity.SenderDomain]()+`
		FROM sender_domains
		WHERE project_id = $1 AND domain = $2`,
		projectID, domain)
}

// Save keeps what a check found and returns the state the domain had before it, empty for one never checked. A check
// that began before the one already kept is passed over: its answers are older, and it returns its own state, so
// nothing is told of it.
//
// A domain that stays ready keeps the moment it became so, whatever ReadySinceMs of d says. Of two checks at once the
// second waits for the row, and then compares the times. Where the domain had no row yet it waits at the primary key, and
// both are a first check.
func (s *SenderDomains) Save(ctx context.Context, d identity.SenderDomain) (before string, err error) {
	// The INSERT reads from held, so the row is read and locked before the same statement changes it.
	err = s.db.QueryRow(ctx, `
		WITH held AS (
			SELECT state
			FROM sender_domains
			WHERE project_id = $1 AND domain = $2
			FOR UPDATE
		), written AS (
			INSERT INTO sender_domains AS kept (project_id, domain, state, findings, checked_at_ms, ready_since_ms)
			SELECT $1::text, $2::text, $3::text, $4::jsonb, $5::bigint, CASE WHEN $3::text = 'ready' THEN $5::bigint ELSE 0 END
			FROM (SELECT count(*) FROM held) AS read
			ON CONFLICT (project_id, domain) DO UPDATE
			SET state = excluded.state, findings = excluded.findings, checked_at_ms = excluded.checked_at_ms,
				ready_since_ms = CASE
					WHEN excluded.state = 'ready' AND kept.ready_since_ms > 0 THEN kept.ready_since_ms
					ELSE excluded.ready_since_ms
				END
			WHERE kept.checked_at_ms < excluded.checked_at_ms
			RETURNING 1
		)
		SELECT CASE WHEN EXISTS (SELECT 1 FROM written) THEN COALESCE((SELECT state FROM held), '') ELSE $3::text END`,
		d.ProjectID, d.Domain, d.State, d.Findings, d.CheckedAtMs).Scan(&before)
	return before, err
}
