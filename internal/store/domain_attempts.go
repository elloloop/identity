package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// DomainAttempts counts how often a company added or checked a domain. Counting each one, refused or not, is what
// keeps anybody from finding out which domains other companies have by trying names.
//
// Table: domain_attempts
type DomainAttempts struct{ db *DB }

// NewDomainAttempts returns the store of db.
func NewDomainAttempts(db *DB) *DomainAttempts { return &DomainAttempts{db: db} }

// Add writes one attempt of a company and deletes its attempts from before sinceMs, unless it made most of them since
// then already: then it writes nothing and says false. The caller holds the company's row, so two at the same moment
// are counted one after the other. The table cleans itself by it and needs no sweep. By
// domain_attempts_project_tenant_idx.
func (a *DomainAttempts) Add(ctx context.Context, tenantID string, nowMs, sinceMs int64, most int) (bool, error) {
	tag, err := a.db.Exec(ctx, `
		WITH expired AS (
			DELETE FROM domain_attempts WHERE project_id = $1 AND tenant_id = $2 AND attempted_at_ms < $3
		)
		INSERT INTO domain_attempts (id, project_id, tenant_id, attempted_at_ms)
		SELECT $4::text, $1::text, $2::text, $5::bigint
		WHERE (
			SELECT count(*) FROM domain_attempts
			WHERE project_id = $1 AND tenant_id = $2 AND attempted_at_ms >= $3
		) < $6::bigint`,
		identity.ProjectOf(ctx).ID, tenantID, sinceMs, identity.NewID(), nowMs, most)
	return tag.RowsAffected() > 0, err
}
