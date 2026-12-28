package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// ProgramAssertions remembers which signed words of programs were used, so each is used once.
//
// Table: program_assertions
type ProgramAssertions struct{ db *DB }

// NewProgramAssertions returns the store.
func NewProgramAssertions(db *DB) *ProgramAssertions { return &ProgramAssertions{db: db} }

// Use keeps a word as used, and says false where it was used before. The primary key decides, so of two that come at the
// same moment one is accepted.
func (a *ProgramAssertions) Use(ctx context.Context, row identity.ProgramAssertion) (bool, error) {
	written, err := insertNew(ctx, a.db, "program_assertions", "(project_id, client_id, jti_sha256)", row)
	return written == 1, err
}

// DropOld deletes those that ran out before a time, at most limit, the oldest first, and says how many. By
// program_assertions_old.
func (a *ProgramAssertions) DropOld(ctx context.Context, beforeMs int64, limit int) (int, error) {
	gone, err := a.db.Exec(ctx, `
		WITH doomed AS MATERIALIZED (
			SELECT client_id, jti_sha256 FROM program_assertions WHERE project_id = $1 AND expires_at_ms < $2
			ORDER BY expires_at_ms, client_id, jti_sha256 LIMIT $3 FOR UPDATE SKIP LOCKED
		)
		DELETE FROM program_assertions a USING doomed
		WHERE a.project_id = $1 AND a.client_id = doomed.client_id AND a.jti_sha256 = doomed.jti_sha256`,
		identity.ProjectOf(ctx).ID, beforeMs, limit)
	return int(gone.RowsAffected()), err
}
