package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// ProgramTokens reads and writes the digests of what programs hold: the tokens they renew with, and those made by hand.
// Whoever writes one holds its grant.
//
// Table: program_tokens
type ProgramTokens struct{ db *DB }

// NewProgramTokens returns the store.
func NewProgramTokens(db *DB) *ProgramTokens { return &ProgramTokens{db: db} }

// Insert writes a token of a grant.
func (t *ProgramTokens) Insert(ctx context.Context, row identity.ProgramToken) error {
	return insert(ctx, t.db, "program_tokens", row)
}

// Get returns a token by its digest, or nil. By the primary key, and it locks nothing.
func (t *ProgramTokens) Get(ctx context.Context, sha256 []byte) (*identity.ProgramToken, error) {
	return one[identity.ProgramToken](ctx, t.db, `
		SELECT `+columns[identity.ProgramToken]()+` FROM program_tokens WHERE project_id = $1 AND sha256 = $2`,
		identity.ProjectOf(ctx).ID, sha256)
}

// Use notes that a refresh token is traded, and returns when it was first: now, where this is the first time. The first
// time is never moved, so that one traded again and again does not stay good for ever. 0 is a refresh token that is not
// there.
func (t *ProgramTokens) Use(ctx context.Context, sha256 []byte, nowMs int64) (int64, error) {
	first, err := one[int64](ctx, t.db, `
		UPDATE program_tokens SET used_at_ms = CASE WHEN used_at_ms = 0 THEN $3 ELSE used_at_ms END
		WHERE project_id = $1 AND sha256 = $2 AND kind = '`+identity.ProgramRefresh+`'
		RETURNING used_at_ms`, identity.ProjectOf(ctx).ID, sha256, nowMs)
	if err != nil || first == nil {
		return 0, err
	}
	return *first, nil
}

// DropUsed deletes tokens that were traded before a time, at most limit, the oldest first, and says how many. By
// program_tokens_used. Whoever comes with such a token after that is told that it is dead, as with one that never was.
func (t *ProgramTokens) DropUsed(ctx context.Context, beforeMs int64, limit int) (int, error) {
	gone, err := t.db.Exec(ctx, `
		WITH doomed AS MATERIALIZED (
			SELECT sha256 FROM program_tokens WHERE project_id = $1 AND used_at_ms > 0 AND used_at_ms < $2
			ORDER BY used_at_ms, sha256 LIMIT $3 FOR UPDATE SKIP LOCKED
		)
		DELETE FROM program_tokens WHERE project_id = $1 AND sha256 = ANY (ARRAY(SELECT sha256 FROM doomed))`,
		identity.ProjectOf(ctx).ID, beforeMs, limit)
	return int(gone.RowsAffected()), err
}
