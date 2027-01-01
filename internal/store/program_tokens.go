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

// AnswerLost says whether the answer to a refresh token that was used never reached anybody: tokens were given out for
// it, and none of them was ever used. It is RefreshTokens.AnswerLost for a program: false, too, where nothing is on
// record, where the grant has a refresh token nobody knows the origin of that was made since this one was, and where
// its answer was lost identity.MostLostAnswers times before. By program_tokens_by_grant.
func (t *ProgramTokens) AnswerLost(ctx context.Context, row identity.ProgramToken) (bool, error) {
	lost, err := one[bool](ctx, t.db, `
		SELECT COALESCE(bool_or(issued_for = $3 AND used_at_ms = 0), false)
			AND NOT COALESCE(bool_or(issued_for = $3 AND retired_at_ms IS NULL AND used_at_ms <> 0
				OR issued_for IS NULL AND kind = '`+identity.ProgramRefresh+`' AND sha256 <> $3 AND made_at_ms >= $4), false)
			AND count(DISTINCT retired_at_ms) FILTER (WHERE issued_for = $3) < $5
		FROM program_tokens WHERE project_id = $1 AND grant_id = $2`,
		identity.ProjectOf(ctx).ID, row.GrantID, row.SHA256, row.MadeAtMs-clocksApartMs, identity.MostLostAnswers)
	if err != nil {
		return false, err
	}
	return *lost, nil
}

// Retire takes back the unused tokens that were given out for another, and says how many. They count as used from then
// on, and so long ago that no replay time reaches back to it, as in RefreshTokens.Retire. By program_tokens_by_grant.
func (t *ProgramTokens) Retire(ctx context.Context, row identity.ProgramToken, atMs int64) (Retired, error) {
	retired, err := one[Retired](ctx, t.db, `
		WITH taken AS (
			UPDATE program_tokens SET retired_at_ms = $4, used_at_ms = $5
			WHERE project_id = $1 AND grant_id = $2 AND issued_for = $3 AND used_at_ms = 0
			RETURNING sha256
		)
		SELECT (SELECT count(*) FROM taken) AS retired_now,
			(SELECT count(*) FROM program_tokens
				WHERE project_id = $1 AND grant_id = $2 AND issued_for = $3 AND retired_at_ms IS NOT NULL) AS retired_before`,
		identity.ProjectOf(ctx).ID, row.GrantID, row.SHA256, atMs, usedLongAgo(atMs))
	if err != nil {
		return Retired{}, err
	}
	return *retired, nil
}

// DropUsed deletes tokens that were traded before a time, at most limit, the oldest first, and says how many. By
// program_tokens_used. Whoever comes with such a token after that is told that it is dead, as with one that never was.
//
// One that was taken back stays, and so does the one it was given out for: both go with their grant. One of them may be
// all that the owner of a grant still holds while somebody with a copy renews it. So it has to be known as a copy
// whenever it comes, or the grant would go on for whoever has the other.
func (t *ProgramTokens) DropUsed(ctx context.Context, beforeMs int64, limit int) (int, error) {
	gone, err := t.db.Exec(ctx, `
		WITH doomed AS MATERIALIZED (
			SELECT sha256 FROM program_tokens AS t
			WHERE project_id = $1 AND used_at_ms > 0 AND used_at_ms < $2 AND retired_at_ms IS NULL
				-- It counts, so that each token looks at its own grant alone and the whole table is never joined.
				AND (SELECT count(*) FROM program_tokens AS given
					WHERE given.project_id = $1 AND given.grant_id = t.grant_id AND given.issued_for = t.sha256
						AND given.retired_at_ms IS NOT NULL) = 0
			ORDER BY used_at_ms, sha256 LIMIT $3 FOR UPDATE SKIP LOCKED
		)
		DELETE FROM program_tokens WHERE project_id = $1 AND sha256 = ANY (ARRAY(SELECT sha256 FROM doomed))`,
		identity.ProjectOf(ctx).ID, beforeMs, limit)
	return int(gone.RowsAffected()), err
}
