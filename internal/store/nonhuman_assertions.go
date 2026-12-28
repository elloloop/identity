package store

import "context"

// NonHumanAssertions remembers which signed assertions were used, so each is used once.
type NonHumanAssertions struct{ db *DB }

// NewNonHumanAssertions returns the store.
func NewNonHumanAssertions(db *DB) *NonHumanAssertions { return &NonHumanAssertions{db: db} }

// NonHumanAssertion is one assertion that was used. It is kept until it could no longer be used anyway.
//
// Table: non_human_identity_assertions
type NonHumanAssertion struct {
	ProjectID   string `db:"project_id"`
	IdentityID  string `db:"identity_id"`
	JTI         string `db:"jti"`
	ExpiresAtMs int64  `db:"expires_at_ms"`
}

// Use keeps an assertion as used, and says false where it was used before. The primary key decides, so of two that
// come at the same moment one is accepted: the other waits until that one is settled.
func (a *NonHumanAssertions) Use(ctx context.Context, used NonHumanAssertion) (bool, error) {
	written, err := insertNew(ctx, a.db, "non_human_identity_assertions", "(project_id, identity_id, jti)", used)
	return written == 1, err
}

// DeleteExpired deletes those that ran out by atMs, at most limit, the oldest first, and says how many. By
// non_human_identity_assertions_sweep_idx. A row another sweep is deleting is left to it.
func (a *NonHumanAssertions) DeleteExpired(ctx context.Context, projectID string, atMs int64, limit int) (int, error) {
	gone, err := a.db.Exec(ctx, `
		WITH doomed AS MATERIALIZED (
			SELECT identity_id, jti FROM non_human_identity_assertions
			WHERE project_id = $1 AND expires_at_ms <= $2
			ORDER BY expires_at_ms, identity_id, jti LIMIT $3 FOR UPDATE SKIP LOCKED
		)
		DELETE FROM non_human_identity_assertions a USING doomed
		WHERE a.project_id = $1 AND a.identity_id = doomed.identity_id AND a.jti = doomed.jti`, projectID, atMs, limit)
	return int(gone.RowsAffected()), err
}
