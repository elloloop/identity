package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// RecoveryCodes reads and writes recovery_codes. A code is kept only as a keyed digest. Its unique index on project,
// account and digest serves every statement.
type RecoveryCodes struct{ db *DB }

// NewRecoveryCodes returns the store of db.
func NewRecoveryCodes(db *DB) *RecoveryCodes { return &RecoveryCodes{db: db} }

// Replace gives an account a new set, and nothing of the one before it works any more. No digests: it has none. It runs
// while the caller has the account locked. The same digest twice in one set is an error.
func (r *RecoveryCodes) Replace(ctx context.Context, userID string, digests []string, atMs int64) error {
	project := identity.ProjectOf(ctx).ID
	if _, err := r.db.Exec(ctx, `
		DELETE FROM recovery_codes
		WHERE project_id = $1 AND user_id = $2`,
		project, userID); err != nil {
		return err
	}
	if len(digests) == 0 {
		return nil
	}
	ids := make([]string, len(digests))
	for i := range ids {
		ids[i] = identity.NewID()
	}
	_, err := r.db.Exec(ctx, `
		INSERT INTO recovery_codes (id, project_id, user_id, code_hash, used, created_at_ms)
		SELECT code.id, $1, $2, code.digest, false, $5
		FROM unnest($3::text[], $4::text[]) AS code (id, digest)`,
		project, userID, ids, digests, atMs)
	return err
}

// Move gives the codes of one account to another, in place of any it has: the codes of an account belong to its one
// authenticator. A code that was used stays used. It runs while the caller has both accounts locked.
func (r *RecoveryCodes) Move(ctx context.Context, from, to string) error {
	if err := r.Replace(ctx, to, nil, 0); err != nil {
		return err
	}
	_, err := r.db.Exec(ctx, `
		UPDATE recovery_codes SET user_id = $3
		WHERE project_id = $1 AND user_id = $2`,
		identity.ProjectOf(ctx).ID, from, to)
	return err
}

// Spend uses up one code of an account, and says whether it was there and not used. It runs in the transaction that
// signs somebody in, so a code is spent if and only if that did what it was for.
func (r *RecoveryCodes) Spend(ctx context.Context, userID, digest string, atMs int64) (bool, error) {
	tag, err := r.db.Exec(ctx, `
		UPDATE recovery_codes SET used = true, used_at_ms = $4
		WHERE project_id = $1 AND user_id = $2 AND code_hash = $3 AND NOT used`,
		identity.ProjectOf(ctx).ID, userID, digest, atMs)
	return tag.RowsAffected() > 0, err
}

// Left says how many codes of an account are not used.
func (r *RecoveryCodes) Left(ctx context.Context, userID string) (int, error) {
	var left int
	err := r.db.QueryRow(ctx, `
		SELECT count(*)
		FROM recovery_codes
		WHERE project_id = $1 AND user_id = $2 AND NOT used`,
		identity.ProjectOf(ctx).ID, userID).Scan(&left)
	return left, err
}
