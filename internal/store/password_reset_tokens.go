package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// PasswordResetTokens reads and writes password_reset_tokens: the links that let somebody choose a new password. A
// token is kept only as its digest.
type PasswordResetTokens struct{ db *DB }

// NewPasswordResetTokens returns the store of db.
func NewPasswordResetTokens(db *DB) *PasswordResetTokens { return &PasswordResetTokens{db: db} }

// PasswordResetToken is a row of password_reset_tokens. Address is where the link was mailed, in the form the project
// keeps it: the account must still have it when the link is used.
type PasswordResetToken struct {
	ID           string `db:"id"`
	ProjectID    string `db:"project_id"`
	TokenHash    string `db:"token_hash"`
	UserID       string `db:"user_id"`
	Address      string `db:"email"`
	ExpiresAtMs  int64  `db:"expires_at_ms"`
	CreatedAtMs  int64  `db:"created_at_ms"`
	ConsumedAtMs int64  `db:"consumed_at_ms"`
}

// Insert keeps a link that was made.
func (p *PasswordResetTokens) Insert(ctx context.Context, row PasswordResetToken) error {
	return insert(ctx, p.db, "password_reset_tokens", row)
}

// ByHash returns a link by the digest of its token, or nil. A used one and one that ran out are returned too: which it
// is decides what the person is told.
func (p *PasswordResetTokens) ByHash(ctx context.Context, tokenHash string) (*PasswordResetToken, error) {
	return one[PasswordResetToken](ctx, p.db, `
		SELECT `+columns[PasswordResetToken]()+`
		FROM password_reset_tokens
		WHERE project_id = $1 AND token_hash = $2`,
		identity.ProjectOf(ctx).ID, tokenHash)
}

// Use uses a link up, and says whether it was open. Of two at the same moment one is told so.
func (p *PasswordResetTokens) Use(ctx context.Context, id string, nowMs int64) (bool, error) {
	tag, err := p.db.Exec(ctx, `
		UPDATE password_reset_tokens SET consumed_at_ms = $3
		WHERE project_id = $1 AND id = $2 AND consumed_at_ms = 0 AND expires_at_ms > $3`,
		identity.ProjectOf(ctx).ID, id, nowMs)
	return tag.RowsAffected() > 0, err
}

// Void uses up every open link of an account, those mailed to one address where it is given.
func (p *PasswordResetTokens) Void(ctx context.Context, userID string, addresses []string, nowMs int64) error {
	if addresses == nil {
		addresses = []string{} // A nil slice is NULL, which has no length and matches nothing.
	}
	_, err := p.db.Exec(ctx, `
		UPDATE password_reset_tokens SET consumed_at_ms = $4
		WHERE project_id = $1 AND user_id = $2 AND consumed_at_ms = 0
			AND (cardinality($3::text[]) = 0 OR email = ANY($3))`,
		identity.ProjectOf(ctx).ID, userID, addresses, nowMs)
	return err
}

// DeleteOld deletes links that ran out before a time, and says how many.
func (p *PasswordResetTokens) DeleteOld(ctx context.Context, beforeMs int64, limit int) (int, error) {
	tag, err := p.db.Exec(ctx, `
		DELETE FROM password_reset_tokens
		WHERE project_id = $1 AND ctid IN (
			SELECT ctid FROM password_reset_tokens WHERE project_id = $1 AND expires_at_ms < $2 LIMIT $3)`,
		identity.ProjectOf(ctx).ID, beforeMs, limit)
	return int(tag.RowsAffected()), err
}
