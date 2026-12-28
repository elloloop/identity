package store

import (
	"context"
	"slices"

	"github.com/elloloop/identity/internal/identity"
)

// TotpSecrets reads and writes totp_secrets: the authenticators of accounts. An account has one that works at most,
// and beside it one that was begun and not finished. No index holds that, so Begin, Finish and Delete run while the
// caller has the account locked. The index on project and account serves every statement.
type TotpSecrets struct{ db *DB }

// NewTotpSecrets returns the store of db.
func NewTotpSecrets(db *DB) *TotpSecrets { return &TotpSecrets{db: db} }

// TotpSecret is a row of totp_secrets. The secret is encrypted with the server's key.
type TotpSecret struct {
	ID              string `db:"id"`
	ProjectID       string `db:"project_id"`
	UserID          string `db:"user_id"`
	SecretEncrypted string `db:"secret_encrypted"`
	Verified        bool   `db:"verified"`
	CreatedAtMs     int64  `db:"created_at_ms"`
	// LastUsedAtMs is when the 30 seconds began that the last code it took was for.
	LastUsedAtMs int64 `db:"last_used_at_ms"`
}

// Of returns the authenticator of an account that works, or, where verified is false, the one that was begun last.
func (t *TotpSecrets) Of(ctx context.Context, userID string, verified bool) (*TotpSecret, error) {
	return one[TotpSecret](ctx, t.db, `
		SELECT `+columns[TotpSecret]()+`
		FROM totp_secrets
		WHERE project_id = $1 AND user_id = $2 AND verified = $3
		ORDER BY created_at_ms DESC, id DESC
		LIMIT 1`,
		identity.ProjectOf(ctx).ID, userID, verified)
}

// Begin keeps an authenticator that is not finished, in place of any other that was not. One that works is not
// touched.
func (t *TotpSecrets) Begin(ctx context.Context, row TotpSecret) error {
	if _, err := t.db.Exec(ctx, `
		DELETE FROM totp_secrets
		WHERE project_id = $1 AND user_id = $2 AND NOT verified`,
		identity.ProjectOf(ctx).ID, row.UserID); err != nil {
		return err
	}
	row.Verified = false
	return insert(ctx, t.db, "totp_secrets", row)
}

// Finish makes one that was begun the authenticator of its account and deletes the one before it, and says whether it
// was still there. atMs is when the 30 seconds began that the code which finished it was for.
func (t *TotpSecrets) Finish(ctx context.Context, userID, id string, atMs int64) (bool, error) {
	project := identity.ProjectOf(ctx).ID
	tag, err := t.db.Exec(ctx, `
		UPDATE totp_secrets SET verified = true, last_used_at_ms = $4
		WHERE project_id = $1 AND user_id = $2 AND id = $3 AND NOT verified`,
		project, userID, id, atMs)
	if err != nil || tag.RowsAffected() == 0 {
		return false, err
	}
	if _, err := t.db.Exec(ctx, `
		DELETE FROM totp_secrets
		WHERE project_id = $1 AND user_id = $2 AND id <> $3`,
		project, userID, id); err != nil {
		return false, err
	}
	return true, nil
}

// Used keeps the time a code was for, and says false where one for that time or a later one was taken before. The start
// of the code's own 30 seconds is kept, not the time of the call, so one code counts once whenever it comes.
func (t *TotpSecrets) Used(ctx context.Context, userID, id string, stepStartMs int64) (bool, error) {
	tag, err := t.db.Exec(ctx, `
		UPDATE totp_secrets SET last_used_at_ms = $4
		WHERE project_id = $1 AND user_id = $2 AND id = $3 AND verified AND last_used_at_ms < $4`,
		identity.ProjectOf(ctx).ID, userID, id, stepStartMs)
	return tag.RowsAffected() > 0, err
}

// Move gives the authenticator of one account to another that has none, and says whether it did. One that was begun and
// not finished never moves: nobody has shown yet that an app holds it. It runs while the caller has both accounts
// locked.
func (t *TotpSecrets) Move(ctx context.Context, from, to string) (bool, error) {
	tag, err := t.db.Exec(ctx, `
		UPDATE totp_secrets SET user_id = $3
		WHERE project_id = $1 AND user_id = $2 AND verified AND NOT EXISTS (
			SELECT 1 FROM totp_secrets AS has
			WHERE has.project_id = $1 AND has.user_id = $3 AND has.verified)`,
		identity.ProjectOf(ctx).ID, from, to)
	return tag.RowsAffected() > 0, err
}

// Delete deletes the authenticator of an account and one that was begun, and says whether one that works was there.
func (t *TotpSecrets) Delete(ctx context.Context, userID string) (bool, error) {
	worked, err := all[bool](ctx, t.db, `
		DELETE FROM totp_secrets
		WHERE project_id = $1 AND user_id = $2
		RETURNING verified`,
		identity.ProjectOf(ctx).ID, userID)
	return slices.Contains(worked, true), err
}
