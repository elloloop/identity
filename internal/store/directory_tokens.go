package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// DirectoryTokens reads and writes directory_tokens: for each company the token of its directory, the one before it for
// as long as that is still taken, when the directory was last heard from, and the company's own limit. The row stays
// when the token is revoked, so the limit does too. A token is kept as its digest only.
type DirectoryTokens struct{ db *DB }

// NewDirectoryTokens returns the store.
func NewDirectoryTokens(db *DB) *DirectoryTokens { return &DirectoryTokens{db: db} }

// Turn locks a company's row until the transaction ends, so its directory's messages, and what its admins decide about
// them, come one after the other. It is the first lock of such a transaction. Without a row there is nothing to lock.
// Outside a transaction it is an error, as nothing would be held.
func (d *DirectoryTokens) Turn(ctx context.Context, tenantID string) error {
	if !Inside(ctx) {
		return errNoTransaction
	}
	_, err := d.db.Exec(ctx, `SELECT 1 FROM directory_tokens WHERE project_id = $1 AND tenant_id = $2 FOR UPDATE`,
		identity.ProjectOf(ctx).ID, tenantID)
	return err
}

// ByTenant returns a company's row, or nil when it never had a directory. By the primary key.
func (d *DirectoryTokens) ByTenant(ctx context.Context, tenantID string) (*identity.DirectoryToken, error) {
	return one[identity.DirectoryToken](ctx, d.db, `
		SELECT `+columns[identity.DirectoryToken]()+` FROM directory_tokens WHERE project_id = $1 AND tenant_id = $2`,
		identity.ProjectOf(ctx).ID, tenantID)
}

// Rotate keeps a new token, and the one it replaces as the one before, taken until beforeUntilMs. The one before that
// is gone. It is one statement, so of two at once the later is the token and the earlier the one before it.
func (d *DirectoryTokens) Rotate(ctx context.Context, tenantID string, digest []byte, by string, atMs, beforeUntilMs int64) error {
	_, err := d.db.Exec(ctx, `
		INSERT INTO directory_tokens (project_id, tenant_id, token_sha256, set_by, set_at_ms) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (project_id, tenant_id) DO UPDATE SET
			before_sha256 = directory_tokens.token_sha256,
			before_until_ms = CASE WHEN directory_tokens.token_sha256 IS NULL THEN 0 ELSE $6::bigint END,
			token_sha256 = excluded.token_sha256, set_by = excluded.set_by, set_at_ms = excluded.set_at_ms`,
		identity.ProjectOf(ctx).ID, tenantID, digest, by, atMs, beforeUntilMs)
	return err
}

// End takes both tokens of a company away, and says whether it had one.
func (d *DirectoryTokens) End(ctx context.Context, tenantID string) (bool, error) {
	tag, err := d.db.Exec(ctx, `
		UPDATE directory_tokens SET token_sha256 = NULL, before_sha256 = NULL, before_until_ms = 0
		WHERE project_id = $1 AND tenant_id = $2 AND token_sha256 IS NOT NULL`, identity.ProjectOf(ctx).ID, tenantID)
	return tag.RowsAffected() == 1, err
}

// SetHold keeps how many people the company lets its directory take out at once, also before it has a token. by and
// atMs are kept only where there is no row yet: in one that is there, they say who made the token and when.
func (d *DirectoryTokens) SetHold(ctx context.Context, tenantID string, above int32, by string, atMs int64) error {
	_, err := d.db.Exec(ctx, `
		INSERT INTO directory_tokens (project_id, tenant_id, hold_above, set_by, set_at_ms) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (project_id, tenant_id) DO UPDATE SET hold_above = excluded.hold_above`,
		identity.ProjectOf(ctx).ID, tenantID, above, by, atMs)
	return err
}

// Heard keeps when a directory was last heard from, no more often than everyMs, and never waits: a message that is
// being carried out has the row locked, and says the same.
func (d *DirectoryTokens) Heard(ctx context.Context, tenantID string, atMs, everyMs int64) error {
	_, err := d.db.Exec(ctx, `
		UPDATE directory_tokens SET last_heard_at_ms = $3 WHERE project_id = $1 AND tenant_id IN (
			SELECT tenant_id FROM directory_tokens
			WHERE project_id = $1 AND tenant_id = $2 AND last_heard_at_ms <= $4
			FOR UPDATE SKIP LOCKED)`, identity.ProjectOf(ctx).ID, tenantID, atMs, atMs-everyMs)
	return err
}

// Quiet returns the companies whose directory has a token and was not heard from since a time, the longest quiet
// first. One that never called counts from when its token was made.
func (d *DirectoryTokens) Quiet(ctx context.Context, beforeMs int64) ([]string, error) {
	return all[string](ctx, d.db, `
		SELECT tenant_id FROM directory_tokens
		WHERE project_id = $1 AND token_sha256 IS NOT NULL AND greatest(last_heard_at_ms, set_at_ms) < $2
		ORDER BY greatest(last_heard_at_ms, set_at_ms), tenant_id`, identity.ProjectOf(ctx).ID, beforeMs)
}
