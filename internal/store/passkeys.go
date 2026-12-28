package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// Passkeys reads and writes passkeys.
type Passkeys struct{ db *DB }

// NewPasskeys returns the store of db.
func NewPasskeys(db *DB) *Passkeys { return &Passkeys{db: db} }

// Passkey is a row of passkeys. Eligible says it may approve a sensitive change: it was added, or checked again, by
// somebody who had proved who they are in another way.
type Passkey struct {
	ID             string `db:"id"`
	ProjectID      string `db:"project_id"`
	CredentialID   string `db:"credential_id"`
	UserID         string `db:"user_id"`
	PublicKey      string `db:"public_key"`
	SignCount      int64  `db:"sign_count"`
	DeviceName     string `db:"device_name"`
	AAGUID         string `db:"aaguid"`
	Transports     string `db:"transports"`
	CreatedAtMs    int64  `db:"created_at_ms"`
	LastUsedAtMs   int64  `db:"last_used_at_ms"`
	BackupEligible bool   `db:"backup_eligible"`
	BackupState    bool   `db:"backup_state"`
	Eligible       bool   `db:"reauthentication_eligible"`
}

// Of returns the passkeys of an account in the order they were added.
func (p *Passkeys) Of(ctx context.Context, userID string) ([]Passkey, error) {
	return all[Passkey](ctx, p.db, `
		SELECT `+columns[Passkey]()+`
		FROM passkeys
		WHERE project_id = $1 AND user_id = $2
		ORDER BY created_at_ms, id`,
		identity.ProjectOf(ctx).ID, userID)
}

// ByCredential returns the passkey a device names, or nil.
func (p *Passkeys) ByCredential(ctx context.Context, credentialID string) (*Passkey, error) {
	return one[Passkey](ctx, p.db, `
		SELECT `+columns[Passkey]()+`
		FROM passkeys
		WHERE project_id = $1 AND credential_id = $2`,
		identity.ProjectOf(ctx).ID, credentialID)
}

// Insert adds one, and says false where the credential is there already.
func (p *Passkeys) Insert(ctx context.Context, row Passkey) (bool, error) {
	added, err := insertNew(ctx, p.db, "passkeys", "(project_id, credential_id)", row)
	return added == 1, err
}

// Used keeps that a passkey answered, and says false where its counter does not go on from the one it had, which
// means a copy of it, or the same answer a second time. One that keeps no counter sends 0 each time: there the
// challenge, which is used up once, is what stops a repeat.
func (p *Passkeys) Used(ctx context.Context, credentialID string, signCount int64, backupState bool, atMs int64) (bool, error) {
	tag, err := p.db.Exec(ctx, `
		UPDATE passkeys
		SET sign_count = $3, backup_state = $4, last_used_at_ms = GREATEST(last_used_at_ms, $5)
		WHERE project_id = $1 AND credential_id = $2 AND ($3 > sign_count OR ($3 = 0 AND sign_count = 0))`,
		identity.ProjectOf(ctx).ID, credentialID, signCount, backupState, atMs)
	return tag.RowsAffected() > 0, err
}

// MakeEligible keeps that a passkey may approve sensitive changes, and says whether the account has it.
func (p *Passkeys) MakeEligible(ctx context.Context, userID, credentialID string) (bool, error) {
	tag, err := p.db.Exec(ctx, `
		UPDATE passkeys SET reauthentication_eligible = true
		WHERE project_id = $1 AND user_id = $2 AND credential_id = $3`,
		identity.ProjectOf(ctx).ID, userID, credentialID)
	return tag.RowsAffected() > 0, err
}

// Delete deletes some passkeys of an account, all of them where none is named, and returns the credential ids of those
// it deleted.
func (p *Passkeys) Delete(ctx context.Context, userID string, credentialIDs ...string) ([]string, error) {
	if credentialIDs == nil {
		credentialIDs = []string{} // nil is NULL in the statement, and NULL is not "none named"
	}
	return all[string](ctx, p.db, `
		DELETE FROM passkeys
		WHERE project_id = $1 AND user_id = $2 AND (cardinality($3::text[]) = 0 OR credential_id = ANY($3))
		RETURNING credential_id`,
		identity.ProjectOf(ctx).ID, userID, credentialIDs)
}
