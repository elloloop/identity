package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// PublicKeys keeps the key an app names its project by.
//
// Tables: project_credentials
type PublicKeys struct{ db *DB }

// NewPublicKeys returns the store.
func NewPublicKeys(db *DB) *PublicKeys { return &PublicKeys{db: db} }

// Keep returns the public key of the project, and the one that was made first where it has several. A project whose
// keys were all ended, or that never had one, is given fresh, and Keep says so.
//
// Until the transaction ends nobody else gives the project one, so of two servers at once the second finds what the
// first gave. Outside a transaction it is an error.
func (k *PublicKeys) Keep(ctx context.Context, fresh string, nowMs int64) (key string, given bool, err error) {
	projectID := identity.ProjectOf(ctx).ID
	if err := hold(ctx, k.db, "public_key|"+projectID); err != nil {
		return "", false, err
	}
	first, err := one[string](ctx, k.db, `
		SELECT public_id FROM project_credentials
		WHERE project_id = $1 AND kind = 'publishable' AND status = 'active'
		ORDER BY created_at_ms, id LIMIT 1`, projectID)
	if err != nil {
		return "", false, err
	}
	if first != nil {
		return *first, false, nil
	}
	if _, err := k.db.Exec(ctx, `
		INSERT INTO project_credentials (id, project_id, kind, public_id, status, created_at_ms)
		VALUES ($1, $2, 'publishable', $3, 'active', $4)`, identity.NewID(), projectID, fresh, nowMs); err != nil {
		return "", false, err
	}
	return fresh, true, nil
}
