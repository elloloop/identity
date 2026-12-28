package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// Guardians reads and writes guardian_edges, which say who decides for which child, and guardian_deletion_receipts,
// which say that a guardian deleted a child's account.
type Guardians struct{ db *DB }

// NewGuardians returns the store.
func NewGuardians(db *DB) *Guardians { return &Guardians{db: db} }

// Is says whether somebody is a guardian of a child.
func (g *Guardians) Is(ctx context.Context, guardianID, childID string) (bool, error) {
	var is bool
	err := g.db.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM guardian_edges
			WHERE project_id = $1 AND guardian_user_id = $2 AND child_user_id = $3)`,
		identity.ProjectOf(ctx).ID, guardianID, childID).Scan(&is)
	return is, err
}

// Hold says the same, and keeps it so until the transaction ends: a consent that is taken back at the same moment
// waits, or was first and is seen. It is called once both accounts are locked. Outside a transaction it is an error, as
// nothing would be held.
func (g *Guardians) Hold(ctx context.Context, guardianID, childID string) (bool, error) {
	if !Inside(ctx) {
		return false, errNoTransaction
	}
	held, err := one[string](ctx, g.db, `
		SELECT child_user_id FROM guardian_edges
		WHERE project_id = $1 AND guardian_user_id = $2 AND child_user_id = $3 FOR UPDATE`,
		identity.ProjectOf(ctx).ID, guardianID, childID)
	return held != nil, err
}

// Add makes somebody a guardian of a child, and says whether they were none before. The primary key keeps it one row,
// and the time of the first stays.
func (g *Guardians) Add(ctx context.Context, guardianID, childID string, atMs int64) (bool, error) {
	tag, err := g.db.Exec(ctx, `
		INSERT INTO guardian_edges (project_id, guardian_user_id, child_user_id, created_at_ms)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (project_id, guardian_user_id, child_user_id) DO NOTHING`,
		identity.ProjectOf(ctx).ID, guardianID, childID, atMs)
	return tag.RowsAffected() > 0, err
}

// Remove ends it, and says whether it was there. The table's own trigger ends what the child had allowed non-human
// identities to do.
func (g *Guardians) Remove(ctx context.Context, guardianID, childID string) (bool, error) {
	tag, err := g.db.Exec(ctx, `
		DELETE FROM guardian_edges WHERE project_id = $1 AND guardian_user_id = $2 AND child_user_id = $3`,
		identity.ProjectOf(ctx).ID, guardianID, childID)
	return tag.RowsAffected() > 0, err
}

// Children returns the ids of a guardian's children, in the order of the ids, from the one that comes after an id. By
// the primary key.
func (g *Guardians) Children(ctx context.Context, guardianID, afterID string, limit int) ([]string, error) {
	return all[string](ctx, g.db, `
		SELECT child_user_id FROM guardian_edges
		WHERE project_id = $1 AND guardian_user_id = $2 AND child_user_id > $3
		ORDER BY child_user_id LIMIT $4`,
		identity.ProjectOf(ctx).ID, guardianID, afterID, limit)
}

// Of returns the ids of a child's guardians, in the order of the ids, from the one that comes after an id. By
// guardian_edges_project_child_idx.
func (g *Guardians) Of(ctx context.Context, childID, afterID string, limit int) ([]string, error) {
	return all[string](ctx, g.db, `
		SELECT guardian_user_id FROM guardian_edges
		WHERE project_id = $1 AND child_user_id = $2 AND guardian_user_id > $3
		ORDER BY guardian_user_id LIMIT $4`,
		identity.ProjectOf(ctx).ID, childID, afterID, limit)
}

// Among returns those of the accounts that have a guardian, each once and in no order. By
// guardian_edges_project_child_idx.
func (g *Guardians) Among(ctx context.Context, childIDs ...string) ([]string, error) {
	if len(childIDs) == 0 {
		return nil, nil
	}
	return all[string](ctx, g.db, `
		SELECT DISTINCT child_user_id FROM guardian_edges WHERE project_id = $1 AND child_user_id = ANY($2)`,
		identity.ProjectOf(ctx).ID, childIDs)
}

// AddDeletion keeps that a guardian deleted a child's account, in the transaction that deletes it, so that the same
// call again is answered instead of refused. It holds ids and a time, and nothing about the child. A second one is an
// error: the lock on the child's account lets only one call delete it.
func (g *Guardians) AddDeletion(ctx context.Context, guardianID, childID string, atMs int64) error {
	_, err := g.db.Exec(ctx, `
		INSERT INTO guardian_deletion_receipts (project_id, guardian_user_id, child_user_id, completed_at_ms)
		VALUES ($1, $2, $3, $4)`,
		identity.ProjectOf(ctx).ID, guardianID, childID, atMs)
	return err
}

// Deleted says whether a guardian deleted this child's account.
func (g *Guardians) Deleted(ctx context.Context, guardianID, childID string) (bool, error) {
	var deleted bool
	err := g.db.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM guardian_deletion_receipts
			WHERE project_id = $1 AND guardian_user_id = $2 AND child_user_id = $3)`,
		identity.ProjectOf(ctx).ID, guardianID, childID).Scan(&deleted)
	return deleted, err
}
