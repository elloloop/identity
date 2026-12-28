package store

import "context"

// MemberRemovals reads and writes tenant_member_removals: who was taken out of a company, so that its domain alone does
// not let them in again.
type MemberRemovals struct{ db *DB }

// NewMemberRemovals returns the store.
func NewMemberRemovals(db *DB) *MemberRemovals { return &MemberRemovals{db: db} }

// MemberRemoval is what a company keeps of somebody whose place in it ended. NeedsAdmin says that they come back only
// when an admin adds or invites them anew, so that nobody ends by leaving what the company holds against them.
type MemberRemoval struct {
	RemovedAtMs int64 `db:"removed_at_ms"`
	NeedsAdmin  bool  `db:"needs_admin"`
}

// Record keeps that somebody was removed from a company, or was removed once more. The later of two times stays, and so
// does that they need an admin.
func (r *MemberRemovals) Record(ctx context.Context, projectID, tenantID, userID string, atMs int64) error {
	return r.record(ctx, projectID, tenantID, userID, MemberRemoval{RemovedAtMs: atMs})
}

// RecordNeedsAdmin is Record for somebody who comes back only by an admin's word.
func (r *MemberRemovals) RecordNeedsAdmin(ctx context.Context, projectID, tenantID, userID string, atMs int64) error {
	return r.record(ctx, projectID, tenantID, userID, MemberRemoval{RemovedAtMs: atMs, NeedsAdmin: true})
}

func (r *MemberRemovals) record(ctx context.Context, projectID, tenantID, userID string, removal MemberRemoval) error {
	_, err := r.db.Exec(ctx, `
		INSERT INTO tenant_member_removals (project_id, tenant_id, user_id, removed_at_ms, needs_admin)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (project_id, tenant_id, user_id) DO UPDATE
			SET removed_at_ms = GREATEST(tenant_member_removals.removed_at_ms, excluded.removed_at_ms),
				needs_admin = tenant_member_removals.needs_admin OR excluded.needs_admin`,
		projectID, tenantID, userID, removal.RemovedAtMs, removal.NeedsAdmin)
	return err
}

// Clear forgets a removal, as the person was let in again another way, and says whether there was one.
func (r *MemberRemovals) Clear(ctx context.Context, projectID, tenantID, userID string) (bool, error) {
	tag, err := r.db.Exec(ctx, `
		DELETE FROM tenant_member_removals WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`,
		projectID, tenantID, userID)
	return tag.RowsAffected() == 1, err
}

// Of returns what a company keeps of somebody it removed and did not let in since, or nil.
func (r *MemberRemovals) Of(ctx context.Context, projectID, tenantID, userID string) (*MemberRemoval, error) {
	return one[MemberRemoval](ctx, r.db, `SELECT `+columns[MemberRemoval]()+`
		FROM tenant_member_removals WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`, projectID, tenantID, userID)
}

// Has says whether somebody was removed from a company and not let in since.
func (r *MemberRemovals) Has(ctx context.Context, projectID, tenantID, userID string) (bool, error) {
	removal, err := r.Of(ctx, projectID, tenantID, userID)
	return removal != nil, err
}
