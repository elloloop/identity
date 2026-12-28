package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// KeptRows deletes what is over from tables that no area sweeps by itself.
//
// Tables: native_token_redemptions, assurance_challenges, attested_devices
type KeptRows struct{ db *DB }

// NewKeptRows returns the store.
func NewKeptRows(db *DB) *KeptRows { return &KeptRows{db: db} }

// DropRedemptions deletes the keys of provider tokens that ran out before a time, the oldest first and limit at most,
// and says how many. By native_token_redemptions_project_expires_idx. What another sweep is deleting just then is left
// to it, here and below.
func (k *KeptRows) DropRedemptions(ctx context.Context, beforeMs int64, limit int) (int, error) {
	tag, err := k.db.Exec(ctx, `
		DELETE FROM native_token_redemptions
		WHERE project_id = $1 AND ctid = ANY (ARRAY(
			SELECT ctid FROM native_token_redemptions
			WHERE project_id = $1 AND expires_at_ms < $2
			ORDER BY expires_at_ms LIMIT $3
			FOR UPDATE SKIP LOCKED))`, identity.ProjectOf(ctx).ID, beforeMs, limit)
	return int(tag.RowsAffected()), err
}

// DropChallenges deletes the challenges of device attestation that ran out before a time, as DropRedemptions does.
func (k *KeptRows) DropChallenges(ctx context.Context, beforeMs int64, limit int) (int, error) {
	tag, err := k.db.Exec(ctx, `
		DELETE FROM assurance_challenges
		WHERE project_id = $1 AND ctid = ANY (ARRAY(
			SELECT ctid FROM assurance_challenges
			WHERE project_id = $1 AND expires_at_ms < $2
			ORDER BY expires_at_ms LIMIT $3
			FOR UPDATE SKIP LOCKED))`, identity.ProjectOf(ctx).ID, beforeMs, limit)
	return int(tag.RowsAffected()), err
}

// DropDevices deletes the attested devices last used before a time, as DropRedemptions does. Such a device can attest
// itself again.
func (k *KeptRows) DropDevices(ctx context.Context, beforeMs int64, limit int) (int, error) {
	tag, err := k.db.Exec(ctx, `
		DELETE FROM attested_devices
		WHERE project_id = $1 AND ctid = ANY (ARRAY(
			SELECT ctid FROM attested_devices
			WHERE project_id = $1 AND last_used_at_ms < $2
			ORDER BY last_used_at_ms LIMIT $3
			FOR UPDATE SKIP LOCKED))`, identity.ProjectOf(ctx).ID, beforeMs, limit)
	return int(tag.RowsAffected()), err
}
