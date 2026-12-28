package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// AsTheyCame returns the ids of a child's guardians in the order they came to be ones, the first first. Two of the same
// moment are in the order of their ids. By guardian_edges_project_child_idx.
func (g *Guardians) AsTheyCame(ctx context.Context, childID string) ([]string, error) {
	return all[string](ctx, g.db, `
		SELECT guardian_user_id FROM guardian_edges
		WHERE project_id = $1 AND child_user_id = $2
		ORDER BY created_at_ms, guardian_user_id`,
		identity.ProjectOf(ctx).ID, childID)
}

// NextEnrolment moves on the number of the tickets that put a passkey on a child's account, and returns it, so that a
// ticket of a number before it puts none there. An account that is gone is an error: whoever asks has it locked.
func (u *Users) NextEnrolment(ctx context.Context, userID string, atMs int64) (epoch int64, err error) {
	next, err := one[int64](ctx, u.db, `
		UPDATE users SET setup_epoch = setup_epoch + 1, updated_at_ms = $3
		WHERE project_id = $1 AND id = $2 AND merged_into_user_id = ''
		RETURNING setup_epoch`,
		identity.ProjectOf(ctx).ID, userID, atMs)
	if err != nil {
		return 0, err
	}
	if next == nil {
		return 0, errUserGone
	}
	return *next, nil
}

// DropOf deletes every challenge that waits for an answer of one account, and says how many, so that a passkey that is
// being added at this moment is not. By passkey_challenges_by_user.
func (p *PasskeyChallenges) DropOf(ctx context.Context, userID string) (int, error) {
	tag, err := p.db.Exec(ctx, `
		DELETE FROM passkey_challenges WHERE project_id = $1 AND user_id = $2`, identity.ProjectOf(ctx).ID, userID)
	return int(tag.RowsAffected()), err
}
