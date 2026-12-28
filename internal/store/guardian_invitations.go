package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// What an invitation to look after a child is. An open one is over when its time ran out too, and keeps the word.
const (
	GuardianInvitationOpen     = "open"
	GuardianInvitationAccepted = "accepted"
)

// GuardianInvitations reads and writes guardian_invitations. Whoever writes one has locked the child's account, so that
// two at once count the same guardians and the same invitations.
type GuardianInvitations struct{ db *DB }

// NewGuardianInvitations returns the store.
func NewGuardianInvitations(db *DB) *GuardianInvitations { return &GuardianInvitations{db: db} }

// Insert keeps an invitation. A second open one for the same child and address is an error, also where the first ran
// out: CancelTo ends it before.
func (g *GuardianInvitations) Insert(ctx context.Context, invitation identity.GuardianInvitation) error {
	return insert(ctx, g.db, "guardian_invitations", invitation)
}

// ByToken returns the invitation whose link carries a token with this digest, whatever became of it, or nil. By
// guardian_invitations_one_token.
func (g *GuardianInvitations) ByToken(ctx context.Context, tokenSHA256 []byte) (*identity.GuardianInvitation, error) {
	return one[identity.GuardianInvitation](ctx, g.db, `
		SELECT `+columns[identity.GuardianInvitation]()+` FROM guardian_invitations
		WHERE project_id = $1 AND token_sha256 = $2`, identity.ProjectOf(ctx).ID, tokenSHA256)
}

// Hold returns an invitation as it is now, and keeps it so until the transaction ends, or nil where it is gone. Outside
// a transaction it is an error, as nothing would be held. It is called once the child's account is locked.
func (g *GuardianInvitations) Hold(ctx context.Context, id string) (*identity.GuardianInvitation, error) {
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	return one[identity.GuardianInvitation](ctx, g.db, `
		SELECT `+columns[identity.GuardianInvitation]()+` FROM guardian_invitations
		WHERE project_id = $1 AND id = $2 FOR UPDATE`, identity.ProjectOf(ctx).ID, id)
}

// Open returns the invitations for a child that can be accepted now, the oldest first. By guardian_invitations_one_open.
func (g *GuardianInvitations) Open(ctx context.Context, childID string, nowMs int64) ([]identity.GuardianInvitation, error) {
	return all[identity.GuardianInvitation](ctx, g.db, `
		SELECT `+columns[identity.GuardianInvitation]()+` FROM guardian_invitations
		WHERE project_id = $1 AND child_user_id = $2 AND status = 'open' AND expires_at_ms > $3
		ORDER BY created_at_ms, id`, identity.ProjectOf(ctx).ID, childID, nowMs)
}

// SentBy returns the invitations a guardian sent after a moment, for whichever child and whatever became of them, the
// newest first. By guardian_invitations_by_inviter. The caller has the guardian's account locked, so that none it should
// return is being written.
func (g *GuardianInvitations) SentBy(ctx context.Context, inviterID string, sinceMs int64) ([]identity.GuardianInvitation, error) {
	return all[identity.GuardianInvitation](ctx, g.db, `
		SELECT `+columns[identity.GuardianInvitation]()+` FROM guardian_invitations
		WHERE project_id = $1 AND invited_by_user_id = $2 AND created_at_ms > $3
		ORDER BY created_at_ms DESC, id DESC`, identity.ProjectOf(ctx).ID, inviterID, sinceMs)
}

// Cancel takes back one invitation for a child, and says whether it was open. One that ran out is over already, and
// stays as it is.
func (g *GuardianInvitations) Cancel(ctx context.Context, childID, id string, nowMs int64) (bool, error) {
	tag, err := g.db.Exec(ctx, `
		UPDATE guardian_invitations SET status = 'cancelled', ended_at_ms = $4
		WHERE project_id = $1 AND child_user_id = $2 AND id = $3 AND status = 'open' AND expires_at_ms > $4`,
		identity.ProjectOf(ctx).ID, childID, id, nowMs)
	return tag.RowsAffected() > 0, err
}

// CancelTo ends the invitation for a child that went to one address, also one that ran out, and says whether there was
// one. A new one to the same address takes its place.
func (g *GuardianInvitations) CancelTo(ctx context.Context, childID, email string, nowMs int64) (bool, error) {
	tag, err := g.db.Exec(ctx, `
		UPDATE guardian_invitations SET status = 'cancelled', ended_at_ms = $4
		WHERE project_id = $1 AND child_user_id = $2 AND lower(email) = lower($3) AND status = 'open'`,
		identity.ProjectOf(ctx).ID, childID, email, nowMs)
	return tag.RowsAffected() > 0, err
}

// CancelBy takes back every invitation for a child that one guardian sent, and says how many were open.
func (g *GuardianInvitations) CancelBy(ctx context.Context, childID, inviterID string, nowMs int64) (int, error) {
	tag, err := g.db.Exec(ctx, `
		UPDATE guardian_invitations SET status = 'cancelled', ended_at_ms = $4
		WHERE project_id = $1 AND child_user_id = $2 AND invited_by_user_id = $3 AND status = 'open' AND expires_at_ms > $4`,
		identity.ProjectOf(ctx).ID, childID, inviterID, nowMs)
	return int(tag.RowsAffected()), err
}

// Accept keeps who accepted an invitation, and says whether it was open until then. Of two at once the second finds it
// ended.
func (g *GuardianInvitations) Accept(ctx context.Context, id, userID string, nowMs int64) (bool, error) {
	tag, err := g.db.Exec(ctx, `
		UPDATE guardian_invitations SET status = 'accepted', accepted_by_user_id = $3, ended_at_ms = $4
		WHERE project_id = $1 AND id = $2 AND status = 'open' AND expires_at_ms > $4`,
		identity.ProjectOf(ctx).ID, id, userID, nowMs)
	return tag.RowsAffected() > 0, err
}

// DeleteExpired deletes invitations whose time ran out, whatever became of them, limit at a time, and says how many. By
// guardian_invitations_expired. One that is being changed just then is left for the next time.
func (g *GuardianInvitations) DeleteExpired(ctx context.Context, projectID string, nowMs int64, limit int) (int, error) {
	tag, err := g.db.Exec(ctx, `
		DELETE FROM guardian_invitations
		WHERE project_id = $1 AND ctid = ANY (ARRAY(
			SELECT ctid FROM guardian_invitations
			WHERE project_id = $1 AND expires_at_ms <= $2
			ORDER BY expires_at_ms LIMIT $3
			FOR UPDATE SKIP LOCKED))`, projectID, nowMs, limit)
	return int(tag.RowsAffected()), err
}
