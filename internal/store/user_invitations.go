package store

import (
	"context"
	"strings"
)

// UserInvitation is an invitation to a project itself, for the account that waits to be used by it. Role is the one the
// account gets in the project.
//
// Table: user_invitations
type UserInvitation struct {
	ID           string `db:"id"`
	ProjectID    string `db:"project_id"`
	TokenHash    string `db:"token_hash"`
	Email        string `db:"email"`
	UserID       string `db:"user_id"`
	InvitedBy    string `db:"invited_by"`
	Role         string `db:"role"`
	ExpiresAtMs  int64  `db:"expires_at_ms"`
	AcceptedAtMs int64  `db:"accepted_at_ms"`
	CreatedAtMs  int64  `db:"created_at_ms"`
}

// UserInvitations reads and writes user_invitations.
type UserInvitations struct{ db *DB }

// NewUserInvitations returns the store.
func NewUserInvitations(db *DB) *UserInvitations { return &UserInvitations{db: db} }

// Put keeps an invitation, in place of one that is still open for the same address, whose token ends with the row it
// was in. It says false where the one there was accepted by the same account. One that another account accepted is
// replaced too: the caller has seen that this account does not have the address any more.
func (u *UserInvitations) Put(ctx context.Context, row UserInvitation) (bool, error) {
	sql, args := insertion("user_invitations", row)
	tag, err := u.db.Exec(ctx, sql+`
		ON CONFLICT (project_id, lower(email)) DO UPDATE
		SET id = excluded.id, token_hash = excluded.token_hash, user_id = excluded.user_id,
			invited_by = excluded.invited_by, role = excluded.role,
			expires_at_ms = excluded.expires_at_ms, accepted_at_ms = excluded.accepted_at_ms,
			created_at_ms = excluded.created_at_ms
		WHERE user_invitations.accepted_at_ms = 0 OR user_invitations.user_id <> excluded.user_id`, args...)
	return tag.RowsAffected() == 1, err
}

// ByToken returns the invitation a token's digest names, or nil. The caller reads it before it locks the account it is
// for, and accepts it with Accept. Accepted ones and those that ran out are returned too, as the caller says which.
func (u *UserInvitations) ByToken(ctx context.Context, projectID, tokenHash string) (*UserInvitation, error) {
	return one[UserInvitation](ctx, u.db, `
		SELECT `+columns[UserInvitation]()+`
		FROM user_invitations
		WHERE project_id = $1 AND token_hash = $2`, projectID, tokenHash)
}

// To returns the invitation that went to a mailbox, or nil. A mailbox has one at most. As ByToken does, it returns
// accepted ones and those that ran out too.
func (u *UserInvitations) To(ctx context.Context, projectID, mailbox string) (*UserInvitation, error) {
	return one[UserInvitation](ctx, u.db, `
		SELECT `+columns[UserInvitation]()+`
		FROM user_invitations
		WHERE project_id = $1 AND lower(email) = $2`, projectID, strings.ToLower(mailbox))
}

// Accept marks an open invitation as accepted, and says false where it was not open any more. Of two at the same
// moment one is told true. The token's digest is named, so one that was replaced meanwhile accepts nothing.
func (u *UserInvitations) Accept(ctx context.Context, projectID, id, tokenHash string, atMs int64) (bool, error) {
	tag, err := u.db.Exec(ctx, `
		UPDATE user_invitations
		SET accepted_at_ms = $4
		WHERE project_id = $1 AND id = $2 AND token_hash = $3 AND accepted_at_ms = 0 AND expires_at_ms > $4`,
		projectID, id, tokenHash, atMs)
	return tag.RowsAffected() == 1, err
}

// DeleteTo deletes the open invitations to addresses, which come lower-cased, and says how many. Whoever reads the
// address next must not get in by an invitation meant for whoever read it before.
func (u *UserInvitations) DeleteTo(ctx context.Context, projectID string, addresses []string) (int, error) {
	tag, err := u.db.Exec(ctx, `
		DELETE FROM user_invitations
		WHERE project_id = $1 AND lower(email) = ANY($2) AND accepted_at_ms = 0`,
		projectID, addresses)
	return int(tag.RowsAffected()), err
}
