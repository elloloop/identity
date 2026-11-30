package sqlite

import (
	"context"
	"errors"

	"github.com/elloloop/identity/internal/service"
)

// AcceptInvitation applies one acceptance of an account invitation in a single
// transaction. SQLite has one writer at a time and no row locks, so the
// transaction takes the write lock with its first statement, marking the
// invitation accepted, and only then reads the inviter: whatever it reads is
// the state no other writer can change before it commits, and a refusal rolls
// the marking back. A demotion then either committed before the acceptance
// began, and is read, or waits for it to commit.
//
// A console account that manages the project is held in the control plane,
// which this driver does not have, so an inviter that is not an account of the
// project holds nothing here.
func (r *sqliteRepository) AcceptInvitation(ctx context.Context, a service.InvitationAcceptance) error {
	const op = "AcceptInvitation"
	if a.Invitation == nil || a.Invitation.NodeID == "" || a.UserID == "" {
		return errors.New("sqlite: AcceptInvitation: missing invitation or user id")
	}
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return wrapErr(op, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	const accept = `
		UPDATE user_invitations SET accepted_at_ms = $3
		 WHERE project_id = $1 AND id = $2 AND accepted_at_ms = 0`
	tag, err := tx.Exec(ctx, accept, r.projectID, a.Invitation.NodeID, a.AcceptedAtMs)
	if err != nil {
		return wrapErr(op+"(invitation)", err)
	}
	if tag.RowsAffected() == 0 {
		return service.ErrInvitationUsed
	}
	if err := r.requireInviterAdmitted(ctx, tx, a); err != nil {
		return err
	}
	if q, args := userUpdateStatement(r.projectID, a.UserID, nil, a.Activation); q != "" {
		if _, err := tx.Exec(ctx, q, args...); err != nil {
			return wrapErr(op+"(user)", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return wrapErr(op, err)
	}
	return nil
}

// requireInviterAdmitted refuses the acceptance, with
// service.ErrInviterMayNoLongerInvite, unless the service's rule admits its
// inviter as the transaction reads them.
func (r *sqliteRepository) requireInviterAdmitted(ctx context.Context, tx *tx, a service.InvitationAcceptance) error {
	var inviter *service.User
	if id := a.Invitation.InvitedBy; id != "" {
		const q = `SELECT ` + userColumns + ` FROM users WHERE project_id = $1 AND id = $2`
		u, err := scanUser(tx.QueryRow(ctx, q, r.projectID, id))
		if err != nil && !noRows(err) {
			return wrapErr("AcceptInvitation(inviter)", err)
		}
		if err == nil {
			inviter = u
		}
	}
	if !a.Inviter.Admits(inviter, "") {
		return service.ErrInviterMayNoLongerInvite
	}
	return nil
}
