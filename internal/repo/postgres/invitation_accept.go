package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/elloloop/identity/internal/service"
)

// AcceptInvitation applies one acceptance of an account invitation in a
// single transaction: it locks the inviter's authority, then marks the
// invitation accepted and activates the invitee.
//
// The inviter is the project's own account of that id (its users row), or,
// when the project has none, a console account that manages the project (its
// project_members row, read as GetMemberProject reads it: of an active
// project). Both live in this database, so the lock is FOR SHARE on whichever
// row the inviter's authority rests on. A change to that row (a demotion, a
// suspension, a removal) takes a conflicting lock: it either commits first,
// and the acceptance reads it and is refused, or it waits for the acceptance
// to commit, which is then of an invitation its inviter still held. FOR SHARE
// rather than FOR UPDATE lets acceptances of one inviter's invitations run
// side by side.
func (r *pgRepository) AcceptInvitation(ctx context.Context, a service.InvitationAcceptance) error {
	const op = "AcceptInvitation"
	if a.Invitation == nil || a.Invitation.NodeID == "" || a.UserID == "" {
		return errors.New("postgres: AcceptInvitation: missing invitation or user id")
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return wrapPgErr(op, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := r.requireInviterAdmitted(ctx, tx, a); err != nil {
		return err
	}
	const accept = `
		UPDATE user_invitations SET accepted_at_ms = $3
		 WHERE project_id = $1 AND id = $2 AND accepted_at_ms = 0`
	tag, err := tx.Exec(ctx, accept, r.projectID, a.Invitation.NodeID, a.AcceptedAtMs)
	if err != nil {
		return wrapPgErr(op+"(invitation)", err)
	}
	if tag.RowsAffected() == 0 {
		return service.ErrInvitationUsed
	}
	if q, args := userUpdateStatement(r.projectID, a.UserID, nil, a.Activation); q != "" {
		if _, err := tx.Exec(ctx, q, args...); err != nil {
			return wrapPgErr(op+"(user)", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return wrapPgErr(op, err)
	}
	return nil
}

// requireInviterAdmitted reads the inviter's authority under a share lock and
// refuses the acceptance, with service.ErrInviterMayNoLongerInvite, unless the
// service's rule admits it.
func (r *pgRepository) requireInviterAdmitted(ctx context.Context, tx pgx.Tx, a service.InvitationAcceptance) error {
	inviterID := a.Invitation.InvitedBy
	if inviterID == "" {
		return service.ErrInviterMayNoLongerInvite
	}
	const lockUser = `SELECT ` + userColumns + `
		FROM users
		WHERE project_id = $1 AND id = $2
		FOR SHARE`
	inviter, err := scanUser(tx.QueryRow(ctx, lockUser, r.projectID, inviterID))
	if err != nil && !noRows(err) {
		return wrapPgErr("AcceptInvitation(inviter)", err)
	}
	if err == nil {
		return admitInviter(a.Inviter, inviter, "")
	}
	// A console account's role: the same active-project join as
	// GetMemberProject, locking the membership row it reads.
	const lockMember = `
		SELECT m.role
		  FROM project_members m
		  JOIN projects p ON p.id = m.project_id
		 WHERE m.project_id = $1 AND m.user_id = $2 AND p.status = '` + projectStatusActive + `'
		   FOR SHARE OF m`
	var role string
	err = tx.QueryRow(ctx, lockMember, r.projectID, inviterID).Scan(&role)
	if err != nil && !noRows(err) {
		return wrapPgErr("AcceptInvitation(console inviter)", err)
	}
	return admitInviter(a.Inviter, nil, role)
}

func admitInviter(rule service.InviterAuthority, inviter *service.User, consoleRole string) error {
	if !rule.Admits(inviter, consoleRole) {
		return service.ErrInviterMayNoLongerInvite
	}
	return nil
}
