package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// SessionProofs reads and writes what each session has proved. The key is the session, the attempt and the identifier:
// one attempt may prove two, such as a provider's account and the address it speaks for.
//
// Table: session_proofs
type SessionProofs struct{ db *DB }

// NewSessionProofs returns the store.
func NewSessionProofs(db *DB) *SessionProofs { return &SessionProofs{db: db} }

// Insert writes proofs of one session, and leaves one that is there as it is, so the same finished proof written
// again changes nothing.
func (p *SessionProofs) Insert(ctx context.Context, proofs []identity.SessionProof) error {
	_, err := insertNew(ctx, p.db, "session_proofs", "(project_id, sid, attempt_id, identifier_id)", proofs...)
	return err
}

// Of lists the proofs of a session, the oldest first. By the primary key.
func (p *SessionProofs) Of(ctx context.Context, sid string) ([]identity.SessionProof, error) {
	return all[identity.SessionProof](ctx, p.db, `SELECT `+columns[identity.SessionProof]()+`
		FROM session_proofs WHERE project_id = $1 AND sid = $2
		ORDER BY proved_at_ms, attempt_id, identifier_id`, identity.ProjectOf(ctx).ID, sid)
}

// ProofSession is a session that lost a proof, and whether it has another.
type ProofSession struct {
	SID    string `db:"sid"`
	UserID string `db:"user_id"`
	Left   bool   `db:"has_left"`
}

// madeWith finds the proofs p made with any of $2, by session_proofs_by_identifier and session_proofs_by_credential.
// Both columns are empty where a proof has none, so an empty id among those of $2 finds nothing.
const madeWith = `(p.identifier_id <> '' AND p.identifier_id = ANY($2) OR p.credential_id <> '' AND p.credential_id = ANY($2))`

// MoveTo has the proofs made with one identifier count as made with another, where the two turned out to name the same. A
// session that proved the other in the same attempt keeps that proof alone.
//
// It holds the sessions first, in the order of their sids, as DropMadeWith does, so the two never wait for each other in
// a ring. It is two statements for that, and outside a transaction it is an error.
func (p *SessionProofs) MoveTo(ctx context.Context, fromIdentifierID, toIdentifierID string) error {
	if !Inside(ctx) {
		return errNoTransaction
	}
	project := identity.ProjectOf(ctx).ID
	held, err := all[string](ctx, p.db, `
		SELECT s.sid FROM sessions s
		WHERE s.project_id = $1 AND s.sid IN (SELECT p.sid FROM session_proofs p WHERE p.project_id = $1 AND `+madeWith+`)
		ORDER BY s.sid FOR UPDATE`, project, []string{fromIdentifierID})
	if err != nil || len(held) == 0 {
		return err
	}
	_, err = p.db.Exec(ctx, `
		WITH twice AS (
			DELETE FROM session_proofs p
			WHERE p.project_id = $1 AND p.sid = ANY($4) AND p.identifier_id = $2 AND EXISTS (SELECT 1 FROM session_proofs q
				WHERE q.project_id = $1 AND q.sid = p.sid AND q.attempt_id = p.attempt_id AND q.identifier_id = $3)
			RETURNING p.sid, p.attempt_id
		)
		UPDATE session_proofs AS p SET identifier_id = $3
		WHERE p.project_id = $1 AND p.sid = ANY($4) AND p.identifier_id = $2
			AND NOT EXISTS (SELECT 1 FROM twice t WHERE t.sid = p.sid AND t.attempt_id = p.attempt_id)`,
		project, fromIdentifierID, toIdentifierID, held)
	return err
}

// DropMadeWith deletes the proofs made with any of these identifiers, attached logins or passkeys, and returns the live
// sessions they were of, in the order of their sids.
//
// It holds those sessions first, in that order, so of two that take the last two proofs of a session at the same moment
// the second sees that none is left. It is two statements for that, and outside a transaction it is an error. It locks
// no account and no company, so a caller who holds either may call it.
//
// A proof written at the same moment by another transaction is not seen here. It counts for nothing at the door, as
// what it was made with is gone, and the next renewal ends such a session.
func (p *SessionProofs) DropMadeWith(ctx context.Context, ids []string) ([]ProofSession, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	project := identity.ProjectOf(ctx).ID
	held, err := all[string](ctx, p.db, `
		SELECT s.sid FROM sessions s
		WHERE s.project_id = $1 AND s.sid IN (SELECT p.sid FROM session_proofs p WHERE p.project_id = $1 AND `+madeWith+`)
		ORDER BY s.sid FOR UPDATE`, project, ids)
	if err != nil || len(held) == 0 {
		return nil, err
	}
	return all[ProofSession](ctx, p.db, `
		WITH gone AS (
			DELETE FROM session_proofs p WHERE p.project_id = $1 AND p.sid = ANY($3) AND `+madeWith+`
			RETURNING p.sid
		)
		SELECT s.sid, s.user_id, EXISTS (SELECT 1 FROM session_proofs p
			WHERE p.project_id = $1 AND p.sid = s.sid AND NOT `+madeWith+`) AS has_left
		FROM sessions s
		WHERE s.project_id = $1 AND s.revoked_at_ms = 0 AND s.sid IN (SELECT sid FROM gone)
		ORDER BY s.sid`, project, ids, held)
}
