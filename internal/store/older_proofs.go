package store

import (
	"context"
	"errors"
	"strconv"

	"github.com/elloloop/identity/internal/identity"
)

// OlderProofs remembers which proofs were begun by a call that gives the app no proof's id. Such an app sends a code
// or a link's secret alone, so the proof it answers has to be found by the name or the account it is for. The table
// goes with those calls.
type OlderProofs struct{ db *DB }

// NewOlderProofs returns the store.
func NewOlderProofs(db *DB) *OlderProofs { return &OlderProofs{db: db} }

// OlderWhich is what an answer without a proof's id says of the proof it belongs to. Names are the forms one name is
// kept in. One of Names and UserID is set, or both. Call is empty where any older call may have begun it.
type OlderWhich struct {
	Use    string
	Way    string
	Names  []identity.Name
	UserID string
	Call   string
}

// OlderAdopted is what a proof becomes when another call of the same person finishes it: in their session of now, for
// one call instead of a sign-in, or as the step after another proof.
type OlderAdopted struct {
	Use            string
	UserID         string
	SID            string
	AfterAttemptID string
}

// Note records that an older call began a proof. The row goes with its proof, so nothing sweeps it.
func (o *OlderProofs) Note(ctx context.Context, attemptID, call string, atMs int64) error {
	_, err := o.db.Exec(ctx, `
		INSERT INTO older_proofs (project_id, attempt_id, call, created_at_ms) VALUES ($1, $2, $3, $4)`,
		identity.ProjectOf(ctx).ID, attemptID, call, atMs)
	return err
}

// BegunIn keeps the session that a sign-in was begun in, for a call that adds to the account of that session. The sign-in
// reads nothing of it, and puts the session it opens in its place.
func (o *OlderProofs) BegunIn(ctx context.Context, attemptID, sid string) error {
	tag, err := o.db.Exec(ctx, `
		UPDATE proof_attempts AS a SET sid = $3
		WHERE a.project_id = $1 AND a.id = $2 AND a.proved_at_ms = 0 AND a.used_at_ms = 0
		  AND EXISTS (SELECT 1 FROM older_proofs AS o WHERE o.project_id = a.project_id AND o.attempt_id = a.id)`,
		identity.ProjectOf(ctx).ID, attemptID, sid)
	if err == nil && tag.RowsAffected() != 1 {
		err = errors.New("a proof that was begun a moment ago is not open")
	}
	return err
}

// Latest returns the newest proof an answer can belong to, or nil. Older ones for the same name are passed over: every
// new code ends the one before, as it always did for these apps. So the newest is found first, and only then asked
// whether it still takes an answer.
//
// One that follows another proof is none of them. It belongs to whoever began that sign-in and holds its id, and who
// that is the name does not say. A person whose address somebody else typed at a sign-up would open that one's account
// with the code from their own mail, and prove their address for it.
func (o *OlderProofs) Latest(ctx context.Context, w OlderWhich, nowMs int64) (*identity.ProofAttempt, error) {
	if len(w.Names) == 0 && w.UserID == "" {
		return nil, errors.New("a proof is looked for by a name or by an account, and neither was given")
	}
	args := []any{identity.ProjectOf(ctx).ID, w.Use, w.Way}
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	where := "a.project_id = $1 AND a.use = $2 AND a.way = $3 AND a.after_attempt_id = ''"
	if w.Call != "" {
		where += " AND o.call = " + arg(w.Call)
	}
	if w.UserID != "" {
		where += " AND a.user_id = " + arg(w.UserID)
	}
	if len(w.Names) > 0 {
		values := make([]string, len(w.Names))
		for i, name := range w.Names {
			values[i] = name.Value
		}
		where += " AND a.kind = " + arg(w.Names[0].Kind) + " AND a.source = " + arg(w.Names[0].Source) +
			" AND a.value = ANY(" + arg(values) + ")"
	}
	a, err := one[identity.ProofAttempt](ctx, o.db, `
		SELECT `+columns[identity.ProofAttempt]("a")+`
		FROM proof_attempts AS a JOIN older_proofs AS o ON o.project_id = a.project_id AND o.attempt_id = a.id
		WHERE `+where+`
		ORDER BY a.created_at_ms DESC, a.id DESC LIMIT 1`,
		args...)
	if err != nil || a == nil {
		return nil, err
	}
	if a.ProvedAtMs != 0 || a.UsedAtMs != 0 || a.ExpiresAtMs <= nowMs {
		return nil, nil
	}
	return a, nil
}

// Open returns a proof by its id when an older call began it and it still takes an answer, or nil.
func (o *OlderProofs) Open(ctx context.Context, id string, nowMs int64) (*identity.ProofAttempt, error) {
	return one[identity.ProofAttempt](ctx, o.db, `
		SELECT `+columns[identity.ProofAttempt]("a")+`
		FROM proof_attempts AS a JOIN older_proofs AS o ON o.project_id = a.project_id AND o.attempt_id = a.id
		WHERE a.project_id = $1 AND a.id = $2
		  AND a.proved_at_ms = 0 AND a.used_at_ms = 0 AND a.expires_at_ms > $3`,
		identity.ProjectOf(ctx).ID, id, nowMs)
}

// Adopt changes a proof that still takes an answer so that the caller's call can finish it. It is false when the proof
// is not open any more, or is somebody else's.
//
// It is one statement, so of two accounts that adopt a proof at once the second waits, reads the first one's account and
// changes nothing. A proof that has an account keeps it, and one that follows another keeps following that one.
func (o *OlderProofs) Adopt(ctx context.Context, id string, to OlderAdopted, nowMs int64) (bool, error) {
	tag, err := o.db.Exec(ctx, `
		UPDATE proof_attempts AS a
		SET use = $3,
		    user_id = CASE WHEN a.user_id = '' THEN $4 ELSE a.user_id END,
		    sid = $5,
		    after_attempt_id = CASE WHEN a.after_attempt_id = '' THEN $6 ELSE a.after_attempt_id END
		WHERE a.project_id = $1 AND a.id = $2 AND a.user_id IN ('', $4)
		  AND a.proved_at_ms = 0 AND a.used_at_ms = 0 AND a.expires_at_ms > $7
		  AND EXISTS (SELECT 1 FROM older_proofs AS o WHERE o.project_id = a.project_id AND o.attempt_id = a.id)`,
		identity.ProjectOf(ctx).ID, id, to.Use, to.UserID, to.SID, to.AfterAttemptID, nowMs)
	return tag.RowsAffected() > 0, err
}
