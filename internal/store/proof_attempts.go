package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/identity"
)

// ErrCodeStepUsed says that an authenticator's code was used by another proof of the same account.
var ErrCodeStepUsed = errors.New("the authenticator's code was used already")

// ProofAttempts keeps proofs from the moment they are begun until some time after they end. A proof is over once
// expires_at_ms has passed, whichever way it ended.
type ProofAttempts struct{ db *DB }

// NewProofAttempts returns the store.
func NewProofAttempts(db *DB) *ProofAttempts { return &ProofAttempts{db: db} }

// RecentProofs is what happened to one name lately, over all its proofs by one way.
type RecentProofs struct {
	// Wrong counts the wrong answers of proofs that were never proved.
	Wrong int64 `db:"wrong"`
	// LastAskedAtMs is when the last of them was begun, proved or not, and 0 where there was none.
	LastAskedAtMs int64 `db:"last_asked_at_ms"`
}

// HoldName makes whoever begins a proof of a name wait for the one before to commit, so two at once never both find
// that no code went out yet. No row stands for a name nobody holds, so the lock is on the name itself. Where a name is
// kept in two forms, every caller gives the one under the oldest key that lives, as for Identifiers.Hold.
func (p *ProofAttempts) HoldName(ctx context.Context, projectID string, n identity.Name) error {
	return hold(ctx, p.db, strings.Join([]string{"proof_name", projectID, n.Kind, n.Source, n.Value}, "|"))
}

// Insert writes a proof that was begun. Its value is in a form the project keeps, never the address itself where the
// project keeps none.
func (p *ProofAttempts) Insert(ctx context.Context, a identity.ProofAttempt) error {
	a.Challenge = challengeOrNone(a.Challenge)
	return insert(ctx, p.db, "proof_attempts", a)
}

// Asked writes what the answer must match, once the code was sent or the challenge made. It says false when the proof
// was voided meanwhile, or was asked already.
func (p *ProofAttempts) Asked(ctx context.Context, a identity.ProofAttempt, nowMs int64) (bool, error) {
	tag, err := p.db.Exec(ctx, `
		UPDATE proof_attempts SET secret_sha256 = $3, challenge = $4
		WHERE project_id = $1 AND id = $2 AND proved_at_ms = 0 AND expires_at_ms > $5
		  AND secret_sha256 IS NULL AND challenge = '{}'`,
		a.ProjectID, a.ID, a.SecretSHA256, challengeOrNone(a.Challenge), nowMs)
	return tag.RowsAffected() > 0, err
}

// challengeOrNone is a challenge as the column holds it, which has an empty object where there is nothing to match.
func challengeOrNone(challenge json.RawMessage) json.RawMessage {
	if len(challenge) == 0 {
		return json.RawMessage("{}")
	}
	return challenge
}

// Get returns a proof, or nil. One that is over comes back too: whoever asks says what that means.
func (p *ProofAttempts) Get(ctx context.Context, projectID, id string) (*identity.ProofAttempt, error) {
	return one[identity.ProofAttempt](ctx, p.db, `
		SELECT `+columns[identity.ProofAttempt]()+`
		FROM proof_attempts WHERE project_id = $1 AND id = $2`,
		projectID, id)
}

// BySecret returns the open proof whose answer carries a secret, by the secret's digest, or nil. It is for a way that
// sends the person to a page and back, and whose secret is random enough that no two proofs share one: a state, and
// never a code of a few digits.
func (p *ProofAttempts) BySecret(ctx context.Context, projectID, way string, secretSHA256 []byte, nowMs int64) (*identity.ProofAttempt, error) {
	return one[identity.ProofAttempt](ctx, p.db, `
		SELECT `+columns[identity.ProofAttempt]()+`
		FROM proof_attempts
		WHERE project_id = $1 AND secret_sha256 = $2 AND way = $3
		  AND proved_at_ms = 0 AND used_at_ms = 0 AND expires_at_ms > $4`,
		projectID, secretSHA256, way, nowMs)
}

// Chain returns a proof with every one before it, first step first, each locked until the transaction ends. So one that
// is being finished cannot be finished, taken or voided by somebody else. An unknown proof is an empty list.
//
// The rows are locked in one order for everybody, or two chains that share a step could each wait for the other. That
// is the order of their times, which is not the order of the steps: two may begin in one millisecond, or on servers
// whose clocks differ.
func (p *ProofAttempts) Chain(ctx context.Context, projectID, id string) ([]identity.ProofAttempt, error) {
	locked, err := all[identity.ProofAttempt](ctx, p.db, `
		WITH RECURSIVE chain (id, after_attempt_id) AS (
			SELECT id, after_attempt_id FROM proof_attempts
			WHERE project_id = $1 AND id = $2
			UNION
			SELECT earlier.id, earlier.after_attempt_id
			FROM proof_attempts AS earlier JOIN chain ON earlier.id = chain.after_attempt_id
			WHERE earlier.project_id = $1
		)
		SELECT `+columns[identity.ProofAttempt]("a")+`
		FROM proof_attempts AS a
		WHERE a.project_id = $1 AND a.id IN (SELECT id FROM chain)
		ORDER BY a.created_at_ms, a.id FOR UPDATE OF a`,
		projectID, id)
	if err != nil {
		return nil, err
	}
	return firstStepFirst(locked, id), nil
}

// firstStepFirst puts the steps that end with the one of id into the order they follow each other in.
func firstStepFirst(steps []identity.ProofAttempt, id string) []identity.ProofAttempt {
	byID := make(map[string]identity.ProofAttempt, len(steps))
	for _, a := range steps {
		byID[a.ID] = a
	}
	var chain []identity.ProofAttempt
	for step, there := byID[id]; there; step, there = byID[step.AfterAttemptID] {
		delete(byID, step.ID) // So a step that followed itself would end this.
		chain = append(chain, step)
	}
	slices.Reverse(chain)
	return chain
}

// Recent sums up the proofs of a name by one way since a time. Ways are counted apart, so whoever tries passwords for an
// address does not keep its holder from getting a code. names are the forms one name is kept in under each live digest
// key, so they share their kind and source. No names, or none that was asked for, is all zeros.
//
// A proof that was proved in the end takes nothing from the name: whoever holds it made those mistakes.
func (p *ProofAttempts) Recent(ctx context.Context, projectID, way string, names []identity.Name, sinceMs int64) (RecentProofs, error) {
	if len(names) == 0 {
		return RecentProofs{}, nil
	}
	values := make([]string, len(names))
	for i, name := range names {
		values[i] = name.Value
	}
	recent, err := one[RecentProofs](ctx, p.db, `
		SELECT coalesce(sum(wrong_answers) FILTER (WHERE proved_at_ms = 0), 0) AS wrong,
		       coalesce(max(created_at_ms), 0) AS last_asked_at_ms
		FROM proof_attempts
		WHERE project_id = $1 AND kind = $2 AND source = $3 AND value = ANY($4) AND way = $5 AND created_at_ms > $6`,
		projectID, names[0].Kind, names[0].Source, values, way, sinceMs)
	if err != nil {
		return RecentProofs{}, err
	}
	return *recent, nil
}

// Wrong counts one wrong answer in one statement, so answers that come at once are each counted, and returns how many
// the proof took. It ends when that was the last one it takes. A proof that was proved meanwhile, or that is not there,
// counts nothing and returns 0.
func (p *ProofAttempts) Wrong(ctx context.Context, projectID, id string, limit int32, nowMs int64) (int32, error) {
	took, err := one[int32](ctx, p.db, `
		UPDATE proof_attempts
		SET wrong_answers = wrong_answers + 1,
		    expires_at_ms = CASE WHEN wrong_answers + 1 >= $3 THEN least(expires_at_ms, $4) ELSE expires_at_ms END
		WHERE project_id = $1 AND id = $2 AND proved_at_ms = 0
		RETURNING wrong_answers`,
		projectID, id, limit, nowMs)
	if err != nil || took == nil {
		return 0, err
	}
	return *took, nil
}

// Prove writes what a right answer proved. It says false when the proof was not open any more, and ErrCodeStepUsed when
// the authenticator's code served another proof of the account.
//
// The unique index proof_attempts_code_step keeps one code from serving two proofs, also two at once. After
// ErrCodeStepUsed the transaction keeps nothing, so the caller has to leave it.
func (p *ProofAttempts) Prove(ctx context.Context, a identity.ProofAttempt, nowMs int64) (bool, error) {
	tag, err := p.db.Exec(ctx, `
		UPDATE proof_attempts
		SET proved_at_ms = $3, user_id = $4, two_steps = $5, code_step = $6, kind = $7, value = $8, source = $9,
		    challenge = $10, expires_at_ms = $11, secret_sha256 = NULL
		WHERE project_id = $1 AND id = $2 AND proved_at_ms = 0 AND used_at_ms = 0 AND expires_at_ms > $12`,
		a.ProjectID, a.ID, a.ProvedAtMs, a.UserID, a.TwoSteps, a.CodeStep, a.Kind, a.Value, a.Source,
		challengeOrNone(a.Challenge), a.ExpiresAtMs, nowMs)
	if violates(err, "proof_attempts_code_step") {
		return false, ErrCodeStepUsed
	}
	return tag.RowsAffected() > 0, err
}

// Keep writes the challenge of a proof that is proved and waits to be used. It says false for any other.
func (p *ProofAttempts) Keep(ctx context.Context, projectID, id string, challenge json.RawMessage) (bool, error) {
	tag, err := p.db.Exec(ctx, `
		UPDATE proof_attempts SET challenge = $3
		WHERE project_id = $1 AND id = $2 AND proved_at_ms > 0 AND used_at_ms = 0`,
		projectID, id, challengeOrNone(challenge))
	return tag.RowsAffected() > 0, err
}

// Use ends proofs that were proved, with the account they served and the session they opened or added to. It says how
// many it ended, which is fewer than asked where one was used before.
//
// It does not ask when they run out: whoever calls has them locked and has looked, and a proof that frees its own
// address from another account is voided on the way. A proof for one call stays with the session it was begun in. The
// person's name and picture go, as the account has them from here on.
func (p *ProofAttempts) Use(ctx context.Context, projectID string, ids []string, userID, sid string, nowMs int64) (int, error) {
	tag, err := p.db.Exec(ctx, `
		UPDATE proof_attempts
		SET used_at_ms = $5,
		    user_id = CASE WHEN user_id = '' THEN $3 ELSE user_id END,
		    sid = CASE WHEN use = $6 THEN sid ELSE $4 END,
		    challenge = challenge #- '{proven,profile}'
		WHERE project_id = $1 AND id = ANY($2) AND proved_at_ms > 0 AND used_at_ms = 0`,
		projectID, ids, userID, sid, nowMs, identity.ProofOneCall)
	return int(tag.RowsAffected()), err
}

// End ends proofs that are not used yet, open or proved, as nothing may be done with them any more, and says how many it
// ended. One that ended before keeps its time. The rows are locked in the order Chain takes them.
func (p *ProofAttempts) End(ctx context.Context, projectID string, ids []string, nowMs int64) (int, error) {
	tag, err := p.db.Exec(ctx, `
		WITH held AS MATERIALIZED (
			SELECT id FROM proof_attempts
			WHERE project_id = $1 AND id = ANY($2) AND used_at_ms = 0 AND expires_at_ms > $3
			ORDER BY created_at_ms, id FOR UPDATE
		)
		UPDATE proof_attempts SET expires_at_ms = $3
		WHERE project_id = $1 AND id IN (SELECT id FROM held)`,
		projectID, ids, nowMs)
	return int(tag.RowsAffected()), err
}

// Rewrite writes a proof once more as it is. It costs what counting a wrong password against an account does, for a name
// that nobody has.
func (p *ProofAttempts) Rewrite(ctx context.Context, projectID, id string) error {
	_, err := p.db.Exec(ctx, `
		UPDATE proof_attempts SET wrong_answers = wrong_answers
		WHERE project_id = $1 AND id = $2`,
		projectID, id)
	return err
}

// Delete removes a proof whose code could not be sent, so a relay's failure holds nobody back. One whose code went out
// stays.
func (p *ProofAttempts) Delete(ctx context.Context, projectID, id string) error {
	_, err := p.db.Exec(ctx, `
		DELETE FROM proof_attempts
		WHERE project_id = $1 AND id = $2 AND proved_at_ms = 0 AND secret_sha256 IS NULL AND challenge = '{}'`,
		projectID, id)
	return err
}

// Void ends every proof of the names that is unfinished, or proved and not used, and says how many. A later step hangs
// on the first, so it ends with it. The names come in every form they are kept in.
//
// The rows are locked in the order Chain takes them, or the two could each wait for the other.
func (p *ProofAttempts) Void(ctx context.Context, projectID string, names []identity.Name, nowMs int64) (int, error) {
	if len(names) == 0 {
		return 0, nil
	}
	kinds, sources, values := make([]string, len(names)), make([]string, len(names)), make([]string, len(names))
	for i, name := range names {
		kinds[i], sources[i], values[i] = name.Kind, name.Source, name.Value
	}
	tag, err := p.db.Exec(ctx, `
		WITH RECURSIVE named (id) AS (
			SELECT id FROM proof_attempts
			WHERE project_id = $1 AND used_at_ms = 0 AND expires_at_ms > $2 AND (kind, source, value) IN (
				SELECT gone.kind, gone.source, gone.value
				FROM unnest($3::text[], $4::text[], $5::text[]) AS gone (kind, source, value))
			UNION
			SELECT later.id
			FROM proof_attempts AS later JOIN named ON later.after_attempt_id = named.id
			WHERE later.project_id = $1 AND later.after_attempt_id <> ''
		), held AS MATERIALIZED (
			SELECT id FROM proof_attempts
			WHERE project_id = $1 AND id IN (SELECT id FROM named) AND used_at_ms = 0 AND expires_at_ms > $2
			ORDER BY created_at_ms, id FOR UPDATE
		)
		UPDATE proof_attempts SET expires_at_ms = $2
		WHERE project_id = $1 AND id IN (SELECT id FROM held)`,
		projectID, nowMs, kinds, sources, values)
	return int(tag.RowsAffected()), err
}

// DeleteOld deletes proofs that ended before a time, some at a time, and says how many. Two sweeps at once take
// different ones.
func (p *ProofAttempts) DeleteOld(ctx context.Context, projectID string, beforeMs int64, limit int) (int, error) {
	tag, err := p.db.Exec(ctx, `
		WITH old AS MATERIALIZED (
			SELECT id FROM proof_attempts
			WHERE project_id = $1 AND expires_at_ms < $2 AND used_at_ms < $2
			ORDER BY expires_at_ms, id LIMIT $3 FOR UPDATE SKIP LOCKED
		)
		DELETE FROM proof_attempts
		WHERE project_id = $1 AND id IN (SELECT id FROM old)`,
		projectID, beforeMs, limit)
	return int(tag.RowsAffected()), err
}
