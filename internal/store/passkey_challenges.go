package store

import "context"

// What a challenge to a passkey asks for.
const (
	ChallengeNewKey = "registration"
	ChallengeAnswer = "authentication"
)

// PasskeyChallenge is a question to a passkey that is no proof of its own. Email binds a new passkey to the address of
// the account that will be made, in the form the project keeps it in. Action and ResourceID bind an answer to one
// action.
//
// Table: passkey_challenges
type PasskeyChallenge struct {
	ID          string `db:"id"`
	ProjectID   string `db:"project_id"`
	Challenge   string `db:"challenge"`
	UserID      string `db:"user_id"`
	Type        string `db:"challenge_type"`
	ExpiresAtMs int64  `db:"expires_at_ms"`
	CreatedAtMs int64  `db:"created_at_ms"`
	Email       string `db:"email"`
	Action      string `db:"action"`
	ResourceID  string `db:"resource_id"`
}

// PasskeyChallenges keeps them until they are answered or run out. There is no way to delete one by its id alone:
// reading it and deleting it later is how one answer would be used twice.
type PasskeyChallenges struct{ db *DB }

// NewPasskeyChallenges returns the store.
func NewPasskeyChallenges(db *DB) *PasskeyChallenges { return &PasskeyChallenges{db: db} }

// Insert writes a challenge. A second one under the same id is an error.
func (p *PasskeyChallenges) Insert(ctx context.Context, c PasskeyChallenge) error {
	return insert(ctx, p.db, "passkey_challenges", c)
}

// Live returns a challenge that may still be answered, or nil. It uses nothing up. By the primary key.
func (p *PasskeyChallenges) Live(ctx context.Context, projectID, id string, nowMs int64) (*PasskeyChallenge, error) {
	return one[PasskeyChallenge](ctx, p.db, `SELECT `+columns[PasskeyChallenge]()+`
		FROM passkey_challenges WHERE project_id = $1 AND id = $2 AND expires_at_ms > $3`, projectID, id, nowMs)
}

// Spend uses a challenge up, and says false when it was used, ran out, or is not the one that was read. By the primary
// key.
//
// Of two transactions at once the second waits for the row. Where the first commits the second finds nothing, and where
// it is undone the second gets the challenge.
func (p *PasskeyChallenges) Spend(ctx context.Context, c PasskeyChallenge, nowMs int64) (bool, error) {
	tag, err := p.db.Exec(ctx, `
		DELETE FROM passkey_challenges
		WHERE project_id = $1 AND id = $2 AND challenge = $3 AND challenge_type = $4 AND user_id = $5 AND email = $6
			AND action = $7 AND resource_id = $8 AND expires_at_ms > $9`,
		c.ProjectID, c.ID, c.Challenge, c.Type, c.UserID, c.Email, c.Action, c.ResourceID, nowMs)
	return tag.RowsAffected() == 1, err
}

// DeleteExpired deletes challenges that ran out, limit at a time, and says how many. By pkc_project_expires_idx. One
// that is being spent just then is left for the next time.
func (p *PasskeyChallenges) DeleteExpired(ctx context.Context, projectID string, nowMs int64, limit int) (int, error) {
	tag, err := p.db.Exec(ctx, `
		DELETE FROM passkey_challenges
		WHERE project_id = $1 AND ctid = ANY (ARRAY(
			SELECT ctid FROM passkey_challenges
			WHERE project_id = $1 AND expires_at_ms <= $2
			ORDER BY expires_at_ms LIMIT $3
			FOR UPDATE SKIP LOCKED))`, projectID, nowMs, limit)
	return int(tag.RowsAffected()), err
}
