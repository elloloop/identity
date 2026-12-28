package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// RefreshTokens reads and writes the tokens sessions are renewed with. Only a digest of each is kept. A token that was
// used stays until it runs out, so that a second use of it is seen for what it is.
//
// Table: refresh_tokens
type RefreshTokens struct{ db *DB }

// NewRefreshTokens returns the store.
func NewRefreshTokens(db *DB) *RefreshTokens { return &RefreshTokens{db: db} }

// RefreshTokenRow is one refresh token. SID is empty for one from before sessions were kept. The columns about
// recovery and passkey enrolment belong to sessions of before too, and nothing new writes them.
type RefreshTokenRow struct {
	ID                            string `db:"id"`
	ProjectID                     string `db:"project_id"`
	TokenHash                     string `db:"token_hash"`
	UserID                        string `db:"user_id"`
	DeviceInfo                    string `db:"device_info"`
	DeviceName                    string `db:"device_name"`
	IPAddress                     string `db:"ip_address"`
	UserAgent                     string `db:"user_agent"`
	ExpiresAtMs                   int64  `db:"expires_at_ms"`
	CreatedAtMs                   int64  `db:"created_at_ms"`
	LastUsedAtMs                  int64  `db:"last_used_at_ms"`
	ConsumedAtMs                  int64  `db:"consumed_at_ms"`
	SessionStartedAtMs            int64  `db:"session_started_at_ms"`
	SID                           string `db:"sid"`
	AuthTimeMs                    int64  `db:"auth_time_ms"`
	RecoveryEmailID               string `db:"recovery_email_id"`
	CredentialEnrollmentEligible  bool   `db:"credential_enrollment_eligible"`
	CredentialEnrollmentPasskeyID string `db:"credential_enrollment_passkey_id"`
}

// Insert writes a new token. A digest the project has already is an error, by refresh_tokens_project_hash_uidx.
func (r *RefreshTokens) Insert(ctx context.Context, row RefreshTokenRow) error {
	return insert(ctx, r.db, "refresh_tokens", row)
}

// ByHash returns the token with a digest, used and expired ones too, or nil. By refresh_tokens_project_hash_uidx.
func (r *RefreshTokens) ByHash(ctx context.Context, hash string) (*RefreshTokenRow, error) {
	return one[RefreshTokenRow](ctx, r.db, `SELECT `+columns[RefreshTokenRow]()+`
		FROM refresh_tokens WHERE project_id = $1 AND token_hash = $2`, identity.ProjectOf(ctx).ID, hash)
}

// Consume uses a token up and says whether this call did it. Of two at the same moment one gets true.
func (r *RefreshTokens) Consume(ctx context.Context, hash string, atMs int64) (bool, error) {
	tag, err := r.db.Exec(ctx, `
		UPDATE refresh_tokens SET consumed_at_ms = $3, last_used_at_ms = $3
		WHERE project_id = $1 AND token_hash = $2 AND consumed_at_ms = 0`, identity.ProjectOf(ctx).ID, hash, atMs)
	return tag.RowsAffected() == 1, err
}

// DropOthers deletes the unused tokens of a session but one, so that a token given twice for one sign-in ends when
// the other is used. Used ones stay, to be known again. An empty sid is no session, and nothing is deleted for it: it
// is what every token from before sessions were kept has. By refresh_tokens_project_sid_idx.
func (r *RefreshTokens) DropOthers(ctx context.Context, sid, keepHash string) error {
	_, err := r.db.Exec(ctx, `
		DELETE FROM refresh_tokens
		WHERE project_id = $1 AND sid = $2 AND sid <> '' AND consumed_at_ms = 0 AND token_hash <> $3`,
		identity.ProjectOf(ctx).ID, sid, keepHash)
	return err
}

// Bind puts a token from before sessions were kept under a session. One that has a session stays under it.
func (r *RefreshTokens) Bind(ctx context.Context, hash, sid string) error {
	_, err := r.db.Exec(ctx, `
		UPDATE refresh_tokens SET sid = $3 WHERE project_id = $1 AND token_hash = $2 AND sid = ''`,
		identity.ProjectOf(ctx).ID, hash, sid)
	return err
}

// DropUnkept deletes the tokens of an account whose session was never written. The end of the account's sessions does
// not reach them, and each would get a session at its next renewal. By refresh_tokens_project_user_idx.
func (r *RefreshTokens) DropUnkept(ctx context.Context, userID string) error {
	_, err := r.db.Exec(ctx, `
		DELETE FROM refresh_tokens t
		WHERE t.project_id = $1 AND t.user_id = $2
			AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.project_id = $1 AND s.sid = t.sid)`,
		identity.ProjectOf(ctx).ID, userID)
	return err
}

// LiveSession is one line of the list of where somebody is signed in: a session with the device of the token that
// would renew it now.
type LiveSession struct {
	ID           string `db:"id"`
	SID          string `db:"sid"`
	DeviceName   string `db:"device_name"`
	IPAddress    string `db:"ip_address"`
	UserAgent    string `db:"user_agent"`
	StartedAtMs  int64  `db:"started_at_ms"`
	LastUsedAtMs int64  `db:"last_used_at_ms"`
	ExpiresAtMs  int64  `db:"expires_at_ms"`
}

// LiveOf lists the live sessions of an account, the most recently used first, each once.
//
// A session's id is its sid, so it stays the same over every renewal. It was last used when its newest token was made,
// as a token is made when the one before it is used. By refresh_tokens_project_user_idx.
func (r *RefreshTokens) LiveOf(ctx context.Context, userID string, nowMs int64) ([]LiveSession, error) {
	return all[LiveSession](ctx, r.db, `SELECT `+columns[LiveSession]()+` FROM (
			SELECT DISTINCT ON (s.sid) s.sid AS id, s.sid, r.device_name, r.ip_address, r.user_agent,
				s.created_at_ms AS started_at_ms, r.created_at_ms AS last_used_at_ms, r.expires_at_ms
			FROM refresh_tokens r JOIN sessions s ON s.project_id = r.project_id AND s.sid = r.sid
			WHERE r.project_id = $1 AND r.user_id = $2 AND r.consumed_at_ms = 0 AND r.expires_at_ms > $3
				AND s.revoked_at_ms = 0
			ORDER BY s.sid, r.created_at_ms DESC, r.id DESC
		) AS live
		ORDER BY last_used_at_ms DESC, sid`, identity.ProjectOf(ctx).ID, userID, nowMs)
}

// DropExpired deletes tokens that ran out before a time, used or not, the oldest first, and says how many. One that
// somebody is using just then is left for the next time. By refresh_tokens_project_expires_idx.
func (r *RefreshTokens) DropExpired(ctx context.Context, beforeMs int64, limit int) (int, error) {
	tag, err := r.db.Exec(ctx, `
		WITH old AS (
			SELECT id FROM refresh_tokens WHERE project_id = $1 AND expires_at_ms < $2
			ORDER BY expires_at_ms, id LIMIT $3 FOR UPDATE SKIP LOCKED
		)
		DELETE FROM refresh_tokens WHERE project_id = $1 AND id IN (SELECT id FROM old)`,
		identity.ProjectOf(ctx).ID, beforeMs, limit)
	return int(tag.RowsAffected()), err
}
