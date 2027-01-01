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
//
// IssuedFor is the ID of the token it was given out for at a renewal, and empty for one that a sign-in gave. Nil says
// that nobody knows, as a release that keeps no such record wrote it. RetiredAtMs is when it was taken back unused, as
// the answer that carried it was lost. Nil is never.
type RefreshTokenRow struct {
	ID                            string  `db:"id"`
	ProjectID                     string  `db:"project_id"`
	TokenHash                     string  `db:"token_hash"`
	UserID                        string  `db:"user_id"`
	DeviceInfo                    string  `db:"device_info"`
	DeviceName                    string  `db:"device_name"`
	IPAddress                     string  `db:"ip_address"`
	UserAgent                     string  `db:"user_agent"`
	ExpiresAtMs                   int64   `db:"expires_at_ms"`
	CreatedAtMs                   int64   `db:"created_at_ms"`
	LastUsedAtMs                  int64   `db:"last_used_at_ms"`
	ConsumedAtMs                  int64   `db:"consumed_at_ms"`
	SessionStartedAtMs            int64   `db:"session_started_at_ms"`
	SID                           string  `db:"sid"`
	AuthTimeMs                    int64   `db:"auth_time_ms"`
	RecoveryEmailID               string  `db:"recovery_email_id"`
	CredentialEnrollmentEligible  bool    `db:"credential_enrollment_eligible"`
	CredentialEnrollmentPasskeyID string  `db:"credential_enrollment_passkey_id"`
	IssuedFor                     *string `db:"issued_for"`
	RetiredAtMs                   *int64  `db:"retired_at_ms"`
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

// clocksApartMs is how far the clocks of two servers may be apart.
const clocksApartMs = 60 * 1000

// AnswerLost says whether a used token's answer never reached anybody: tokens were given out for it, and none of them
// was ever used. It is true only where the record is whole. So it is false where nothing is on record for the token,
// where one that was given out ran out, as then others may have been deleted, and where the session has a token nobody
// knows the origin of that was made since this one was: a release that keeps no record may have given it out for this
// one while both ran. It is false, too, where its answer was lost identity.MostLostAnswers times before. What was
// taken back at one moment was lost once, as Retire writes one moment for all it takes back: an app that sent the token
// several times within the replay time got several tokens for it.
//
// Whoever acts on it holds the session, as every renewal does, so that nothing of it changes meanwhile. By
// refresh_tokens_project_sid_idx.
func (r *RefreshTokens) AnswerLost(ctx context.Context, row RefreshTokenRow, nowMs int64) (bool, error) {
	lost, err := one[bool](ctx, r.db, `
		SELECT COALESCE(bool_or(issued_for = $3 AND consumed_at_ms = 0), false)
			AND NOT COALESCE(bool_or(issued_for = $3 AND retired_at_ms IS NULL AND (consumed_at_ms <> 0 OR expires_at_ms <= $4)
				OR issued_for IS NULL AND id <> $3 AND created_at_ms >= $5), false)
			AND count(DISTINCT retired_at_ms) FILTER (WHERE issued_for = $3) < $6
		FROM refresh_tokens WHERE project_id = $1 AND sid = $2 AND sid <> ''`,
		identity.ProjectOf(ctx).ID, row.SID, row.ID, nowMs, row.CreatedAtMs-clocksApartMs, identity.MostLostAnswers)
	if err != nil {
		return false, err
	}
	return *lost, nil
}

// Retired is what taking back found: how many tokens it took back now, and how many given out for the same one were
// taken back before. Both count tokens, and not how often an answer was lost.
type Retired struct {
	Now    int `db:"retired_now"`
	Before int `db:"retired_before"`
}

// RetiredTokens is what taking back the tokens of a session found. OtherNetwork and OtherDevice say whether one of those
// it took back now had been given to another network, or to a device of another name, than the ones asked about.
type RetiredTokens struct {
	Retired
	OtherNetwork bool `db:"other_network"`
	OtherDevice  bool `db:"other_device"`
}

// Retire takes back the unused tokens that were given out for another, and says how many, and whether one of them had
// gone elsewhere than to network and deviceName, which are those of whoever shows the other token now. It writes them
// down as used, too, and so long ago that no replay time reaches back to it: a release that knows nothing of retiring
// then refuses one as a copy, and nothing counts it as a token that still renews its session. By
// refresh_tokens_project_sid_idx.
func (r *RefreshTokens) Retire(
	ctx context.Context, row RefreshTokenRow, network, deviceName string, atMs int64,
) (RetiredTokens, error) {
	// The second count reads the rows as they were before this statement.
	retired, err := one[RetiredTokens](ctx, r.db, `
		WITH taken AS (
			UPDATE refresh_tokens SET retired_at_ms = $4, consumed_at_ms = $5
			WHERE project_id = $1 AND sid = $2 AND issued_for = $3 AND consumed_at_ms = 0
			RETURNING ip_address, device_name
		)
		SELECT (SELECT count(*) FROM taken) AS retired_now,
			EXISTS (SELECT 1 FROM taken WHERE ip_address <> $6) AS other_network,
			EXISTS (SELECT 1 FROM taken WHERE device_name <> $7) AS other_device,
			(SELECT count(*) FROM refresh_tokens
				WHERE project_id = $1 AND sid = $2 AND issued_for = $3 AND retired_at_ms IS NOT NULL) AS retired_before`,
		identity.ProjectOf(ctx).ID, row.SID, row.ID, atMs, usedLongAgo(atMs), network, deviceName)
	if err != nil {
		return RetiredTokens{}, err
	}
	return *retired, nil
}

// usedLongAgo is a time of use that is past every replay time, on a server whose clock is behind, too.
func usedLongAgo(nowMs int64) int64 {
	return nowMs - identity.LongestReplaySeconds*1000 - clocksApartMs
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
//
// One that was taken back stays, and so does the one it was given out for: both go with their session, by
// Sessions.Forget. One of them may be all that the owner of a session still holds while somebody with a copy renews it,
// and each renewal gives a whole new lifetime. So it has to be known as a copy whenever it comes.
func (r *RefreshTokens) DropExpired(ctx context.Context, beforeMs int64, limit int) (int, error) {
	tag, err := r.db.Exec(ctx, dropExpired, identity.ProjectOf(ctx).ID, beforeMs, limit)
	return int(tag.RowsAffected()), err
}

const dropExpired = `
	WITH old AS (
		SELECT id FROM refresh_tokens AS t
		WHERE project_id = $1 AND expires_at_ms < $2 AND retired_at_ms IS NULL
			-- It counts, so that each token looks at its own session alone and the whole table is never joined. A token
			-- from before sessions were kept has none to look at.
			AND (sid = '' OR (SELECT count(*) FROM refresh_tokens AS given
				WHERE given.project_id = $1 AND given.sid = t.sid AND given.issued_for = t.id
					AND given.retired_at_ms IS NOT NULL) = 0)
		ORDER BY expires_at_ms, id LIMIT $3 FOR UPDATE SKIP LOCKED
	)
	DELETE FROM refresh_tokens WHERE project_id = $1 AND id IN (SELECT id FROM old)`
