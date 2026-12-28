package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// Sessions reads and writes sessions. A session is live while RevokedAtMs is 0. Its proofs, its visits and its refresh
// tokens hang on its SID.
//
// Table: sessions
type Sessions struct{ db *DB }

// NewSessions returns the store.
func NewSessions(db *DB) *Sessions { return &Sessions{db: db} }

// SessionRow is one session. SecondFactor is what a session opened before proofs were kept says of itself, and nothing
// new reads it. EndedWhy is one of identity.EndReasons.
type SessionRow struct {
	ID           string `db:"id"`
	ProjectID    string `db:"project_id"`
	SID          string `db:"sid"`
	UserID       string `db:"user_id"`
	CreatedAtMs  int64  `db:"created_at_ms"`
	RevokedAtMs  int64  `db:"revoked_at_ms"`
	SecondFactor bool   `db:"second_factor"`
	EndedWhy     string `db:"ended_why"`
}

// Ended is one session a statement ended, and whose it was.
type Ended struct {
	SID    string `db:"sid"`
	UserID string `db:"user_id"`
}

// HoldAccount keeps an account as it is until the transaction ends, and says whether it may be signed in to. Whoever
// closes, suspends or resets an account locks its row for writing, so either that sees the session this transaction
// writes, or this transaction sees the account it left. Outside a transaction it is an error, as nothing would be held.
//
// The row is shared: two sign-ins of one account do not wait for each other. So a transaction that also writes the row
// locks it for writing before it comes here, as of two that both share it neither could write.
//
// Whether the account is locked for wrong passwords is not asked: that ends by itself.
func (s *Sessions) HoldAccount(ctx context.Context, userID string) (bool, error) {
	if !Inside(ctx) {
		return false, errNoTransaction
	}
	status, err := one[string](ctx, s.db, `SELECT status FROM users WHERE project_id = $1 AND id = $2 FOR SHARE`,
		identity.ProjectOf(ctx).ID, userID)
	if err != nil || status == nil {
		return false, err
	}
	return identity.StatusCanSignIn(*status), nil
}

// Insert writes a new session. A SID the project has already is an error, by sessions_project_sid_uidx.
func (s *Sessions) Insert(ctx context.Context, row SessionRow) error {
	return insert(ctx, s.db, "sessions", row)
}

// Hold returns a session with its row locked until the transaction ends, live or ended, or nil when there is none.
// Everything that writes under a session holds it first: its renewal, its proofs and its end take turns. Outside a
// transaction it is an error, as nothing would be held. By sessions_project_sid_uidx.
func (s *Sessions) Hold(ctx context.Context, sid string) (*SessionRow, error) {
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	return one[SessionRow](ctx, s.db, `SELECT `+columns[SessionRow]()+`
		FROM sessions WHERE project_id = $1 AND sid = $2 FOR UPDATE`, identity.ProjectOf(ctx).ID, sid)
}

// Get returns a session, live or ended, or nil when there is none. By sessions_project_sid_uidx.
func (s *Sessions) Get(ctx context.Context, sid string) (*SessionRow, error) {
	return one[SessionRow](ctx, s.db, `SELECT `+columns[SessionRow]()+`
		FROM sessions WHERE project_id = $1 AND sid = $2`, identity.ProjectOf(ctx).ID, sid)
}

// End ends live sessions and returns those it ended, in the order of their sids. One that ended before is not among
// them and keeps its first reason, so of two ends at the same moment one counts.
func (s *Sessions) End(ctx context.Context, sids []string, why string, atMs int64) ([]Ended, error) {
	if len(sids) == 0 {
		return nil, nil
	}
	return s.end(ctx, "sid = ANY($2)", sids, why, atMs)
}

// EndOf ends every live session of an account, and returns those it ended, in the order of their sids. One that is
// opened at the same moment is not seen unless the caller holds the account's row for writing: then its opening waits,
// and finds what the caller made of the account.
func (s *Sessions) EndOf(ctx context.Context, userID, why string, atMs int64) ([]Ended, error) {
	return s.end(ctx, "user_id = $2", userID, why, atMs)
}

// end ends the live sessions that which finds with named, its $2. They are locked in the order of their sids, so two
// of these never wait for each other, and whoever waited for a row finds that it is no longer live.
func (s *Sessions) end(ctx context.Context, which string, named any, why string, atMs int64) ([]Ended, error) {
	return all[Ended](ctx, s.db, `
		WITH held AS (
			SELECT sid FROM sessions
			WHERE project_id = $1 AND `+which+` AND revoked_at_ms = 0
			ORDER BY sid FOR UPDATE
		), ended AS (
			UPDATE sessions s SET ended_why = $3, revoked_at_ms = $4
			FROM held WHERE s.project_id = $1 AND s.sid = held.sid
			RETURNING s.sid, s.user_id
		)
		SELECT sid, user_id FROM ended ORDER BY sid`, identity.ProjectOf(ctx).ID, named, why, atMs)
}

// RunOut lists live sessions that were opened before a time and that no refresh token can renew any more, the oldest
// first. The session of a non-human identity never has one, and is looked after by the part that keeps those. By
// sessions_project_live_idx.
func (s *Sessions) RunOut(ctx context.Context, nowMs int64, limit int) ([]Ended, error) {
	return all[Ended](ctx, s.db, `
		SELECT s.sid, s.user_id FROM sessions s
		WHERE s.project_id = $1 AND s.revoked_at_ms = 0 AND s.created_at_ms < $2
			AND NOT EXISTS (SELECT 1 FROM refresh_tokens r
				WHERE r.project_id = $1 AND r.sid = s.sid AND r.consumed_at_ms = 0 AND r.expires_at_ms > $2)
			AND NOT EXISTS (SELECT 1 FROM non_human_identity_sessions n WHERE n.project_id = $1 AND n.sid = s.sid)
		ORDER BY s.created_at_ms, s.sid LIMIT $3`, identity.ProjectOf(ctx).ID, nowMs, limit)
}

// Forget deletes sessions that ended before a time, and says how many. What hangs on them goes with them, but for the
// latest visit of a place: it is what says when the person was last in the company.
//
// Of each place whose visits it comes to, it deletes those without a session that never entered, that have a later one
// of the same place, or whose place is gone. So one visit at most outlives its session for each place, and goes once a
// later one is kept. The proofs go by their foreign key. By sessions_project_ended_idx.
func (s *Sessions) Forget(ctx context.Context, beforeMs int64, limit int) (int, error) {
	gone, err := one[int](ctx, s.db, `
		WITH old AS (
			SELECT sid FROM sessions
			WHERE project_id = $1 AND revoked_at_ms > 0 AND revoked_at_ms < $2
			ORDER BY revoked_at_ms, sid LIMIT $3 FOR UPDATE SKIP LOCKED
		), gone AS (
			DELETE FROM sessions WHERE project_id = $1 AND sid IN (SELECT sid FROM old) RETURNING sid
		), tokens AS (
			DELETE FROM refresh_tokens WHERE project_id = $1 AND sid IN (SELECT sid FROM old)
		), done AS (
			SELECT v.sid, v.tenant_id FROM tenant_visits v
			WHERE v.project_id = $1
				AND v.membership_id IN (SELECT membership_id FROM tenant_visits
					WHERE project_id = $1 AND sid IN (SELECT sid FROM old))
				AND (v.sid IN (SELECT sid FROM old)
					OR NOT EXISTS (SELECT 1 FROM sessions s WHERE s.project_id = $1 AND s.sid = v.sid))
				AND (v.last_used_at_ms = 0
					OR EXISTS (SELECT 1 FROM tenant_visits l WHERE l.project_id = $1 AND l.membership_id = v.membership_id
						AND (l.last_used_at_ms, l.sid) > (v.last_used_at_ms, v.sid))
					OR NOT EXISTS (SELECT 1 FROM tenant_memberships m WHERE m.project_id = $1 AND m.id = v.membership_id))
			ORDER BY v.sid, v.tenant_id FOR UPDATE OF v
		), visits AS (
			DELETE FROM tenant_visits v USING done
			WHERE v.project_id = $1 AND v.sid = done.sid AND v.tenant_id = done.tenant_id
		)
		SELECT count(*) FROM gone`, identity.ProjectOf(ctx).ID, beforeMs, limit)
	if err != nil {
		return 0, err
	}
	return *gone, nil
}
