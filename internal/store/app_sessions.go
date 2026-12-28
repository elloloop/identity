package store

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/elloloop/identity/internal/identity"
)

// AppSessions reads and writes who is inside which app, and what the app renews that with. A session is live while its
// ended_at_ms is 0 and its expires_at_ms lies ahead. Its rows are always the last a transaction locks, and in the order
// of their ids, so ending some never waits for an opening that waits for it.
//
// Tables: app_sessions, app_renewals
type AppSessions struct{ db *DB }

// NewAppSessions returns the store.
func NewAppSessions(db *DB) *AppSessions { return &AppSessions{db: db} }

// AppSessionRow is an app session with how its app is told that it ended. It is written when the session begins, as
// the app may be changed or removed by the time it is told, and the address the person was known by there taken back.
type AppSessionRow struct {
	identity.AppSession
	// Tell is nil for an app that is told nothing, and once the app took the word or a day has passed.
	Tell *AppTelling `db:"tell"`
}

// AppTelling is where and as whom an app is told: its kind, the address the word goes to, and the name a SAML app
// knows the person by.
type AppTelling struct {
	Kind   string `json:"kind"`
	URL    string `json:"url"`
	NameID string `json:"name_id,omitempty"`
}

// AppSessionsOf names app sessions by what they hang on. Every field that is set must match, and none set matches
// nothing.
type AppSessionsOf struct {
	TenantID string
	UserID   string
	SID      string
	ClientID string
}

// errNothingNamed is what AppSessionsOf without a field is refused with.
var errNothingNamed = errors.New("store: nothing names an app session")

// named returns a condition for every field that is set, for a statement that has the values of args already, and args
// with the values of those conditions after them. No field set is an error, so that a mistake never reads or ends the
// app sessions of a whole project.
func (of AppSessionsOf) named(args ...any) (string, []any, error) {
	var where strings.Builder
	for _, f := range []struct{ column, value string }{
		{"tenant_id", of.TenantID}, {"user_id", of.UserID}, {"sid", of.SID}, {"client_id", of.ClientID},
	} {
		if f.value == "" {
			continue
		}
		args = append(args, f.value)
		where.WriteString(" AND " + f.column + " = $" + strconv.Itoa(len(args)))
	}
	if where.Len() == 0 {
		return "", nil, errNothingNamed
	}
	return where.String(), args, nil
}

// Insert writes a new app session. A second live one of the same app and session is an error, by app_sessions_live: the
// caller holds the session and has ended the first.
func (a *AppSessions) Insert(ctx context.Context, row AppSessionRow) error {
	return insert(ctx, a.db, "app_sessions", row)
}

// Get returns an app session of one app, live or ended, or nil. One of another app is not found.
func (a *AppSessions) Get(ctx context.Context, id, clientID string) (*AppSessionRow, error) {
	return one[AppSessionRow](ctx, a.db, `SELECT `+columns[AppSessionRow]()+` FROM app_sessions
		WHERE project_id = $1 AND id = $2 AND client_id = $3`, identity.ProjectOf(ctx).ID, id, clientID)
}

// Live returns the live app sessions these name, in the order of their ids. It locks none: End and EndOne ask again
// whether one is live.
func (a *AppSessions) Live(ctx context.Context, of AppSessionsOf, nowMs int64) ([]AppSessionRow, error) {
	named, args, err := of.named(identity.ProjectOf(ctx).ID, nowMs)
	if err != nil {
		return nil, err
	}
	return all[AppSessionRow](ctx, a.db, `SELECT `+columns[AppSessionRow]()+` FROM app_sessions
		WHERE project_id = $1 AND ended_at_ms = 0 AND expires_at_ms > $2`+named+` ORDER BY id`, args...)
}

// End ends the live app sessions these name, makes those due to be told whose app is told, and returns the ones it
// ended. One that ended before keeps its reason, so of two ends at the same moment one counts. One that ran out and was
// not swept yet is ended like the others.
func (a *AppSessions) End(ctx context.Context, of AppSessionsOf, why string, nowMs int64) ([]identity.AppSession, error) {
	named, args, err := of.named(identity.ProjectOf(ctx).ID, why, nowMs)
	if err != nil {
		return nil, err
	}
	return a.end(ctx, `SELECT id FROM app_sessions WHERE project_id = $1 AND ended_at_ms = 0`+named+`
		ORDER BY id FOR UPDATE`, args...)
}

// EndOne ends one app session, and says whether it was live.
func (a *AppSessions) EndOne(ctx context.Context, id, why string, nowMs int64) (bool, error) {
	ended, err := a.end(ctx, `SELECT id FROM app_sessions WHERE project_id = $1 AND ended_at_ms = 0 AND id = $4
		FOR UPDATE`, identity.ProjectOf(ctx).ID, why, nowMs, id)
	return len(ended) > 0, err
}

// end ends the app sessions that held finds and locks, and returns them. What they were renewed with goes, as nothing
// an ended one carries is answered. Of its arguments the first is the project, the second the reason and the third the
// time.
func (a *AppSessions) end(ctx context.Context, held string, args ...any) ([]identity.AppSession, error) {
	return all[identity.AppSession](ctx, a.db, `
		WITH held AS (`+held+`), ended AS (
			UPDATE app_sessions s SET ended_why = $2, ended_at_ms = $3,
				next_tell_at_ms = CASE WHEN s.tell IS NULL THEN 0 ELSE $3::bigint END
			FROM held WHERE s.project_id = $1 AND s.id = held.id AND s.ended_at_ms = 0
			RETURNING `+columns[identity.AppSession]("s")+`
		), gone AS (
			DELETE FROM app_renewals r USING ended WHERE r.project_id = $1 AND r.app_session_id = ended.id
		)
		SELECT `+columns[identity.AppSession]()+` FROM ended ORDER BY id`, args...)
}

// Renewed writes that a live app session of one app was renewed, and says whether it was live. Its row stays locked
// until the transaction ends, so those who renew the same one take turns.
func (a *AppSessions) Renewed(ctx context.Context, id, clientID string, nowMs int64) (bool, error) {
	tag, err := a.db.Exec(ctx, `
		UPDATE app_sessions SET renewed_at_ms = $4
		WHERE project_id = $1 AND id = $2 AND client_id = $3 AND ended_at_ms = 0 AND expires_at_ms > $4`,
		identity.ProjectOf(ctx).ID, id, clientID, nowMs)
	return tag.RowsAffected() > 0, err
}

// RunOut ends live app sessions whose time is over, at most limit of them, and returns how many. They are told like any
// other. Those that somebody else is ending or renewing at this moment are passed over.
func (a *AppSessions) RunOut(ctx context.Context, why string, nowMs int64, limit int) (int, error) {
	ended, err := a.end(ctx, `SELECT id FROM app_sessions
		WHERE project_id = $1 AND ended_at_ms = 0 AND expires_at_ms <= $3
		ORDER BY id LIMIT $4 FOR UPDATE SKIP LOCKED`, identity.ProjectOf(ctx).ID, why, nowMs, limit)
	return len(ended), err
}

// Due takes app sessions whose apps are to be told now, at most ofOne of the same app, and moves each one's next time
// on, so that no other run takes them and one that is never settled comes back by itself: after 5 seconds, then 10, and
// so on to 10 minutes.
func (a *AppSessions) Due(ctx context.Context, nowMs int64, ofOne, limit int) ([]AppSessionRow, error) {
	return all[AppSessionRow](ctx, a.db, `
		WITH waiting AS (
			SELECT id, row_number() OVER (PARTITION BY client_id ORDER BY next_tell_at_ms, id) AS place
			FROM app_sessions
			WHERE project_id = $1 AND next_tell_at_ms > 0 AND next_tell_at_ms <= $2
		), due AS (
			SELECT s.id FROM app_sessions s JOIN waiting ON waiting.id = s.id AND waiting.place <= $3
			WHERE s.project_id = $1 AND s.next_tell_at_ms > 0 AND s.next_tell_at_ms <= $2
			ORDER BY s.next_tell_at_ms, s.id LIMIT $4 FOR UPDATE OF s SKIP LOCKED
		), taken AS (
			UPDATE app_sessions s SET tell_tries = s.tell_tries + 1,
				next_tell_at_ms = $2 + least(5000 << least(s.tell_tries, 7), 600000)
			FROM due WHERE s.project_id = $1 AND s.id = due.id
			RETURNING `+columns[AppSessionRow]("s")+`
		)
		SELECT `+columns[AppSessionRow]()+` FROM taken ORDER BY ended_at_ms, id`,
		identity.ProjectOf(ctx).ID, nowMs, ofOne, limit)
}

// Told settles an app session: its app took the word at a time, or 0 where a day passed without that. Nothing more is
// sent, and the name its app knew the person by is deleted. One that is settled stays as it is.
func (a *AppSessions) Told(ctx context.Context, id string, atMs int64) error {
	_, err := a.db.Exec(ctx, `
		UPDATE app_sessions SET told_at_ms = $3, next_tell_at_ms = 0, tell = NULL
		WHERE project_id = $1 AND id = $2 AND next_tell_at_ms > 0`, identity.ProjectOf(ctx).ID, id, atMs)
	return err
}

// OldestUntold returns when the longest-waiting app session ended whose app has not taken the word yet, or 0.
func (a *AppSessions) OldestUntold(ctx context.Context) (int64, error) {
	var at int64
	err := a.db.QueryRow(ctx, `SELECT coalesce(min(ended_at_ms), 0) FROM app_sessions
		WHERE project_id = $1 AND next_tell_at_ms > 0`, identity.ProjectOf(ctx).ID).Scan(&at)
	return at, err
}

// CountLive says how many live sessions each of these apps has. An app with none is left out.
func (a *AppSessions) CountLive(ctx context.Context, clientIDs []string, nowMs int64) (map[string]int32, error) {
	type count struct {
		ClientID string `db:"client_id"`
		Live     int32  `db:"live"`
	}
	counts, err := all[count](ctx, a.db, `SELECT client_id, count(*)::integer AS live FROM app_sessions
		WHERE project_id = $1 AND client_id = ANY($2) AND ended_at_ms = 0 AND expires_at_ms > $3
		GROUP BY client_id`, identity.ProjectOf(ctx).ID, clientIDs, nowMs)
	if err != nil {
		return nil, err
	}
	live := make(map[string]int32, len(counts))
	for _, c := range counts {
		live[c.ClientID] = c.Live
	}
	return live, nil
}

// DropOld deletes ended app sessions nobody is to be told of any more, and says how many. The audit list keeps that
// they were.
func (a *AppSessions) DropOld(ctx context.Context, beforeMs int64, limit int) (int, error) {
	tag, err := a.db.Exec(ctx, `
		WITH old AS (
			SELECT id FROM app_sessions
			WHERE project_id = $1 AND ended_at_ms > 0 AND ended_at_ms < $2 AND next_tell_at_ms = 0
			ORDER BY ended_at_ms LIMIT $3 FOR UPDATE SKIP LOCKED
		)
		DELETE FROM app_sessions s USING old WHERE s.project_id = $1 AND s.id = old.id`,
		identity.ProjectOf(ctx).ID, beforeMs, limit)
	return int(tag.RowsAffected()), err
}
