package store

import (
	"context"
	"errors"
	"fmt"
)

// NonHumanSessions reads and writes what is kept beside a session of a non-human identity: the key that opened it, the
// company it is in, and how long it may last. Whether it was ended is kept in sessions, as every session's is, and
// only the one place that ends sessions writes that.
type NonHumanSessions struct{ db *DB }

// NewNonHumanSessions returns the store.
func NewNonHumanSessions(db *DB) *NonHumanSessions { return &NonHumanSessions{db: db} }

// NonHumanSession is one session of a non-human identity. ExpiresAtMs and IdleTimeoutMs are what was in force when it
// began, and 0 for no limit of that kind: a later change of the settings does not reach a session that is open.
//
// Table: non_human_identity_sessions
type NonHumanSession struct {
	ProjectID     string `db:"project_id"`
	SID           string `db:"sid"`
	IdentityID    string `db:"identity_id"`
	KeyID         string `db:"key_id"`
	TenantID      string `db:"tenant_id"`
	IPAddress     string `db:"ip_address"`
	UserAgent     string `db:"user_agent"`
	CreatedAtMs   int64  `db:"created_at_ms"`
	RenewedAtMs   int64  `db:"renewed_at_ms"`
	ExpiresAtMs   int64  `db:"expires_at_ms"`
	IdleTimeoutMs int64  `db:"idle_timeout_ms"`
}

// NonHumanSessionsOf is which live sessions to find: all that match every field that is set. IdentityIDs, KeyIDs,
// OwnerUserID and AdderID each name whose they are, and one of them must be given. TenantID narrows it to those in one
// company.
//
// AdderID is a person, for the sessions of companies' own identities on the keys that person first added. A key that
// was revoked or ran out counts too: a session outlives the key it was opened with.
type NonHumanSessionsOf struct {
	IdentityIDs []string
	KeyIDs      []string
	OwnerUserID string
	AdderID     string
	TenantID    string
	SID         string
}

// errNobodysSessions is a search for sessions that says whose in no way. It would find those of a whole project.
var errNobodysSessions = errors.New("store: sessions of non-human identities are asked for, and nobody is named")

// nonHumanSessionOpen says of a row n of non_human_identity_sessions that at $2 it had neither run out nor gone without
// a renewal for too long. The very moment a limit names is past it.
const nonHumanSessionOpen = `((n.expires_at_ms = 0 OR $2 < n.expires_at_ms)
			AND (n.idle_timeout_ms = 0 OR $2 < n.renewed_at_ms + n.idle_timeout_ms))`

// Insert keeps a new session. The caller made its row in sessions in the same transaction.
//
// The table refuses one in a company where the identity has no active place. That is a fault here: the caller read and
// locked the place before.
func (n *NonHumanSessions) Insert(ctx context.Context, session NonHumanSession) error {
	return insert(ctx, n.db, "non_human_identity_sessions", session)
}

// Live returns the sessions that match and are open at atMs, newest first. A selection that names nobody is an error.
// By non_human_identity_sessions_identity_idx, non_human_identity_sessions_key_idx, the owner of the account or
// non_human_identity_states_by_tenant.
func (n *NonHumanSessions) Live(ctx context.Context, projectID string, which NonHumanSessionsOf, atMs int64) ([]NonHumanSession, error) {
	if len(which.IdentityIDs) == 0 && len(which.KeyIDs) == 0 && which.OwnerUserID == "" && which.AdderID == "" {
		return nil, errNobodysSessions
	}
	sql, args := `
		SELECT `+columns[NonHumanSession]("n")+` FROM non_human_identity_sessions n
		JOIN sessions s ON s.project_id = n.project_id AND s.sid = n.sid
		WHERE n.project_id = $1 AND s.revoked_at_ms = 0 AND `+nonHumanSessionOpen, []any{projectID, atMs}
	// Only what is asked for is in the statement, so that each question has the plan of its own index.
	narrow := func(to string, value any) {
		args = append(args, value)
		sql += fmt.Sprintf(" AND "+to, len(args))
	}
	if len(which.IdentityIDs) > 0 {
		narrow("n.identity_id = ANY($%d)", which.IdentityIDs)
	}
	if len(which.KeyIDs) > 0 {
		narrow("n.key_id = ANY($%d)", which.KeyIDs)
	}
	if which.OwnerUserID != "" {
		narrow(`EXISTS (SELECT 1 FROM users u WHERE u.project_id = n.project_id AND u.id = n.identity_id
			AND u.identity_kind = 'non_human' AND u.owner_user_id = $%d)`, which.OwnerUserID)
	}
	if which.AdderID != "" {
		narrow(`EXISTS (SELECT 1 FROM non_human_identity_keys k
			JOIN non_human_identity_states o ON o.project_id = k.project_id AND o.identity_id = k.identity_id
			WHERE k.project_id = n.project_id AND k.id = n.key_id AND k.first_added_by = $%d
				AND o.owner_tenant_id <> '' AND o.owner_tenant_id = n.tenant_id)`, which.AdderID)
	}
	if which.TenantID != "" {
		narrow("n.tenant_id = $%d", which.TenantID)
	}
	if which.SID != "" {
		narrow("n.sid = $%d", which.SID)
	}
	return all[NonHumanSession](ctx, n.db, sql+" ORDER BY n.created_at_ms DESC, n.sid", args...)
}

// Lock returns one session of an identity with its row locked until the transaction ends, or nil. It is nil too for
// one that was ended, which sessions says, also where it ended while this waited for the row. Whether it ran out is for
// the caller to say. Outside a transaction it is an error, as nothing would be held. By the primary key and
// sessions_project_sid_uidx.
func (n *NonHumanSessions) Lock(ctx context.Context, projectID, identityID, sid string) (*NonHumanSession, error) {
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	return one[NonHumanSession](ctx, n.db, `
		SELECT `+columns[NonHumanSession]("n")+` FROM non_human_identity_sessions n
		JOIN sessions s ON s.project_id = n.project_id AND s.sid = n.sid
		WHERE n.project_id = $1 AND n.identity_id = $2 AND n.sid = $3 AND s.revoked_at_ms = 0
		FOR NO KEY UPDATE OF n, s`, projectID, identityID, sid)
}

// Renewed says that a session was renewed at atMs, and with which key. From then on the session hangs on that key: once
// an identity rotated, revoking the key the session was opened with does not end it, and revoking the new one does.
func (n *NonHumanSessions) Renewed(ctx context.Context, projectID, identityID, sid, keyID string, atMs int64) error {
	_, err := n.db.Exec(ctx, `
		UPDATE non_human_identity_sessions SET renewed_at_ms = GREATEST(renewed_at_ms, $4), key_id = $5
		WHERE project_id = $1 AND identity_id = $2 AND sid = $3`, projectID, identityID, sid, atMs, keyID)
	return err
}

// NonHumanRunOut is a session that is over by time alone and that nobody has ended.
type NonHumanRunOut struct {
	SID string `db:"sid"`
	// Idle says that nobody renewed it for too long. Otherwise its time is up.
	Idle bool `db:"idle"`
}

// RunOut returns the sessions that were over by time alone at atMs, at most limit, and keeps each to this transaction
// until it ends. One that somebody renews or another sweep has is left out.
func (n *NonHumanSessions) RunOut(ctx context.Context, projectID string, atMs int64, limit int) ([]NonHumanRunOut, error) {
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	return all[NonHumanRunOut](ctx, n.db, `
		SELECT n.sid, (n.expires_at_ms = 0 OR $2 < n.expires_at_ms) AS idle FROM non_human_identity_sessions n
		JOIN sessions s ON s.project_id = n.project_id AND s.sid = n.sid
		WHERE n.project_id = $1 AND s.revoked_at_ms = 0 AND NOT `+nonHumanSessionOpen+`
		ORDER BY n.sid LIMIT $3 FOR NO KEY UPDATE OF n SKIP LOCKED`, projectID, atMs, limit)
}

// DeleteEnded deletes what is kept of sessions that are over at atMs, with their rows in sessions, at most limit, and
// says how many. It is one statement, so neither row is left without the other. One whose row in sessions is gone
// already goes too, and one that another sweep is deleting is left to it.
func (n *NonHumanSessions) DeleteEnded(ctx context.Context, projectID string, atMs int64, limit int) (int, error) {
	gone, err := one[int](ctx, n.db, `
		WITH doomed AS MATERIALIZED (
			SELECT n.sid FROM non_human_identity_sessions n
			LEFT JOIN sessions s ON s.project_id = n.project_id AND s.sid = n.sid
			WHERE n.project_id = $1 AND (s.sid IS NULL OR s.revoked_at_ms BETWEEN 1 AND $2 OR NOT `+nonHumanSessionOpen+`)
			ORDER BY n.sid LIMIT $3 FOR UPDATE OF n SKIP LOCKED
		), gone AS (
			DELETE FROM non_human_identity_sessions n USING doomed
			WHERE n.project_id = $1 AND n.sid = doomed.sid RETURNING n.sid
		), closed AS (
			DELETE FROM sessions s USING gone WHERE s.project_id = $1 AND s.sid = gone.sid
		)
		SELECT count(*) FROM gone`, projectID, atMs, limit)
	if err != nil {
		return 0, err
	}
	return *gone, nil
}
