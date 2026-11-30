package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/elloloop/identity/internal/service"
)

const nonHumanIdentityKeyColumns = `k.id,k.identity_id,k.name,k.algorithm,k.public_key,k.created_by,k.created_at_ms,k.expires_at_ms,k.last_used_at_ms,k.revoked_at_ms,k.revocation_reason`

const (
	// nonHumanIdentityClock is the database's clock in milliseconds, the only
	// clock this store reads: no method takes the caller's time.
	// nonHumanIdentityClockRow is it as a one-row table named clock, read
	// once for a statement.
	nonHumanIdentityClock    = `(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT`
	nonHumanIdentityClockRow = `(SELECT ` + nonHumanIdentityClock + ` AS now_ms) clock`
	// nonHumanIdentityKeyStops is when the non_human_identity_keys row
	// aliased k stops working (service.NonHumanIdentityKey.StopsAtMs). The
	// stops index is on it.
	nonHumanIdentityKeyStops = `(CASE WHEN k.revoked_at_ms <> 0 THEN k.revoked_at_ms ELSE k.expires_at_ms END)`
	// nonHumanIdentityActive holds for the users row aliased u when it is an
	// active non-human identity.
	nonHumanIdentityActive = `u.kind = '` + service.UserKindAgent + `' AND lower(u.status) IN ('', '` + service.StatusActive + `')`
	// nonHumanIdentityAccountLock is the advisory lock that serialises what
	// counts an identity's keys: adding one and rotating.
	nonHumanIdentityAccountLock = "non_human_identity_keys"
)

func scanNonHumanIdentityKeyAsOf(row pgx.Row) (*service.NonHumanIdentityKey, error) {
	var key service.NonHumanIdentityKey
	var nowMs int64
	if err := row.Scan(&key.ID, &key.IdentityID, &key.Name, &key.Algorithm, &key.PublicKey, &key.CreatedBy, &key.CreatedAtMs, &key.ExpiresAtMs, &key.LastUsedAtMs, &key.RevokedAtMs, &key.RevocationReason, &nowMs); err != nil {
		return nil, err
	}
	return key.AsOf(nowMs), nil
}

func (r *pgRepository) nonHumanIdentityKey(ctx context.Context, q pgxQuerier, id string) (*service.NonHumanIdentityKey, error) {
	key, err := scanNonHumanIdentityKeyAsOf(q.QueryRow(ctx, `SELECT `+nonHumanIdentityKeyColumns+`,clock.now_ms FROM non_human_identity_keys k, `+nonHumanIdentityClockRow+` WHERE k.project_id=$1 AND k.id=$2`, r.projectID, id))
	if noRows(err) {
		return nil, nil
	}
	return key, err
}

// pgxQuerier is what a pool and a transaction both read through.
type pgxQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// insertNonHumanIdentityKey stores key, created at nowMs and expiring
// lifetime later, in tx, which holds the identity's lock. It refuses with
// ErrNonHumanIdentityKeyLimit when the identity already has the keys it may
// have at nowMs.
func (r *pgRepository) insertNonHumanIdentityKey(ctx context.Context, tx pgx.Tx, key *service.NonHumanIdentityKey, lifetime time.Duration, nowMs int64) (*service.NonHumanIdentityKey, error) {
	var working int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM non_human_identity_keys k WHERE k.project_id=$1 AND k.identity_id=$2 AND $3<`+nonHumanIdentityKeyStops, r.projectID, key.IdentityID, nowMs).Scan(&working); err != nil {
		return nil, err
	}
	if working >= service.MaxActiveNonHumanIdentityKeys {
		return nil, service.ErrNonHumanIdentityKeyLimit
	}
	stored := *key
	stored.CreatedAtMs, stored.ExpiresAtMs = nowMs, nowMs+lifetime.Milliseconds()
	stored.LastUsedAtMs, stored.RevokedAtMs, stored.RevocationReason = 0, 0, ""
	if _, err := tx.Exec(ctx, `INSERT INTO non_human_identity_keys(project_id,id,identity_id,name,algorithm,public_key,created_by,created_at_ms,expires_at_ms) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		r.projectID, stored.ID, stored.IdentityID, stored.Name, stored.Algorithm, stored.PublicKey, stored.CreatedBy, stored.CreatedAtMs, stored.ExpiresAtMs); err != nil {
		return nil, err
	}
	return &stored, nil
}

func (r *pgRepository) AddNonHumanIdentityKey(ctx context.Context, key *service.NonHumanIdentityKey, lifetime time.Duration) (*service.NonHumanIdentityKey, error) {
	const op = "AddNonHumanIdentityKey"
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = lockXact(ctx, tx, op, advisoryKey(nonHumanIdentityAccountLock, r.projectID, key.IdentityID)); err != nil {
		return nil, err
	}
	var nowMs int64
	if err = tx.QueryRow(ctx, `SELECT `+nonHumanIdentityClock).Scan(&nowMs); err != nil {
		return nil, wrapPgErr(op, err)
	}
	stored, err := r.insertNonHumanIdentityKey(ctx, tx, key, lifetime, nowMs)
	if errors.Is(err, service.ErrNonHumanIdentityKeyLimit) {
		return nil, err
	}
	if err != nil {
		return nil, wrapPgErr(op, err)
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, wrapPgErr(op, err)
	}
	return stored, nil
}

func (r *pgRepository) GetNonHumanIdentityKey(ctx context.Context, keyID string) (*service.NonHumanIdentityKey, error) {
	key, err := r.nonHumanIdentityKey(ctx, r.pool, keyID)
	return key, wrapPgErr("GetNonHumanIdentityKey", err)
}

func (r *pgRepository) ListNonHumanIdentityKeys(ctx context.Context, identityID string) ([]*service.NonHumanIdentityKey, error) {
	const op = "ListNonHumanIdentityKeys"
	rows, err := r.pool.Query(ctx, `SELECT `+nonHumanIdentityKeyColumns+`,clock.now_ms FROM non_human_identity_keys k, `+nonHumanIdentityClockRow+` WHERE k.project_id=$1 AND k.identity_id=$2 ORDER BY k.created_at_ms DESC,k.id DESC`, r.projectID, identityID)
	if err != nil {
		return nil, wrapPgErr(op, err)
	}
	defer rows.Close()
	keys := make([]*service.NonHumanIdentityKey, 0)
	for rows.Next() {
		key, err := scanNonHumanIdentityKeyAsOf(rows)
		if err != nil {
			return nil, wrapPgErr(op, err)
		}
		keys = append(keys, key)
	}
	return keys, wrapPgErr(op, rows.Err())
}

func (r *pgRepository) RevokeNonHumanIdentityKey(ctx context.Context, identityID, keyID, reason string) (service.NonHumanIdentityKeyRevocation, error) {
	const op = "RevokeNonHumanIdentityKey"
	var out service.NonHumanIdentityKeyRevocation
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, `UPDATE non_human_identity_keys k SET revoked_at_ms=clock.now_ms,revocation_reason=$4 FROM `+nonHumanIdentityClockRow+` WHERE k.project_id=$1 AND k.identity_id=$2 AND k.id=$3 AND clock.now_ms<`+nonHumanIdentityKeyStops, r.projectID, identityID, keyID, reason)
	if err != nil {
		return out, wrapPgErr(op, err)
	}
	out.Changed = tag.RowsAffected() == 1
	if out.Key, err = r.nonHumanIdentityKey(ctx, tx, keyID); err != nil {
		return out, wrapPgErr(op, err)
	}
	if out.Key == nil || out.Key.IdentityID != identityID {
		return service.NonHumanIdentityKeyRevocation{}, service.ErrNotFound
	}
	if out.Changed {
		if out.EndedSessions, err = r.revokeNonHumanIdentitySessions(ctx, tx, `n.key_id=$2`, keyID); err != nil {
			return out, wrapPgErr(op, err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return out, wrapPgErr(op, err)
	}
	return out, nil
}

// revokeNonHumanIdentitySessions revokes, at the database's clock, the
// sessions of this project that are not revoked yet and that which holds for,
// as a condition on the non_human_identity_sessions row aliased n with args
// following the project as $1. It takes the session rows in sid order and
// returns the sids.
func (r *pgRepository) revokeNonHumanIdentitySessions(ctx context.Context, tx pgx.Tx, which string, args ...any) ([]string, error) {
	rows, err := tx.Query(ctx, `UPDATE sessions x SET revoked_at_ms=GREATEST(1,`+nonHumanIdentityClock+`) WHERE x.project_id=$1 AND x.revoked_at_ms=0 AND x.sid IN (
 SELECT s.sid FROM sessions s JOIN non_human_identity_sessions n ON n.project_id=s.project_id AND n.sid=s.sid
  WHERE s.project_id=$1 AND s.revoked_at_ms=0 AND `+which+` ORDER BY s.sid FOR UPDATE OF s) RETURNING x.sid`, append([]any{r.projectID}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	sids := make([]string, 0)
	for rows.Next() {
		var sid string
		if err = rows.Scan(&sid); err != nil {
			return nil, err
		}
		sids = append(sids, sid)
	}
	return sids, rows.Err()
}

// The one statement that accepts a use of an assertion: it inserts the
// one-time id only while the key is the identity's and works, the account is
// an active non-human identity and now is within the assertion's window, on
// one reading of the clock; the primary key refuses an id used before. It
// returns that reading.
const useNonHumanIdentityAssertionSQL = `WITH clock AS MATERIALIZED (SELECT ` + nonHumanIdentityClock + ` AS now_ms),
 used AS (INSERT INTO non_human_identity_assertions(project_id,identity_id,jti,expires_at_ms)
  SELECT k.project_id,k.identity_id,$4::TEXT,$6::BIGINT FROM non_human_identity_keys k
   JOIN users u ON u.id=k.identity_id AND u.project_id=k.project_id, clock
   WHERE k.project_id=$1 AND k.id=$2 AND k.identity_id=$3 AND clock.now_ms<` + nonHumanIdentityKeyStops + ` AND ` + nonHumanIdentityActive + `
     AND $5::BIGINT-$7::BIGINT<=clock.now_ms AND clock.now_ms<$6::BIGINT
  ON CONFLICT (project_id,identity_id,jti) DO NOTHING
  RETURNING 1)
 SELECT clock.now_ms FROM clock, used`

// useNonHumanIdentityAssertion records use in tx and returns the clock
// reading it was accepted at, or the refusal.
func (r *pgRepository) useNonHumanIdentityAssertion(ctx context.Context, tx pgx.Tx, use service.NonHumanIdentityAssertionUse) (int64, service.NonHumanIdentityRefusal, error) {
	var nowMs int64
	err := tx.QueryRow(ctx, useNonHumanIdentityAssertionSQL, r.projectID, use.KeyID, use.IdentityID, use.JWTID, use.NotBeforeMs, use.ExpiresAtMs, service.NonHumanIdentityAssertionLead.Milliseconds()).Scan(&nowMs)
	if err == nil {
		return nowMs, service.NonHumanIdentityAccepted, nil
	}
	if !noRows(err) {
		return 0, "", err
	}
	refusal, err := r.nonHumanIdentityAssertionRefusal(ctx, tx, use)
	return 0, refusal, err
}

// nonHumanIdentityAssertionRefusal reads why use was not accepted, after the
// statement that decided: the first cause that holds now, and replayed when
// none of the others does.
func (r *pgRepository) nonHumanIdentityAssertionRefusal(ctx context.Context, q pgxQuerier, use service.NonHumanIdentityAssertionUse) (service.NonHumanIdentityRefusal, error) {
	var stopped, active, outside bool
	err := q.QueryRow(ctx, `SELECT clock.now_ms>=`+nonHumanIdentityKeyStops+`,
  EXISTS (SELECT 1 FROM users u WHERE u.id=k.identity_id AND u.project_id=k.project_id AND `+nonHumanIdentityActive+`),
  NOT ($4::BIGINT-$6::BIGINT<=clock.now_ms AND clock.now_ms<$5::BIGINT)
 FROM non_human_identity_keys k, `+nonHumanIdentityClockRow+` WHERE k.project_id=$1 AND k.id=$2 AND k.identity_id=$3`,
		r.projectID, use.KeyID, use.IdentityID, use.NotBeforeMs, use.ExpiresAtMs, service.NonHumanIdentityAssertionLead.Milliseconds()).Scan(&stopped, &active, &outside)
	switch {
	case noRows(err):
		return service.NonHumanIdentityRefusedKeyUnknown, nil
	case err != nil:
		return "", err
	case stopped:
		return service.NonHumanIdentityRefusedKeyStopped, nil
	case !active:
		return service.NonHumanIdentityRefusedIdentityInactive, nil
	case outside:
		return service.NonHumanIdentityRefusedOutsideWindow, nil
	}
	return service.NonHumanIdentityRefusedReplayed, nil
}

// touchNonHumanIdentity records an accepted use at nowMs: the key's last use
// and the identity's last activity.
func (r *pgRepository) touchNonHumanIdentity(ctx context.Context, tx pgx.Tx, use service.NonHumanIdentityAssertionUse, nowMs int64) error {
	if _, err := tx.Exec(ctx, `UPDATE non_human_identity_keys SET last_used_at_ms=$3 WHERE project_id=$1 AND id=$2 AND last_used_at_ms<$3`, r.projectID, use.KeyID, nowMs); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO non_human_identity_states(project_id,identity_id,last_active_at_ms) VALUES($1,$2,$3)
 ON CONFLICT (project_id,identity_id) DO UPDATE SET last_active_at_ms=GREATEST(non_human_identity_states.last_active_at_ms,EXCLUDED.last_active_at_ms)`, r.projectID, use.IdentityID, nowMs)
	return err
}

func (r *pgRepository) UseNonHumanIdentityAssertion(ctx context.Context, use service.NonHumanIdentityAssertionUse) (service.NonHumanIdentityRefusal, error) {
	const op = "UseNonHumanIdentityAssertion"
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	nowMs, refusal, err := r.useNonHumanIdentityAssertion(ctx, tx, use)
	if err != nil {
		return "", wrapPgErr(op, err)
	}
	if refusal != service.NonHumanIdentityAccepted {
		return refusal, nil
	}
	if err = r.touchNonHumanIdentity(ctx, tx, use, nowMs); err != nil {
		return "", wrapPgErr(op, err)
	}
	return service.NonHumanIdentityAccepted, wrapPgErr(op, tx.Commit(ctx))
}

// RotateNonHumanIdentityKey holds the identity's lock from its first read to
// its commit, so two rotations, or a rotation and an add, never both pass the
// count of working keys or the interval since the last rotation.
func (r *pgRepository) RotateNonHumanIdentityKey(ctx context.Context, rotation service.NonHumanIdentityKeyRotation) (*service.NonHumanIdentityKeyRotated, service.NonHumanIdentityRefusal, error) {
	const op = "RotateNonHumanIdentityKey"
	use := rotation.Use
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = lockXact(ctx, tx, op, advisoryKey(nonHumanIdentityAccountLock, r.projectID, use.IdentityID)); err != nil {
		return nil, "", err
	}
	nowMs, refusal, err := r.useNonHumanIdentityAssertion(ctx, tx, use)
	if err != nil {
		return nil, "", wrapPgErr(op, err)
	}
	if refusal != service.NonHumanIdentityAccepted {
		return nil, refusal, nil
	}
	var lastRotatedAtMs int64
	err = tx.QueryRow(ctx, `SELECT last_rotated_at_ms FROM non_human_identity_states WHERE project_id=$1 AND identity_id=$2`, r.projectID, use.IdentityID).Scan(&lastRotatedAtMs)
	if err != nil && !noRows(err) {
		return nil, "", wrapPgErr(op, err)
	}
	if lastRotatedAtMs != 0 && nowMs-lastRotatedAtMs < service.NonHumanIdentityRotationInterval.Milliseconds() {
		return nil, service.NonHumanIdentityRefusedRotatedRecently, nil
	}
	var held bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM non_human_identity_keys WHERE project_id=$1 AND public_key=$2)`, r.projectID, rotation.Next.PublicKey).Scan(&held); err != nil {
		return nil, "", wrapPgErr(op, err)
	}
	next, err := r.insertNonHumanIdentityKey(ctx, tx, rotation.Next, rotation.Lifetime, nowMs)
	switch {
	case errors.Is(err, service.ErrNonHumanIdentityKeyLimit):
		return nil, service.NonHumanIdentityRefusedKeyLimit, nil
	case held:
		return nil, service.NonHumanIdentityRefusedKeyExists, nil
	case err != nil:
		return nil, "", wrapPgErr(op, err)
	}
	if _, err = tx.Exec(ctx, `UPDATE non_human_identity_keys SET expires_at_ms=LEAST(expires_at_ms,$3) WHERE project_id=$1 AND id=$2`, r.projectID, use.KeyID, nowMs+rotation.Overlap.Milliseconds()); err != nil {
		return nil, "", wrapPgErr(op, err)
	}
	if err = r.touchNonHumanIdentity(ctx, tx, use, nowMs); err != nil {
		return nil, "", wrapPgErr(op, err)
	}
	if _, err = tx.Exec(ctx, `UPDATE non_human_identity_states SET last_rotated_at_ms=$3 WHERE project_id=$1 AND identity_id=$2`, r.projectID, use.IdentityID, nowMs); err != nil {
		return nil, "", wrapPgErr(op, err)
	}
	previous, err := r.nonHumanIdentityKey(ctx, tx, use.KeyID)
	if err != nil {
		return nil, "", wrapPgErr(op, err)
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, "", wrapPgErr(op, err)
	}
	return &service.NonHumanIdentityKeyRotated{Next: next, Previous: previous}, service.NonHumanIdentityAccepted, nil
}

const nonHumanIdentitySessionColumns = `n.sid,n.identity_id,n.key_id,n.tenant_id,n.ip_address,n.user_agent,n.created_at_ms,n.renewed_at_ms`

func scanNonHumanIdentitySession(row pgx.Row) (*service.NonHumanIdentitySession, int64, error) {
	var session service.NonHumanIdentitySession
	var nowMs int64
	err := row.Scan(&session.SID, &session.IdentityID, &session.KeyID, &session.TenantID, &session.IPAddress, &session.UserAgent, &session.CreatedAtMs, &session.RenewedAtMs, &nowMs)
	return &session, nowMs, err
}

func (r *pgRepository) CreateNonHumanIdentitySession(ctx context.Context, session *service.NonHumanIdentitySession, limits service.NonHumanIdentitySessionLimits) (*service.NonHumanIdentitySession, error) {
	const op = "CreateNonHumanIdentitySession"
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	stored := *session
	if err = tx.QueryRow(ctx, `INSERT INTO non_human_identity_sessions(project_id,sid,identity_id,key_id,tenant_id,ip_address,user_agent,created_at_ms,renewed_at_ms)
 SELECT $1::TEXT,$2::TEXT,$3::TEXT,$4::TEXT,$5::TEXT,$6::TEXT,$7::TEXT,clock.now_ms,clock.now_ms FROM `+nonHumanIdentityClockRow+` RETURNING created_at_ms`,
		r.projectID, session.SID, session.IdentityID, session.KeyID, session.TenantID, session.IPAddress, session.UserAgent).Scan(&stored.CreatedAtMs); err != nil {
		return nil, wrapPgErr(op, err)
	}
	stored.RenewedAtMs = stored.CreatedAtMs
	if _, err = tx.Exec(ctx, `INSERT INTO sessions(id,project_id,sid,user_id,created_at_ms,revoked_at_ms,second_factor) VALUES($1,$2,$3,$4,$5,0,FALSE)`, newID(), r.projectID, stored.SID, stored.IdentityID, stored.CreatedAtMs); err != nil {
		return nil, wrapPgErr(op, err)
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, wrapPgErr(op, err)
	}
	stored.Within(limits, stored.CreatedAtMs)
	return &stored, nil
}

// RenewNonHumanIdentitySession locks the session's two rows, judges it by the
// limits on the clock it then reads, and renews it at that reading.
func (r *pgRepository) RenewNonHumanIdentitySession(ctx context.Context, identityID, sid string, limits service.NonHumanIdentitySessionLimits) (*service.NonHumanIdentitySession, error) {
	const op = "RenewNonHumanIdentitySession"
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	session, nowMs, err := scanNonHumanIdentitySession(tx.QueryRow(ctx, `SELECT `+nonHumanIdentitySessionColumns+`,`+nonHumanIdentityClock+` FROM non_human_identity_sessions n
 JOIN sessions s ON s.project_id=n.project_id AND s.sid=n.sid
 WHERE n.project_id=$1 AND n.sid=$2 AND n.identity_id=$3 AND s.revoked_at_ms=0 FOR UPDATE OF n,s`, r.projectID, sid, identityID))
	if noRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, wrapPgErr(op, err)
	}
	if !session.Within(limits, nowMs) {
		return nil, nil
	}
	if _, err = tx.Exec(ctx, `UPDATE non_human_identity_sessions SET renewed_at_ms=$3 WHERE project_id=$1 AND sid=$2`, r.projectID, sid, nowMs); err != nil {
		return nil, wrapPgErr(op, err)
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, wrapPgErr(op, err)
	}
	session.RenewedAtMs = nowMs
	session.Within(limits, nowMs)
	return session, nil
}

func (r *pgRepository) ListNonHumanIdentitySessions(ctx context.Context, identityID string, limits service.NonHumanIdentitySessionLimits) ([]*service.NonHumanIdentitySession, error) {
	const op = "ListNonHumanIdentitySessions"
	rows, err := r.pool.Query(ctx, `SELECT `+nonHumanIdentitySessionColumns+`,clock.now_ms FROM non_human_identity_sessions n
 JOIN sessions s ON s.project_id=n.project_id AND s.sid=n.sid, `+nonHumanIdentityClockRow+`
 WHERE n.project_id=$1 AND n.identity_id=$2 AND s.revoked_at_ms=0 ORDER BY n.created_at_ms DESC,n.sid DESC`, r.projectID, identityID)
	if err != nil {
		return nil, wrapPgErr(op, err)
	}
	defer rows.Close()
	sessions := make([]*service.NonHumanIdentitySession, 0)
	for rows.Next() {
		session, nowMs, err := scanNonHumanIdentitySession(rows)
		if err != nil {
			return nil, wrapPgErr(op, err)
		}
		if session.Within(limits, nowMs) {
			sessions = append(sessions, session)
		}
	}
	return sessions, wrapPgErr(op, rows.Err())
}

func (r *pgRepository) RevokeNonHumanIdentitySessions(ctx context.Context, identityID, sid string) ([]string, error) {
	const op = "RevokeNonHumanIdentitySessions"
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	which, args := `n.identity_id=$2`, []any{identityID}
	if sid != "" {
		which, args = `n.identity_id=$2 AND n.sid=$3`, []any{identityID, sid}
	}
	sids, err := r.revokeNonHumanIdentitySessions(ctx, tx, which, args...)
	if err != nil {
		return nil, wrapPgErr(op, err)
	}
	return sids, wrapPgErr(op, tx.Commit(ctx))
}

func (r *pgRepository) GetNonHumanIdentityStates(ctx context.Context, identityIDs []string) (map[string]*service.NonHumanIdentityState, error) {
	const op = "GetNonHumanIdentityStates"
	states := make(map[string]*service.NonHumanIdentityState, len(identityIDs))
	for _, id := range identityIDs {
		states[id] = &service.NonHumanIdentityState{IdentityID: id}
	}
	if len(identityIDs) == 0 {
		return states, nil
	}
	rows, err := r.pool.Query(ctx, `SELECT identity_id,allowed_networks,unowned_since_ms,last_active_at_ms,last_rotated_at_ms FROM non_human_identity_states WHERE project_id=$1 AND identity_id=ANY($2)`, r.projectID, identityIDs)
	if err != nil {
		return nil, wrapPgErr(op, err)
	}
	defer rows.Close()
	for rows.Next() {
		var state service.NonHumanIdentityState
		var networks []byte
		if err = rows.Scan(&state.IdentityID, &networks, &state.UnownedSinceMs, &state.LastActiveAtMs, &state.LastRotatedAtMs); err != nil {
			return nil, wrapPgErr(op, err)
		}
		if err = json.Unmarshal(networks, &state.AllowedNetworks); err != nil {
			return nil, err
		}
		states[state.IdentityID] = &state
	}
	return states, wrapPgErr(op, rows.Err())
}

func (r *pgRepository) SetNonHumanIdentityAllowedNetworks(ctx context.Context, identityID string, networks []string) error {
	if networks == nil {
		networks = []string{}
	}
	encoded, err := json.Marshal(networks)
	if err != nil {
		return err
	}
	_, err = r.pool.Exec(ctx, `INSERT INTO non_human_identity_states(project_id,identity_id,allowed_networks) VALUES($1,$2,$3::JSONB)
 ON CONFLICT (project_id,identity_id) DO UPDATE SET allowed_networks=EXCLUDED.allowed_networks`, r.projectID, identityID, string(encoded))
	return wrapPgErr("SetNonHumanIdentityAllowedNetworks", err)
}

// suspendNonHumanIdentities deactivates, at the database's clock, the active
// non-human identities of this project that which holds for, as a condition
// on the users row aliased u with args following the project as $1, and
// revokes their sessions. It takes the accounts in id order and returns
// their ids. A sweep bounds the batch, and skips an account another
// transaction holds rather than wait for it.
func (r *pgRepository) suspendNonHumanIdentities(ctx context.Context, tx pgx.Tx, which string, sweepLimit int, args ...any) ([]string, error) {
	lock := ` FOR UPDATE OF u`
	if sweepLimit > 0 {
		lock = fmt.Sprintf(` LIMIT %d FOR UPDATE OF u SKIP LOCKED`, sweepLimit)
	}
	rows, err := tx.Query(ctx, `UPDATE users x SET status='`+service.StatusDeactivated+`',updated_at_ms=`+nonHumanIdentityClock+` WHERE x.project_id=$1 AND x.id IN (
 SELECT u.id FROM users u WHERE u.project_id=$1 AND `+nonHumanIdentityActive+` AND `+which+` ORDER BY u.id`+lock+`) RETURNING x.id`, append([]any{r.projectID}, args...)...)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0)
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err = rows.Err(); err != nil || len(ids) == 0 {
		return ids, err
	}
	_, err = tx.Exec(ctx, `UPDATE sessions SET revoked_at_ms=GREATEST(1,`+nonHumanIdentityClock+`) WHERE project_id=$1 AND revoked_at_ms=0 AND user_id=ANY($2)`, r.projectID, ids)
	return ids, err
}

func (r *pgRepository) SuspendNonHumanIdentities(ctx context.Context, ownerUserID string) ([]string, error) {
	const op = "SuspendNonHumanIdentities"
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	which, args := `TRUE`, []any{}
	if ownerUserID != "" {
		which, args = `u.owner_user_id=$2`, []any{ownerUserID}
	}
	ids, err := r.suspendNonHumanIdentities(ctx, tx, which, 0, args...)
	if err != nil {
		return nil, wrapPgErr(op, err)
	}
	return ids, wrapPgErr(op, tx.Commit(ctx))
}

// SweepNonHumanIdentities takes every batch FOR UPDATE SKIP LOCKED: a row a
// sign-in, a revocation or an account change holds is left for the next
// sweep, so the sweep never waits on one and can be in no deadlock.
func (r *pgRepository) SweepNonHumanIdentities(ctx context.Context, policy service.NonHumanIdentitySweepPolicy, limit int) (service.NonHumanIdentitySweep, error) {
	const op = "SweepNonHumanIdentities"
	var out service.NonHumanIdentitySweep
	if limit < 1 || limit > service.MaxNonHumanIdentitySweepLimit {
		return out, service.ErrInvalidArgument
	}
	// A session is beyond its limits once the clock passes either of them
	// (service.NonHumanIdentitySession.Within).
	sessionArgs := []any{r.projectID, limit}
	beyond := `FALSE`
	if policy.Sessions.Idle > 0 {
		sessionArgs = append(sessionArgs, policy.Sessions.Idle.Milliseconds())
		beyond += fmt.Sprintf(` OR n.renewed_at_ms+$%d::BIGINT<=`, len(sessionArgs)) + nonHumanIdentityClock
	}
	if policy.Sessions.Absolute > 0 {
		sessionArgs = append(sessionArgs, policy.Sessions.Absolute.Milliseconds())
		beyond += fmt.Sprintf(` OR n.created_at_ms+$%d::BIGINT<=`, len(sessionArgs)) + nonHumanIdentityClock
	}
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM non_human_identity_assertions WHERE project_id=$1 AND (identity_id,jti) IN (SELECT identity_id,jti FROM non_human_identity_assertions WHERE project_id=$1 AND expires_at_ms<=` + nonHumanIdentityClock + ` ORDER BY expires_at_ms,identity_id,jti LIMIT $2 FOR UPDATE SKIP LOCKED)`, []any{r.projectID, limit}},
		{`DELETE FROM non_human_identity_keys WHERE project_id=$1 AND id IN (SELECT k.id FROM non_human_identity_keys k WHERE k.project_id=$1 AND ` + nonHumanIdentityKeyStops + `<` + nonHumanIdentityClock + `-$3::BIGINT ORDER BY ` + nonHumanIdentityKeyStops + `,k.id LIMIT $2 FOR UPDATE SKIP LOCKED)`, []any{r.projectID, limit, service.NonHumanIdentityKeyRetention.Milliseconds()}},
		{`WITH gone AS (DELETE FROM non_human_identity_sessions WHERE project_id=$1 AND sid IN (
 SELECT n.sid FROM non_human_identity_sessions n LEFT JOIN sessions s ON s.project_id=n.project_id AND s.sid=n.sid
  WHERE n.project_id=$1 AND (s.sid IS NULL OR s.revoked_at_ms<>0 OR ` + beyond + `) ORDER BY n.sid LIMIT $2 FOR UPDATE OF n SKIP LOCKED) RETURNING sid)
 DELETE FROM sessions WHERE project_id=$1 AND sid IN (SELECT sid FROM gone)`, sessionArgs},
	} {
		if _, err := r.pool.Exec(ctx, statement.sql, statement.args...); err != nil {
			return out, wrapPgErr(op, err)
		}
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	out.Orphaned, err = r.suspendNonHumanIdentities(ctx, tx, `EXISTS (SELECT 1 FROM non_human_identity_states t WHERE t.project_id=u.project_id AND t.identity_id=u.id AND t.unowned_since_ms<>0 AND t.unowned_since_ms+$2::BIGINT<=`+nonHumanIdentityClock+`)`, limit, policy.OrphanGrace.Milliseconds())
	if err != nil {
		return out, wrapPgErr(op, err)
	}
	if policy.Dormant > 0 {
		// Idle since the later of its last activity and the last change to
		// its account, which is its creation for one that never signed in
		// and its reactivation for one that was suspended.
		out.Dormant, err = r.suspendNonHumanIdentities(ctx, tx, `GREATEST(u.updated_at_ms,u.created_at_ms,COALESCE((SELECT t.last_active_at_ms FROM non_human_identity_states t WHERE t.project_id=u.project_id AND t.identity_id=u.id),0))+$2::BIGINT<=`+nonHumanIdentityClock, limit, policy.Dormant.Milliseconds())
		if err != nil {
			return out, wrapPgErr(op, err)
		}
	}
	return out, wrapPgErr(op, tx.Commit(ctx))
}

var _ service.NonHumanIdentityRepository = (*pgRepository)(nil)
