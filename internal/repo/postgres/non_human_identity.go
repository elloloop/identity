package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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
	nonHumanIdentityActive = `u.identity_kind = '` + service.UserKindNonHuman + `' AND lower(u.status) IN ('', '` + service.StatusActive + `')`
	// nonHumanIdentityAccountLock is the advisory lock that serialises what
	// counts an identity's keys: adding one and rotating.
	nonHumanIdentityAccountLock = "non_human_identity_keys"
	// nonHumanIdentitySessionEnded holds for the non_human_identity_sessions
	// row aliased n, joined to its sessions row s (NULL when gone), at the
	// clock row aliased clock, when the session is revoked or past either of
	// its deadlines (service.NonHumanIdentitySession.Within).
	nonHumanIdentitySessionEnded = `(s.sid IS NULL OR s.revoked_at_ms <> 0
  OR (n.expires_at_ms <> 0 AND n.expires_at_ms <= clock.now_ms)
  OR (n.idle_timeout_ms <> 0 AND n.renewed_at_ms + n.idle_timeout_ms <= clock.now_ms))`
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

// The row lock modes an identity's users row is taken in. A key enrolled or
// rotated holds the share lock until it commits, an ownership change takes the
// exclusive one before it writes, so the two are serialised on the row: the
// change revokes a key its statement can see, and a key stored after the
// change was committed is judged against the new owner. The users row comes
// before the key rows in every path that takes both (session creation, key
// revocation and the sweep included), so these locks cannot deadlock.
const (
	accountRowShared    = "FOR SHARE"
	accountRowExclusive = "FOR NO KEY UPDATE"
)

// lockAccountOwner takes the row lock mode on account userID of this project
// and returns its owner. It refuses with ErrNotFound an id that names no
// account of the project.
func (r *pgRepository) lockAccountOwner(ctx context.Context, tx pgx.Tx, userID, mode string) (string, error) {
	var owner string
	err := tx.QueryRow(ctx, `SELECT owner_user_id FROM users WHERE project_id=$1 AND id=$2 `+mode, r.projectID, userID).Scan(&owner)
	if noRows(err) {
		return "", service.ErrNotFound
	}
	return owner, err
}

// revokeOwnerChangedKeys is what every write that moves identities to another
// owner does in its own transaction, which holds their users rows, in the
// same step as the move: it revokes, at the database's clock, for
// service.NonHumanIdentityKeyOwnerChanged, the keys of the identities that
// work, retires their public keys (non_human_identity_retired_keys), and ends
// the sessions open on any key of theirs. It returns the revoked keys' ids
// ascending.
func (r *pgRepository) revokeOwnerChangedKeys(ctx context.Context, tx pgx.Tx, identityIDs []string) ([]string, error) {
	rows, err := tx.Query(ctx, `WITH revoked AS (
 UPDATE non_human_identity_keys k SET revoked_at_ms=clock.now_ms,revocation_reason=$3 FROM `+nonHumanIdentityClockRow+`
  WHERE k.project_id=$1 AND k.identity_id=ANY($2) AND clock.now_ms<`+nonHumanIdentityKeyStops+` RETURNING k.id,k.public_key,k.revoked_at_ms,k.revocation_reason
), retired AS (
 INSERT INTO non_human_identity_retired_keys(project_id,public_key,retired_at_ms,revocation_reason)
  SELECT $1,public_key,revoked_at_ms,revocation_reason FROM revoked ON CONFLICT DO NOTHING
) SELECT id FROM revoked`, r.projectID, identityIDs, service.NonHumanIdentityKeyOwnerChanged)
	if err != nil {
		return nil, err
	}
	revoked, err := collectIDs(rows)
	if err != nil {
		return nil, err
	}
	if _, err = r.revokeNonHumanIdentitySessions(ctx, tx, `n.identity_id=ANY($2)`, identityIDs); err != nil {
		return nil, err
	}
	return revoked, nil
}

// insertNonHumanIdentityKey stores key, created at nowMs and expiring
// lifetime later, in tx, which holds the identity's lock. It refuses with
// ErrNonHumanIdentityKeyLimit when the identity already has the keys it may
// have at nowMs, before the public key's uniqueness is tried, and with
// ErrAlreadyExists a public key the project retired
// (non_human_identity_retired_keys), as it does one a key of the project
// holds.
func (r *pgRepository) insertNonHumanIdentityKey(ctx context.Context, tx pgx.Tx, key *service.NonHumanIdentityKey, lifetime time.Duration, nowMs int64) (*service.NonHumanIdentityKey, error) {
	var working int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM non_human_identity_keys k WHERE k.project_id=$1 AND k.identity_id=$2 AND $3<`+nonHumanIdentityKeyStops, r.projectID, key.IdentityID, nowMs).Scan(&working); err != nil {
		return nil, err
	}
	if working >= service.MaxActiveNonHumanIdentityKeys {
		return nil, service.ErrNonHumanIdentityKeyLimit
	}
	var retired bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM non_human_identity_retired_keys WHERE project_id=$1 AND public_key=$2)`, r.projectID, key.PublicKey).Scan(&retired); err != nil {
		return nil, err
	}
	if retired {
		return nil, service.ErrAlreadyExists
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

// AddNonHumanIdentityKey stores the key only while ownerUserID still owns the
// identity: it reads the owner under a share lock on the identity's users row
// and keeps the lock to its commit (see accountRowShared).
func (r *pgRepository) AddNonHumanIdentityKey(ctx context.Context, key *service.NonHumanIdentityKey, ownerUserID string, lifetime time.Duration) (*service.NonHumanIdentityKey, error) {
	const op = "AddNonHumanIdentityKey"
	if err := key.CheckNew(lifetime); err != nil {
		return nil, err
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = lockXact(ctx, tx, op, advisoryKey(nonHumanIdentityAccountLock, r.projectID, key.IdentityID)); err != nil {
		return nil, err
	}
	owner, err := r.lockAccountOwner(ctx, tx, key.IdentityID, accountRowShared)
	if err != nil {
		return nil, wrapPgErr(op, err)
	}
	if owner != ownerUserID {
		return nil, service.ErrNonHumanIdentityOwnerChanged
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

// RevokeNonHumanIdentityKey ends the key's sessions whether or not this call
// stopped the key, so a revocation retried after a failure between the two
// writes, or a key that expired with sessions open, leaves none of them live.
func (r *pgRepository) RevokeNonHumanIdentityKey(ctx context.Context, identityID, keyID, reason string) (service.NonHumanIdentityKeyRevocation, error) {
	const op = "RevokeNonHumanIdentityKey"
	var out service.NonHumanIdentityKeyRevocation
	if reason == "" {
		return out, fmt.Errorf("%w: a revocation names its reason", service.ErrInvalidArgument)
	}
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
	// Retired whether or not this call revoked it, like the sessions below, so
	// a revocation retried after a failure between the writes leaves it so. A
	// key that only expired was never revoked, which the stored row says (the
	// key read above shows an expiry as a revocation).
	if _, err = tx.Exec(ctx, `INSERT INTO non_human_identity_retired_keys(project_id,public_key,retired_at_ms,revocation_reason)
 SELECT project_id,public_key,revoked_at_ms,revocation_reason FROM non_human_identity_keys WHERE project_id=$1 AND id=$2 AND revoked_at_ms<>0 ON CONFLICT DO NOTHING`, r.projectID, keyID); err != nil {
		return out, wrapPgErr(op, err)
	}
	if out.EndedSessions, err = r.revokeNonHumanIdentitySessions(ctx, tx, `n.identity_id=$2 AND n.key_id=$3`, identityID, keyID); err != nil {
		return out, wrapPgErr(op, err)
	}
	if err = tx.Commit(ctx); err != nil {
		return out, wrapPgErr(op, err)
	}
	return out, nil
}

// collectIDs reads the one text column of every row, ascending.
func collectIDs(rows pgx.Rows) ([]string, error) {
	defer rows.Close()
	ids := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	slices.Sort(ids)
	return ids, nil
}

// revokeNonHumanIdentitySessions revokes, at the database's clock, the
// sessions of this project that are not revoked yet and that which holds for,
// as a condition on the non_human_identity_sessions row aliased n with args
// following the project as $1. It locks the session rows in sid order and
// returns the sids ascending.
func (r *pgRepository) revokeNonHumanIdentitySessions(ctx context.Context, tx pgx.Tx, which string, args ...any) ([]string, error) {
	rows, err := tx.Query(ctx, `UPDATE sessions x SET revoked_at_ms=GREATEST(1,`+nonHumanIdentityClock+`) WHERE x.project_id=$1 AND x.revoked_at_ms=0 AND x.sid IN (
 SELECT s.sid FROM sessions s JOIN non_human_identity_sessions n ON n.project_id=s.project_id AND n.sid=s.sid
  WHERE s.project_id=$1 AND s.revoked_at_ms=0 AND `+which+` ORDER BY s.sid FOR UPDATE OF s) RETURNING x.sid`, append([]any{r.projectID}, args...)...)
	if err != nil {
		return nil, err
	}
	return collectIDs(rows)
}

// The one statement that accepts a use of an assertion: it inserts the
// one-time id only while the key is the identity's and works, the account is
// an active non-human identity of this project and now is within the
// assertion's window, on one reading of the clock; the primary key refuses an
// id used before. It returns that reading.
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
	if err := rotation.Check(); err != nil {
		return nil, "", err
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = lockXact(ctx, tx, op, advisoryKey(nonHumanIdentityAccountLock, r.projectID, use.IdentityID)); err != nil {
		return nil, "", err
	}
	// An ownership change revokes the keys it can see: the share lock keeps
	// this rotation's new key from being stored beside a change it did not
	// see (see accountRowShared). An id that names no account is left to the
	// assertion to refuse.
	if _, err = r.lockAccountOwner(ctx, tx, use.IdentityID, accountRowShared); err != nil && !errors.Is(err, service.ErrNotFound) {
		return nil, "", wrapPgErr(op, err)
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
	// The count comes first, so the key limit is the refusal when both hold.
	next, err := r.insertNonHumanIdentityKey(ctx, tx, rotation.Next, rotation.Lifetime, nowMs)
	switch {
	case errors.Is(err, service.ErrNonHumanIdentityKeyLimit):
		return nil, service.NonHumanIdentityRefusedKeyLimit, nil
	case held, errors.Is(err, service.ErrAlreadyExists):
		return nil, service.NonHumanIdentityRefusedKeyExists, nil
	case err != nil:
		return nil, "", wrapPgErr(op, err)
	}
	if !rotation.Admitted() {
		return nil, service.NonHumanIdentityRefusedRateLimited, nil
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

const nonHumanIdentitySessionColumns = `n.sid,n.identity_id,n.key_id,n.tenant_id,n.ip_address,n.user_agent,n.created_at_ms,n.renewed_at_ms,n.idle_timeout_ms,n.expires_at_ms`

func scanNonHumanIdentitySession(row pgx.Row) (*service.NonHumanIdentitySession, int64, error) {
	var session service.NonHumanIdentitySession
	var nowMs int64
	err := row.Scan(&session.SID, &session.IdentityID, &session.KeyID, &session.TenantID, &session.IPAddress, &session.UserAgent, &session.CreatedAtMs, &session.RenewedAtMs, &session.IdleTimeoutMs, &session.ExpiresAtMs, &nowMs)
	return &session, nowMs, err
}

func (r *pgRepository) CreateNonHumanIdentitySession(ctx context.Context, session *service.NonHumanIdentitySession, limits service.NonHumanIdentitySessionLimits) (*service.NonHumanIdentitySession, error) {
	const op = "CreateNonHumanIdentitySession"
	if err := session.CheckNew(limits); err != nil {
		return nil, err
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// The identity's row is read FOR SHARE before anything else the insert
	// locks (then the key, then the tenant, then the membership, in the
	// insert's trigger):
	// a kill switch or sweep that suspended it and committed first is seen,
	// and one that comes later waits for this transaction and then ends the
	// session it opened. Nothing that suspends an identity, or deletes or
	// changes a tenant or a membership, takes those rows the other way round.
	var active bool
	err = tx.QueryRow(ctx, `SELECT `+nonHumanIdentityActive+` FROM users u WHERE u.project_id=$1 AND u.id=$2 FOR SHARE`, r.projectID, session.IdentityID).Scan(&active)
	switch {
	case noRows(err):
		return nil, service.ErrNotFound
	case err != nil:
		return nil, wrapPgErr(op, err)
	case !active:
		return nil, service.ErrNonHumanIdentityNotActive
	}
	stored := *session
	stored.IdleTimeoutMs = limits.Idle.Milliseconds()
	// The key must be the identity's own and work: revoking a key ends the
	// sessions that name it. Its row is read FOR SHARE, after the identity's
	// and before the tenant's, and held to the commit: a revocation (which
	// updates the key row, then ends its sessions) that committed first is
	// seen by the second read below, and one that comes later waits for this
	// transaction and then ends the session it opened. Another identity's key
	// is a mistake of the caller's; a key the project does not hold is not
	// found.
	var keyOwner string
	err = tx.QueryRow(ctx, `SELECT identity_id FROM non_human_identity_keys WHERE project_id=$1 AND id=$2 FOR SHARE`, r.projectID, session.KeyID).Scan(&keyOwner)
	switch {
	case noRows(err):
		return nil, service.ErrNotFound
	case err != nil:
		return nil, wrapPgErr(op, err)
	case keyOwner != session.IdentityID:
		return nil, fmt.Errorf("%w: the session's key is not a key of its identity", service.ErrInvalidArgument)
	}
	// A statement of its own, so its snapshot is taken after the lock above
	// was granted and sees a revocation that committed while it waited.
	var live bool
	if err = tx.QueryRow(ctx, `SELECT clock.now_ms<`+nonHumanIdentityKeyStops+` FROM non_human_identity_keys k, `+nonHumanIdentityClockRow+` WHERE k.project_id=$1 AND k.id=$2`, r.projectID, session.KeyID).Scan(&live); err != nil {
		return nil, wrapPgErr(op, err)
	}
	if !live {
		return nil, service.ErrNonHumanIdentityKeyNotLive
	}
	err = tx.QueryRow(ctx, `INSERT INTO non_human_identity_sessions(project_id,sid,identity_id,key_id,tenant_id,ip_address,user_agent,created_at_ms,renewed_at_ms,idle_timeout_ms,expires_at_ms)
 SELECT $1::TEXT,$2::TEXT,k.identity_id,k.id,$5::TEXT,$6::TEXT,$7::TEXT,clock.now_ms,clock.now_ms,$8::BIGINT,CASE WHEN $9::BIGINT>0 THEN clock.now_ms+$9::BIGINT ELSE 0 END
  FROM non_human_identity_keys k, `+nonHumanIdentityClockRow+` WHERE k.project_id=$1 AND k.identity_id=$3 AND k.id=$4 RETURNING created_at_ms,expires_at_ms`,
		r.projectID, session.SID, session.IdentityID, session.KeyID, session.TenantID, session.IPAddress, session.UserAgent, stored.IdleTimeoutMs, limits.Absolute.Milliseconds()).Scan(&stored.CreatedAtMs, &stored.ExpiresAtMs)
	if noRows(err) {
		// The key was deleted since it was read.
		return nil, service.ErrNotFound
	}
	if isPgError(err, pgErrCodeTenantRefused) {
		return nil, service.ErrNonHumanIdentityTenantRefused
	}
	if session.TenantID != "" && (isPgError(err, pgErrCodeDeadlockDetected) || isPgError(err, pgErrCodeSerializationFailure)) {
		// The tenant or the membership was being changed as the session
		// opened; Postgres broke the wait on this side.
		return nil, service.ErrNonHumanIdentityTenantChanging
	}
	if err != nil {
		return nil, wrapPgErr(op, err)
	}
	stored.RenewedAtMs = stored.CreatedAtMs
	if _, err = tx.Exec(ctx, `INSERT INTO sessions(id,project_id,sid,user_id,created_at_ms,revoked_at_ms,second_factor) VALUES($1,$2,$3,$4,$5,0,FALSE)`, newID(), r.projectID, stored.SID, stored.IdentityID, stored.CreatedAtMs); err != nil {
		return nil, wrapPgErr(op, err)
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, wrapPgErr(op, err)
	}
	stored.Within(stored.CreatedAtMs)
	return &stored, nil
}

// RenewNonHumanIdentitySession locks the session's two rows, judges it by its
// stored deadlines on the clock it then reads, and renews it at that reading.
func (r *pgRepository) RenewNonHumanIdentitySession(ctx context.Context, identityID, sid string) (*service.NonHumanIdentitySession, error) {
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
	if !session.Within(nowMs) {
		return nil, nil
	}
	if _, err = tx.Exec(ctx, `UPDATE non_human_identity_sessions SET renewed_at_ms=$3 WHERE project_id=$1 AND sid=$2`, r.projectID, sid, nowMs); err != nil {
		return nil, wrapPgErr(op, err)
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, wrapPgErr(op, err)
	}
	session.RenewedAtMs = nowMs
	session.Within(nowMs)
	return session, nil
}

func (r *pgRepository) ListNonHumanIdentitySessions(ctx context.Context, identityID string) ([]*service.NonHumanIdentitySession, error) {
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
		if session.Within(nowMs) {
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
	rows, err := r.pool.Query(ctx, `SELECT identity_id,allowed_networks,unowned_since_ms,last_active_at_ms,last_rotated_at_ms,suspended_authority FROM non_human_identity_states WHERE project_id=$1 AND identity_id=ANY($2)`, r.projectID, identityIDs)
	if err != nil {
		return nil, wrapPgErr(op, err)
	}
	defer rows.Close()
	for rows.Next() {
		var state service.NonHumanIdentityState
		var networks []byte
		if err = rows.Scan(&state.IdentityID, &networks, &state.UnownedSinceMs, &state.LastActiveAtMs, &state.LastRotatedAtMs, &state.SuspendedBy); err != nil {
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
	const op = "SetNonHumanIdentityAllowedNetworks"
	if networks == nil {
		networks = []string{}
	}
	encoded, err := json.Marshal(networks)
	if err != nil {
		return err
	}
	tag, err := r.pool.Exec(ctx, `INSERT INTO non_human_identity_states(project_id,identity_id,allowed_networks)
 SELECT u.project_id,u.id,$3::JSONB FROM users u WHERE u.project_id=$1 AND u.id=$2
 ON CONFLICT (project_id,identity_id) DO UPDATE SET allowed_networks=EXCLUDED.allowed_networks`, r.projectID, identityID, string(encoded))
	if err != nil {
		return wrapPgErr(op, err)
	}
	if tag.RowsAffected() == 0 {
		return service.ErrNotFound
	}
	return nil
}

// suspension is a set of non-human identities to suspend with authority by:
// the active ones for which the condition which holds, on the users row
// aliased u, its states row aliased t (NULL when there is none) and the clock
// row aliased clock, with args following the project as $1; and, when raise
// is set, those already suspended by a lower authority than by, which keep
// their status and take by. orphaned is an expression on the same rows that
// reports an identity as orphaned rather than dormant. A sweep bounds the
// batch, and skips an account another transaction holds rather than wait for
// it; the kill switch takes every one, waiting in id order.
type suspension struct {
	which      string
	orphaned   string
	sweepLimit int
	args       []any
	by         service.NonHumanIdentityAuthority
	raise      bool
}

// suspensionSQL is the statement that suspends the identities s selects, with
// suspensionArgs. The project's non-human identities are found through
// users_project_non_human_idx (project_id, id) WHERE identity_kind = 'non_human', in
// the order of the lock, so a sweep reads the identities and not every
// account of the project. A raise also selects identities already deactivated
// by a lower authority, keeping the time they were deactivated; one deactivated
// with no authority recorded (by an account change, or under v5, which kept no
// authority) is below every authority, so a kill switch takes it too.
func suspensionSQL(s suspension) string {
	lock := ` FOR UPDATE OF u`
	if s.sweepLimit > 0 {
		lock = fmt.Sprintf(` LIMIT %d FOR UPDATE OF u SKIP LOCKED`, s.sweepLimit)
	}
	selected := nonHumanIdentityActive
	if s.raise {
		selected = fmt.Sprintf(`(%s OR (u.identity_kind='%s' AND lower(u.status)='%s' AND COALESCE(t.suspended_authority,0)<$%d))`,
			nonHumanIdentityActive, service.UserKindNonHuman, service.StatusDeactivated, len(s.args)+2)
	}
	return `WITH clock AS MATERIALIZED (SELECT ` + nonHumanIdentityClock + ` AS now_ms),
 chosen AS (SELECT u.id, (` + s.orphaned + `) AS orphaned FROM users u
   LEFT JOIN non_human_identity_states t ON t.project_id=u.project_id AND t.identity_id=u.id, clock
  WHERE u.project_id=$1 AND ` + selected + ` AND (` + s.which + `) ORDER BY u.id` + lock + `)
 UPDATE users x SET status='` + service.StatusDeactivated + `',updated_at_ms=clock.now_ms,
  deactivated_at_ms=CASE WHEN lower(x.status)='` + service.StatusDeactivated + `' THEN x.deactivated_at_ms ELSE clock.now_ms END
  FROM chosen, clock WHERE x.project_id=$1 AND x.id=chosen.id RETURNING x.id, chosen.orphaned`
}

// suspensionArgs is the arguments of suspensionSQL(s) in projectID: the
// project, s's own, and for a raise the authority it raises to.
func suspensionArgs(projectID string, s suspension) []any {
	args := append([]any{projectID}, s.args...)
	if s.raise {
		args = append(args, int(s.by))
	}
	return args
}

// suspendNonHumanIdentities suspends, at one reading of the database's
// clock, the identities s selects: their status, updated_at and
// deactivated_at, the authority they were suspended with, and every session
// of theirs not revoked yet. It returns the ids it changed and, of them,
// those it found orphaned, each ascending.
func (r *pgRepository) suspendNonHumanIdentities(ctx context.Context, tx pgx.Tx, s suspension) (ids, orphaned []string, err error) {
	rows, err := tx.Query(ctx, suspensionSQL(s), suspensionArgs(r.projectID, s)...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	ids, orphaned = make([]string, 0), make([]string, 0)
	for rows.Next() {
		var id string
		var isOrphan bool
		if err = rows.Scan(&id, &isOrphan); err != nil {
			return nil, nil, err
		}
		ids = append(ids, id)
		if isOrphan {
			orphaned = append(orphaned, id)
		}
	}
	if err = rows.Err(); err != nil {
		return nil, nil, err
	}
	rows.Close()
	slices.Sort(ids)
	slices.Sort(orphaned)
	if len(ids) == 0 {
		return ids, orphaned, nil
	}
	if _, err = tx.Exec(ctx, `INSERT INTO non_human_identity_states(project_id,identity_id,suspended_authority)
 SELECT $1,id,$3 FROM unnest($2::TEXT[]) AS id
 ON CONFLICT (project_id,identity_id) DO UPDATE SET suspended_authority=EXCLUDED.suspended_authority`, r.projectID, ids, int(s.by)); err != nil {
		return nil, nil, err
	}
	_, err = tx.Exec(ctx, `UPDATE sessions SET revoked_at_ms=GREATEST(1,`+nonHumanIdentityClock+`) WHERE project_id=$1 AND revoked_at_ms=0 AND user_id=ANY($2)`, r.projectID, ids)
	return ids, orphaned, err
}

// suspendWhere is the kill switch's transaction: it suspends with authority
// by, and raises, the identities the condition which holds for (see
// suspension), with args following the project as $1.
func (r *pgRepository) suspendWhere(ctx context.Context, op, which string, args []any, by service.NonHumanIdentityAuthority) ([]string, error) {
	if !by.Acts() {
		return nil, fmt.Errorf("postgres: %s: authority %d: %w", op, by, service.ErrInvalidArgument)
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	ids, _, err := r.suspendNonHumanIdentities(ctx, tx, suspension{which: which, orphaned: `FALSE`, args: args, by: by, raise: true})
	if err != nil {
		return nil, wrapPgErr(op, err)
	}
	return ids, wrapPgErr(op, tx.Commit(ctx))
}

// sweepSuspension is the identities a sweep under policy suspends, at most
// limit of them, with the sweep's authority: those orphaned for at least the
// grace, and, unless the period is zero (off), those dormant, idle since
// their last activity (which a reactivation also sets) or since their
// creation when they have none.
func sweepSuspension(policy service.NonHumanIdentitySweepPolicy, limit int) suspension {
	orphaned := `COALESCE(t.unowned_since_ms,0)<>0 AND t.unowned_since_ms+$2::BIGINT<=clock.now_ms`
	return suspension{
		which:      orphaned + ` OR ($3::BIGINT>0 AND COALESCE(NULLIF(t.last_active_at_ms,0),u.created_at_ms)+$3::BIGINT<=clock.now_ms)`,
		orphaned:   orphaned,
		sweepLimit: limit,
		args:       []any{policy.OrphanGrace.Milliseconds(), policy.Dormant.Milliseconds()},
		by:         service.NonHumanIdentityAuthoritySweep,
	}
}

func (r *pgRepository) SuspendNonHumanIdentities(ctx context.Context, ownerUserID string, by service.NonHumanIdentityAuthority) ([]string, error) {
	if ownerUserID == "" {
		return r.suspendWhere(ctx, "SuspendNonHumanIdentities", `TRUE`, nil, by)
	}
	return r.suspendWhere(ctx, "SuspendNonHumanIdentities", `u.owner_user_id=$2`, []any{ownerUserID}, by)
}

func (r *pgRepository) SuspendNonHumanIdentity(ctx context.Context, identityID string, by service.NonHumanIdentityAuthority) (bool, error) {
	ids, err := r.suspendWhere(ctx, "SuspendNonHumanIdentity", `u.id=$2`, []any{identityID}, by)
	return len(ids) > 0, err
}

// ReactivateNonHumanIdentity locks the account's row first and reads its
// states row after, in a statement of its own: a suspension that raised the
// authority commits the states row together with the account row it holds, so
// only a statement that starts after the lock is granted sees it.
func (r *pgRepository) ReactivateNonHumanIdentity(ctx context.Context, identityID string, by service.NonHumanIdentityAuthority) (bool, error) {
	const op = "ReactivateNonHumanIdentity"
	if !by.Acts() {
		return false, fmt.Errorf("postgres: %s: authority %d: %w", op, by, service.ErrInvalidArgument)
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var locked string
	err = tx.QueryRow(ctx, `SELECT u.id FROM users u WHERE u.project_id=$1 AND u.id=$2 AND u.identity_kind='`+service.UserKindNonHuman+`' AND lower(u.status)='`+service.StatusDeactivated+`' FOR UPDATE`, r.projectID, identityID).Scan(&locked)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, wrapPgErr(op, err)
	}
	tag, err := tx.Exec(ctx, `UPDATE users u SET status='`+service.StatusActive+`',updated_at_ms=`+nonHumanIdentityClock+`
 WHERE u.project_id=$1 AND u.id=$2 AND COALESCE((SELECT t.suspended_authority FROM non_human_identity_states t WHERE t.project_id=u.project_id AND t.identity_id=u.id),0)<=$3`, r.projectID, identityID, int(by))
	if err != nil {
		return false, wrapPgErr(op, err)
	}
	return tag.RowsAffected() > 0, wrapPgErr(op, tx.Commit(ctx))
}

// SweepNonHumanIdentities takes every batch FOR UPDATE SKIP LOCKED: a row a
// sign-in, a revocation or an account change holds is left for the next
// sweep, so the sweep never waits on one and can be in no deadlock. Each
// batch is picked once, in a MATERIALIZED CTE, before it is deleted: a LIMIT
// in an IN subquery may be evaluated again for each row the DELETE scans, and
// delete more than the limit.
func (r *pgRepository) SweepNonHumanIdentities(ctx context.Context, policy service.NonHumanIdentitySweepPolicy, limit int) (service.NonHumanIdentitySweep, error) {
	const op = "SweepNonHumanIdentities"
	var out service.NonHumanIdentitySweep
	if limit < 1 || limit > service.MaxNonHumanIdentitySweepLimit || policy.Dormant < 0 || policy.OrphanGrace < 0 {
		return out, service.ErrInvalidArgument
	}
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`WITH doomed AS MATERIALIZED (SELECT identity_id,jti FROM non_human_identity_assertions WHERE project_id=$1 AND expires_at_ms<=` + nonHumanIdentityClock + ` ORDER BY expires_at_ms,identity_id,jti LIMIT $2 FOR UPDATE SKIP LOCKED)
 DELETE FROM non_human_identity_assertions a USING doomed WHERE a.project_id=$1 AND a.identity_id=doomed.identity_id AND a.jti=doomed.jti`, []any{r.projectID, limit}},
		{`WITH doomed AS MATERIALIZED (SELECT k.id FROM non_human_identity_keys k WHERE k.project_id=$1 AND ` + nonHumanIdentityKeyStops + `<` + nonHumanIdentityClock + `-$3::BIGINT ORDER BY ` + nonHumanIdentityKeyStops + `,k.id LIMIT $2 FOR UPDATE SKIP LOCKED)
 DELETE FROM non_human_identity_keys k USING doomed WHERE k.project_id=$1 AND k.id=doomed.id`, []any{r.projectID, limit, service.NonHumanIdentityKeyRetention.Milliseconds()}},
		{`WITH clock AS MATERIALIZED (SELECT ` + nonHumanIdentityClock + ` AS now_ms),
 doomed AS MATERIALIZED (SELECT n.sid FROM non_human_identity_sessions n LEFT JOIN sessions s ON s.project_id=n.project_id AND s.sid=n.sid, clock
   WHERE n.project_id=$1 AND ` + nonHumanIdentitySessionEnded + ` ORDER BY n.sid LIMIT $2 FOR UPDATE OF n SKIP LOCKED),
 gone AS (DELETE FROM non_human_identity_sessions n USING doomed WHERE n.project_id=$1 AND n.sid=doomed.sid RETURNING n.sid)
 DELETE FROM sessions WHERE project_id=$1 AND sid IN (SELECT sid FROM gone)`, []any{r.projectID, limit}},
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
	ids, orphans, err := r.suspendNonHumanIdentities(ctx, tx, sweepSuspension(policy, limit))
	if err != nil {
		return out, wrapPgErr(op, err)
	}
	out.Orphaned = orphans
	out.Dormant = make([]string, 0, len(ids)-len(orphans))
	for _, id := range ids {
		if _, found := slices.BinarySearch(orphans, id); !found {
			out.Dormant = append(out.Dormant, id)
		}
	}
	return out, wrapPgErr(op, tx.Commit(ctx))
}

var _ service.NonHumanIdentityRepository = (*pgRepository)(nil)
