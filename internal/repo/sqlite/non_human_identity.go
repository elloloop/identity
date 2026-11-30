package sqlite

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/elloloop/identity/internal/service"
)

const nonHumanIdentityKeyColumns = `k.id,k.identity_id,k.name,k.algorithm,k.public_key,k.created_by,k.created_at_ms,k.expires_at_ms,k.last_used_at_ms,k.revoked_at_ms,k.revocation_reason`

const (
	// nonHumanIdentityClock is the database's clock in milliseconds, the only
	// clock this store reads: no method takes the caller's time. A statement
	// reads it once, so the whole statement has one "now".
	nonHumanIdentityClock = `CAST(ROUND(unixepoch('subsec')*1000) AS INTEGER)`
	// nonHumanIdentityKeyStops is when the non_human_identity_keys row aliased
	// k stops working (service.NonHumanIdentityKey.StopsAtMs). The stops index
	// is on it.
	nonHumanIdentityKeyStops = `(CASE WHEN k.revoked_at_ms <> 0 THEN k.revoked_at_ms ELSE k.expires_at_ms END)`
	// nonHumanIdentityActive holds for the users row aliased u when it is an
	// active non-human identity (service.User.IsActiveNonHumanIdentity).
	nonHumanIdentityActive = `u.identity_kind = '` + service.UserKindNonHuman + `' AND lower(u.status) IN ('', '` + service.StatusActive + `')`
	// nonHumanIdentityWriteLock is a statement that writes nothing and takes
	// SQLite's write lock for its transaction. A transaction that reads before
	// it writes would otherwise fail with SQLITE_BUSY_SNAPSHOT when another
	// writer commits in between; this one waits its turn at the start instead.
	nonHumanIdentityWriteLock = `UPDATE non_human_identity_states SET unowned_since_ms = unowned_since_ms WHERE project_id = $1 AND 0`
)

// rowQuerier is what a pool and a transaction both read a row through.
type rowQuerier interface {
	QueryRow(ctx context.Context, q string, args ...any) row
}

// beginNonHumanIdentityWrite starts a transaction that holds the write lock
// and returns the store's clock as that transaction first reads it. Every
// statement of the transaction judges by that reading.
func (r *sqliteRepository) beginNonHumanIdentityWrite(ctx context.Context) (*tx, int64, error) {
	t, err := r.db.Begin(ctx)
	if err != nil {
		return nil, 0, err
	}
	if _, err = t.Exec(ctx, nonHumanIdentityWriteLock, r.projectID); err != nil {
		_ = t.Rollback(ctx)
		return nil, 0, err
	}
	var nowMs int64
	if err = t.QueryRow(ctx, `SELECT `+nonHumanIdentityClock).Scan(&nowMs); err != nil {
		_ = t.Rollback(ctx)
		return nil, 0, err
	}
	return t, nowMs, nil
}

func notAccountOfProject(op, identityID string) error {
	return fmt.Errorf("sqlite: %s: identity %q is not an account of the project: %w", op, identityID, service.ErrNotFound)
}

// accountOwner reads the owner of account id of this project; the error is
// no-rows (see noRows) when id is not an account of the project.
func (r *sqliteRepository) accountOwner(ctx context.Context, q rowQuerier, id string) (string, error) {
	var owner string
	err := q.QueryRow(ctx, `SELECT owner_user_id FROM users WHERE project_id=$1 AND id=$2`, r.projectID, id).Scan(&owner)
	return owner, err
}

// revokeOwnerChangedKeys is what every write that moves identities to
// another owner does in its own transaction t, which holds the write lock,
// before it moves them: it revokes at nowMs, for
// service.NonHumanIdentityKeyOwnerChanged, the keys that work of the
// identities that the SQL set expression identities selects (ids, with args
// following the project as $1), retires their public keys
// (non_human_identity_retired_keys), and ends the sessions open on any key of
// theirs. It returns the revoked keys' ids ascending.
func (r *sqliteRepository) revokeOwnerChangedKeys(ctx context.Context, t *tx, nowMs int64, identities string, args ...any) ([]string, error) {
	rs, err := t.Query(ctx, fmt.Sprintf(`UPDATE non_human_identity_keys AS k SET revoked_at_ms=$%[1]d,revocation_reason=$%[2]d
 WHERE k.project_id=$1 AND k.identity_id IN (%[3]s) AND $%[1]d<`, len(args)+2, len(args)+3, identities)+nonHumanIdentityKeyStops+` RETURNING id`,
		append(append([]any{r.projectID}, args...), nowMs, service.NonHumanIdentityKeyOwnerChanged)...)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	revoked := make([]string, 0)
	for rs.Next() {
		var id string
		if err = rs.Scan(&id); err != nil {
			return nil, err
		}
		revoked = append(revoked, id)
	}
	if err = rs.Err(); err != nil {
		return nil, err
	}
	rs.Close()
	slices.Sort(revoked)
	if _, err = t.Exec(ctx, `INSERT OR IGNORE INTO non_human_identity_retired_keys(project_id,public_key,retired_at_ms,revocation_reason)
 SELECT k.project_id,k.public_key,k.revoked_at_ms,k.revocation_reason FROM non_human_identity_keys k
  WHERE k.project_id=$1 AND k.identity_id IN (`+identities+`) AND k.revoked_at_ms<>0`, append([]any{r.projectID}, args...)...); err != nil {
		return nil, err
	}
	if _, err = r.revokeNonHumanIdentitySessions(ctx, t, nowMs, `n.identity_id IN (`+identities+`)`, args...); err != nil {
		return nil, err
	}
	return revoked, nil
}

func scanNonHumanIdentityKeyAsOf(s scanner) (*service.NonHumanIdentityKey, error) {
	var key service.NonHumanIdentityKey
	var nowMs int64
	if err := s.Scan(&key.ID, &key.IdentityID, &key.Name, &key.Algorithm, &key.PublicKey, &key.CreatedBy, &key.CreatedAtMs, &key.ExpiresAtMs, &key.LastUsedAtMs, &key.RevokedAtMs, &key.RevocationReason, &nowMs); err != nil {
		return nil, err
	}
	return key.AsOf(nowMs), nil
}

func (r *sqliteRepository) nonHumanIdentityKey(ctx context.Context, q rowQuerier, id string) (*service.NonHumanIdentityKey, error) {
	key, err := scanNonHumanIdentityKeyAsOf(q.QueryRow(ctx, `SELECT `+nonHumanIdentityKeyColumns+`,`+nonHumanIdentityClock+` FROM non_human_identity_keys k WHERE k.project_id=$1 AND k.id=$2`, r.projectID, id))
	if noRows(err) {
		return nil, nil
	}
	return key, err
}

// insertNonHumanIdentityKey stores key, created at nowMs and expiring lifetime
// later, in t, which holds the write lock. It refuses with
// ErrNonHumanIdentityKeyLimit when the identity already has the keys it may
// have at nowMs, before it looks at the public key, and with ErrAlreadyExists
// a public key the project retired (non_human_identity_retired_keys), as it
// does one a key of the project holds.
func (r *sqliteRepository) insertNonHumanIdentityKey(ctx context.Context, t *tx, key *service.NonHumanIdentityKey, lifetime time.Duration, nowMs int64) (*service.NonHumanIdentityKey, error) {
	var working int
	if err := t.QueryRow(ctx, `SELECT count(*) FROM non_human_identity_keys k WHERE k.project_id=$1 AND k.identity_id=$2 AND $3<`+nonHumanIdentityKeyStops, r.projectID, key.IdentityID, nowMs).Scan(&working); err != nil {
		return nil, err
	}
	if working >= service.MaxActiveNonHumanIdentityKeys {
		return nil, service.ErrNonHumanIdentityKeyLimit
	}
	var retired bool
	if err := t.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM non_human_identity_retired_keys WHERE project_id=$1 AND public_key=$2)`, r.projectID, key.PublicKey).Scan(&retired); err != nil {
		return nil, err
	}
	if retired {
		return nil, service.ErrAlreadyExists
	}
	stored := *key
	stored.PublicKey = slices.Clone(key.PublicKey)
	stored.CreatedAtMs, stored.ExpiresAtMs = nowMs, nowMs+lifetime.Milliseconds()
	stored.LastUsedAtMs, stored.RevokedAtMs, stored.RevocationReason = 0, 0, ""
	if _, err := t.Exec(ctx, `INSERT INTO non_human_identity_keys(project_id,id,identity_id,name,algorithm,public_key,created_by,created_at_ms,expires_at_ms) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		r.projectID, stored.ID, stored.IdentityID, stored.Name, stored.Algorithm, stored.PublicKey, stored.CreatedBy, stored.CreatedAtMs, stored.ExpiresAtMs); err != nil {
		return nil, err
	}
	return &stored, nil
}

// AddNonHumanIdentityKey reads the identity's owner and stores the key in one
// transaction that holds the write lock, as every ownership change does, so
// the change lands wholly before the key (which is then refused) or wholly
// after it (which then revokes it).
func (r *sqliteRepository) AddNonHumanIdentityKey(ctx context.Context, key *service.NonHumanIdentityKey, ownerUserID string, lifetime time.Duration) (*service.NonHumanIdentityKey, error) {
	const op = "AddNonHumanIdentityKey"
	if err := key.CheckNew(lifetime); err != nil {
		return nil, fmt.Errorf("sqlite: %s: %w", op, err)
	}
	t, nowMs, err := r.beginNonHumanIdentityWrite(ctx)
	if err != nil {
		return nil, wrapErr(op, err)
	}
	defer func() { _ = t.Rollback(ctx) }()
	owner, err := r.accountOwner(ctx, t, key.IdentityID)
	switch {
	case noRows(err):
		return nil, notAccountOfProject(op, key.IdentityID)
	case err != nil:
		return nil, wrapErr(op, err)
	case owner != ownerUserID:
		return nil, service.ErrNonHumanIdentityOwnerChanged
	}
	stored, err := r.insertNonHumanIdentityKey(ctx, t, key, lifetime, nowMs)
	if err != nil {
		return nil, keyInsertErr(op, err)
	}
	if err = t.Commit(ctx); err != nil {
		return nil, wrapErr(op, err)
	}
	return stored, nil
}

// keyInsertErr is err from insertNonHumanIdentityKey as the caller gets it:
// the key limit as it is, anything else as the store's.
func keyInsertErr(op string, err error) error {
	if errors.Is(err, service.ErrNonHumanIdentityKeyLimit) {
		return err
	}
	return wrapErr(op, err)
}

func (r *sqliteRepository) GetNonHumanIdentityKey(ctx context.Context, keyID string) (*service.NonHumanIdentityKey, error) {
	key, err := r.nonHumanIdentityKey(ctx, r.db, keyID)
	return key, wrapErr("GetNonHumanIdentityKey", err)
}

func (r *sqliteRepository) ListNonHumanIdentityKeys(ctx context.Context, identityID string) ([]*service.NonHumanIdentityKey, error) {
	const op = "ListNonHumanIdentityKeys"
	rs, err := r.db.Query(ctx, `SELECT `+nonHumanIdentityKeyColumns+`,`+nonHumanIdentityClock+` FROM non_human_identity_keys k WHERE k.project_id=$1 AND k.identity_id=$2 ORDER BY k.created_at_ms DESC,k.id DESC`, r.projectID, identityID)
	if err != nil {
		return nil, wrapErr(op, err)
	}
	defer rs.Close()
	keys := make([]*service.NonHumanIdentityKey, 0)
	for rs.Next() {
		key, err := scanNonHumanIdentityKeyAsOf(rs)
		if err != nil {
			return nil, wrapErr(op, err)
		}
		keys = append(keys, key)
	}
	return keys, wrapErr(op, rs.Err())
}

func (r *sqliteRepository) RevokeNonHumanIdentityKey(ctx context.Context, identityID, keyID, reason string) (service.NonHumanIdentityKeyRevocation, error) {
	const op = "RevokeNonHumanIdentityKey"
	var out service.NonHumanIdentityKeyRevocation
	if reason == "" {
		return out, fmt.Errorf("sqlite: %s: revocation without a reason: %w", op, service.ErrInvalidArgument)
	}
	t, nowMs, err := r.beginNonHumanIdentityWrite(ctx)
	if err != nil {
		return out, wrapErr(op, err)
	}
	defer func() { _ = t.Rollback(ctx) }()
	tag, err := t.Exec(ctx, `UPDATE non_human_identity_keys AS k SET revoked_at_ms=$5,revocation_reason=$4 WHERE k.project_id=$1 AND k.identity_id=$2 AND k.id=$3 AND $5<`+nonHumanIdentityKeyStops, r.projectID, identityID, keyID, reason, nowMs)
	if err != nil {
		return out, wrapErr(op, err)
	}
	out.Changed = tag.RowsAffected() == 1
	if out.Key, err = r.nonHumanIdentityKey(ctx, t, keyID); err != nil {
		return out, wrapErr(op, err)
	}
	if out.Key == nil || out.Key.IdentityID != identityID {
		return service.NonHumanIdentityKeyRevocation{}, fmt.Errorf("sqlite: %s: %w", op, service.ErrNotFound)
	}
	// Retired whether or not this call revoked it, like the sessions below, so
	// a revocation retried after a failure between the writes leaves it so. A
	// key that only expired was never revoked, which the stored row says (the
	// key read above shows an expiry as a revocation).
	if _, err = t.Exec(ctx, `INSERT OR IGNORE INTO non_human_identity_retired_keys(project_id,public_key,retired_at_ms,revocation_reason)
 SELECT project_id,public_key,revoked_at_ms,revocation_reason FROM non_human_identity_keys WHERE project_id=$1 AND id=$2 AND revoked_at_ms<>0`, r.projectID, keyID); err != nil {
		return out, wrapErr(op, err)
	}
	if out.EndedSessions, err = r.revokeNonHumanIdentitySessions(ctx, t, nowMs, `n.key_id=$2`, keyID); err != nil {
		return out, wrapErr(op, err)
	}
	if err = t.Commit(ctx); err != nil {
		return out, wrapErr(op, err)
	}
	return out, nil
}

// revokeNonHumanIdentitySessions revokes, at nowMs, the sessions of this
// project that are not revoked yet and that which holds for, as a condition on
// the non_human_identity_sessions row aliased n with args following the
// project as $1. It returns the sids ascending.
func (r *sqliteRepository) revokeNonHumanIdentitySessions(ctx context.Context, t *tx, nowMs int64, which string, args ...any) ([]string, error) {
	rs, err := t.Query(ctx, fmt.Sprintf(`UPDATE sessions SET revoked_at_ms=MAX(1,$%d) WHERE project_id=$1 AND revoked_at_ms=0 AND sid IN (
 SELECT n.sid FROM non_human_identity_sessions n WHERE n.project_id=$1 AND `, len(args)+2)+which+`) RETURNING sid`, append(append([]any{r.projectID}, args...), nowMs)...)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	sids := make([]string, 0)
	for rs.Next() {
		var sid string
		if err = rs.Scan(&sid); err != nil {
			return nil, err
		}
		sids = append(sids, sid)
	}
	slices.Sort(sids)
	return sids, rs.Err()
}

// The statement that accepts a use of an assertion at the clock reading $8:
// it inserts the one-time id only while the key is the identity's and works,
// the account is an active non-human identity and $8 is within the
// assertion's window; the primary key refuses an id used before. It runs in
// a transaction that holds the write lock, so no use or revocation lands
// between it and the rest of that transaction.
const useNonHumanIdentityAssertionSQL = `INSERT INTO non_human_identity_assertions(project_id,identity_id,jti,expires_at_ms)
 SELECT k.project_id,k.identity_id,$4,$6 FROM non_human_identity_keys k
  JOIN users u ON u.id=k.identity_id AND u.project_id=k.project_id
  WHERE k.project_id=$1 AND k.id=$2 AND k.identity_id=$3 AND $8<` + nonHumanIdentityKeyStops + ` AND ` + nonHumanIdentityActive + `
    AND $5-$7<=$8 AND $8<$6
 ON CONFLICT (project_id,identity_id,jti) DO NOTHING`

// useNonHumanIdentityAssertion records use in t, which holds the write lock,
// judged at nowMs, and returns the refusal, if any.
func (r *sqliteRepository) useNonHumanIdentityAssertion(ctx context.Context, t *tx, use service.NonHumanIdentityAssertionUse, nowMs int64) (service.NonHumanIdentityRefusal, error) {
	tag, err := t.Exec(ctx, useNonHumanIdentityAssertionSQL, r.projectID, use.KeyID, use.IdentityID, use.JWTID, use.NotBeforeMs, use.ExpiresAtMs, service.NonHumanIdentityAssertionLead.Milliseconds(), nowMs)
	if err != nil {
		return "", err
	}
	if tag.RowsAffected() == 1 {
		return service.NonHumanIdentityAccepted, nil
	}
	return r.nonHumanIdentityAssertionRefusal(ctx, t, use, nowMs)
}

// nonHumanIdentityAssertionRefusal reads why use was not accepted: the first
// cause that holds at nowMs, and replayed when none of the others does.
func (r *sqliteRepository) nonHumanIdentityAssertionRefusal(ctx context.Context, q rowQuerier, use service.NonHumanIdentityAssertionUse, nowMs int64) (service.NonHumanIdentityRefusal, error) {
	var stopped, active, outside bool
	err := q.QueryRow(ctx, `SELECT $5>=`+nonHumanIdentityKeyStops+`,
  EXISTS (SELECT 1 FROM users u WHERE u.id=k.identity_id AND u.project_id=k.project_id AND `+nonHumanIdentityActive+`),
  NOT ($4-$6<=$5 AND $5<$7)
 FROM non_human_identity_keys k WHERE k.project_id=$1 AND k.id=$2 AND k.identity_id=$3`,
		r.projectID, use.KeyID, use.IdentityID, use.NotBeforeMs, nowMs, service.NonHumanIdentityAssertionLead.Milliseconds(), use.ExpiresAtMs).Scan(&stopped, &active, &outside)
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
func (r *sqliteRepository) touchNonHumanIdentity(ctx context.Context, t *tx, use service.NonHumanIdentityAssertionUse, nowMs int64) error {
	if _, err := t.Exec(ctx, `UPDATE non_human_identity_keys SET last_used_at_ms=$3 WHERE project_id=$1 AND id=$2 AND last_used_at_ms<$3`, r.projectID, use.KeyID, nowMs); err != nil {
		return err
	}
	_, err := t.Exec(ctx, `INSERT INTO non_human_identity_states(project_id,identity_id,last_active_at_ms) VALUES($1,$2,$3)
 ON CONFLICT (project_id,identity_id) DO UPDATE SET last_active_at_ms=MAX(non_human_identity_states.last_active_at_ms,excluded.last_active_at_ms)`, r.projectID, use.IdentityID, nowMs)
	return err
}

func (r *sqliteRepository) UseNonHumanIdentityAssertion(ctx context.Context, use service.NonHumanIdentityAssertionUse) (service.NonHumanIdentityRefusal, error) {
	const op = "UseNonHumanIdentityAssertion"
	t, nowMs, err := r.beginNonHumanIdentityWrite(ctx)
	if err != nil {
		return "", wrapErr(op, err)
	}
	defer func() { _ = t.Rollback(ctx) }()
	refusal, err := r.useNonHumanIdentityAssertion(ctx, t, use, nowMs)
	if err != nil {
		return "", wrapErr(op, err)
	}
	if refusal != service.NonHumanIdentityAccepted {
		return refusal, nil
	}
	if err = r.touchNonHumanIdentity(ctx, t, use, nowMs); err != nil {
		return "", wrapErr(op, err)
	}
	return service.NonHumanIdentityAccepted, wrapErr(op, t.Commit(ctx))
}

// RotateNonHumanIdentityKey runs in one transaction that holds the write
// lock from its first read to its commit, so two rotations, or a rotation and
// an add, never both pass the count of working keys or the interval since the
// last rotation.
func (r *sqliteRepository) RotateNonHumanIdentityKey(ctx context.Context, rotation service.NonHumanIdentityKeyRotation) (*service.NonHumanIdentityKeyRotated, service.NonHumanIdentityRefusal, error) {
	const op = "RotateNonHumanIdentityKey"
	if err := rotation.Check(); err != nil {
		return nil, "", fmt.Errorf("sqlite: %s: %w", op, err)
	}
	use := rotation.Use
	t, nowMs, err := r.beginNonHumanIdentityWrite(ctx)
	if err != nil {
		return nil, "", wrapErr(op, err)
	}
	defer func() { _ = t.Rollback(ctx) }()
	refusal, err := r.useNonHumanIdentityAssertion(ctx, t, use, nowMs)
	if err != nil {
		return nil, "", wrapErr(op, err)
	}
	if refusal != service.NonHumanIdentityAccepted {
		return nil, refusal, nil
	}
	var lastRotatedAtMs int64
	err = t.QueryRow(ctx, `SELECT last_rotated_at_ms FROM non_human_identity_states WHERE project_id=$1 AND identity_id=$2`, r.projectID, use.IdentityID).Scan(&lastRotatedAtMs)
	if err != nil && !noRows(err) {
		return nil, "", wrapErr(op, err)
	}
	if lastRotatedAtMs != 0 && nowMs-lastRotatedAtMs < service.NonHumanIdentityRotationInterval.Milliseconds() {
		return nil, service.NonHumanIdentityRefusedRotatedRecently, nil
	}
	var held bool
	if err = t.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM non_human_identity_keys WHERE project_id=$1 AND public_key=$2)`, r.projectID, rotation.Next.PublicKey).Scan(&held); err != nil {
		return nil, "", wrapErr(op, err)
	}
	next, err := r.insertNonHumanIdentityKey(ctx, t, rotation.Next, rotation.Lifetime, nowMs)
	switch {
	case errors.Is(err, service.ErrNonHumanIdentityKeyLimit):
		return nil, service.NonHumanIdentityRefusedKeyLimit, nil
	case held, errors.Is(err, service.ErrAlreadyExists):
		return nil, service.NonHumanIdentityRefusedKeyExists, nil
	case err != nil:
		return nil, "", wrapErr(op, err)
	}
	if !rotation.Admitted() {
		return nil, service.NonHumanIdentityRefusedRateLimited, nil
	}
	if _, err = t.Exec(ctx, `UPDATE non_human_identity_keys SET expires_at_ms=MIN(expires_at_ms,$3) WHERE project_id=$1 AND id=$2`, r.projectID, use.KeyID, nowMs+rotation.Overlap.Milliseconds()); err != nil {
		return nil, "", wrapErr(op, err)
	}
	if err = r.touchNonHumanIdentity(ctx, t, use, nowMs); err != nil {
		return nil, "", wrapErr(op, err)
	}
	if _, err = t.Exec(ctx, `UPDATE non_human_identity_states SET last_rotated_at_ms=$3 WHERE project_id=$1 AND identity_id=$2`, r.projectID, use.IdentityID, nowMs); err != nil {
		return nil, "", wrapErr(op, err)
	}
	previous, err := r.nonHumanIdentityKey(ctx, t, use.KeyID)
	if err != nil {
		return nil, "", wrapErr(op, err)
	}
	if err = t.Commit(ctx); err != nil {
		return nil, "", wrapErr(op, err)
	}
	return &service.NonHumanIdentityKeyRotated{Next: next, Previous: previous}, service.NonHumanIdentityAccepted, nil
}

const nonHumanIdentitySessionColumns = `n.sid,n.identity_id,n.key_id,n.tenant_id,n.ip_address,n.user_agent,n.created_at_ms,n.renewed_at_ms,n.expires_at_ms,n.idle_timeout_ms`

// scanNonHumanIdentitySession reads a session and the clock at the same
// statement, and sets its computed expiries.
func scanNonHumanIdentitySession(s scanner) (*service.NonHumanIdentitySession, bool, error) {
	var session service.NonHumanIdentitySession
	var nowMs int64
	if err := s.Scan(&session.SID, &session.IdentityID, &session.KeyID, &session.TenantID, &session.IPAddress, &session.UserAgent, &session.CreatedAtMs, &session.RenewedAtMs, &session.ExpiresAtMs, &session.IdleTimeoutMs, &nowMs); err != nil {
		return nil, false, err
	}
	return &session, session.Within(nowMs), nil
}

func (r *sqliteRepository) CreateNonHumanIdentitySession(ctx context.Context, session *service.NonHumanIdentitySession, limits service.NonHumanIdentitySessionLimits) (*service.NonHumanIdentitySession, error) {
	const op = "CreateNonHumanIdentitySession"
	if err := session.CheckNew(limits); err != nil {
		return nil, fmt.Errorf("sqlite: %s: %w", op, err)
	}
	t, nowMs, err := r.beginNonHumanIdentityWrite(ctx)
	if err != nil {
		return nil, wrapErr(op, err)
	}
	defer func() { _ = t.Rollback(ctx) }()
	// The write lock taken at begin serialises this read with the insert, so
	// a suspension either committed before it or comes after the session.
	var active bool
	err = t.QueryRow(ctx, `SELECT `+nonHumanIdentityActive+` FROM users u WHERE u.project_id=$1 AND u.id=$2`, r.projectID, session.IdentityID).Scan(&active)
	switch {
	case noRows(err):
		return nil, notAccountOfProject(op, session.IdentityID)
	case err != nil:
		return nil, wrapErr(op, err)
	case !active:
		return nil, fmt.Errorf("sqlite: %s: %w", op, service.ErrNonHumanIdentityNotActive)
	}
	// R2 ends a key's sessions by key id, so a session recorded under a key
	// that is not its identity's would outlive the revocation of the key that
	// signed it in, and a key revoked or expired since the assertion's use
	// opens nothing. The write lock is held, so the key cannot change between
	// this read and the insert.
	var keyIdentityID string
	var live bool
	err = t.QueryRow(ctx, `SELECT k.identity_id, $3<`+nonHumanIdentityKeyStops+` FROM non_human_identity_keys k WHERE k.project_id=$1 AND k.id=$2`, r.projectID, session.KeyID, nowMs).Scan(&keyIdentityID, &live)
	switch {
	case noRows(err):
		return nil, fmt.Errorf("sqlite: %s: key %q is not a key of this project: %w", op, session.KeyID, service.ErrNotFound)
	case err != nil:
		return nil, wrapErr(op, err)
	case keyIdentityID != session.IdentityID:
		return nil, fmt.Errorf("sqlite: %s: key %q is not a key of identity %q: %w", op, session.KeyID, session.IdentityID, service.ErrInvalidArgument)
	case !live:
		return nil, fmt.Errorf("sqlite: %s: key %q: %w", op, session.KeyID, service.ErrNonHumanIdentityKeyNotLive)
	}
	stored := *session
	stored.CreatedAtMs, stored.RenewedAtMs = nowMs, nowMs
	stored.IdleTimeoutMs, stored.ExpiresAtMs = limits.Idle.Milliseconds(), 0
	if limits.Absolute > 0 {
		stored.ExpiresAtMs = nowMs + limits.Absolute.Milliseconds()
	}
	if _, err = t.Exec(ctx, `INSERT INTO non_human_identity_sessions(project_id,sid,identity_id,key_id,tenant_id,ip_address,user_agent,created_at_ms,renewed_at_ms,expires_at_ms,idle_timeout_ms) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$8,$9,$10)`,
		r.projectID, stored.SID, stored.IdentityID, stored.KeyID, stored.TenantID, stored.IPAddress, stored.UserAgent, nowMs, stored.ExpiresAtMs, stored.IdleTimeoutMs); err != nil {
		return nil, wrapErr(op, err)
	}
	if _, err = t.Exec(ctx, `INSERT INTO sessions(id,project_id,sid,user_id,created_at_ms,revoked_at_ms,second_factor) VALUES($1,$2,$3,$4,$5,0,0)`, newID(), r.projectID, stored.SID, stored.IdentityID, nowMs); err != nil {
		return nil, wrapErr(op, err)
	}
	if err = t.Commit(ctx); err != nil {
		return nil, wrapErr(op, err)
	}
	stored.Within(nowMs)
	return &stored, nil
}

func (r *sqliteRepository) RenewNonHumanIdentitySession(ctx context.Context, identityID, sid string) (*service.NonHumanIdentitySession, error) {
	const op = "RenewNonHumanIdentitySession"
	t, nowMs, err := r.beginNonHumanIdentityWrite(ctx)
	if err != nil {
		return nil, wrapErr(op, err)
	}
	defer func() { _ = t.Rollback(ctx) }()
	session, within, err := scanNonHumanIdentitySession(t.QueryRow(ctx, `SELECT `+nonHumanIdentitySessionColumns+`,$4 FROM non_human_identity_sessions n
 JOIN sessions s ON s.project_id=n.project_id AND s.sid=n.sid
 WHERE n.project_id=$1 AND n.sid=$2 AND n.identity_id=$3 AND s.revoked_at_ms=0`, r.projectID, sid, identityID, nowMs))
	if noRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, wrapErr(op, err)
	}
	if !within {
		return nil, nil
	}
	if _, err = t.Exec(ctx, `UPDATE non_human_identity_sessions SET renewed_at_ms=$3 WHERE project_id=$1 AND sid=$2`, r.projectID, sid, nowMs); err != nil {
		return nil, wrapErr(op, err)
	}
	if err = t.Commit(ctx); err != nil {
		return nil, wrapErr(op, err)
	}
	session.RenewedAtMs = nowMs
	session.Within(nowMs)
	return session, nil
}

func (r *sqliteRepository) ListNonHumanIdentitySessions(ctx context.Context, identityID string) ([]*service.NonHumanIdentitySession, error) {
	const op = "ListNonHumanIdentitySessions"
	rs, err := r.db.Query(ctx, `SELECT `+nonHumanIdentitySessionColumns+`,`+nonHumanIdentityClock+` FROM non_human_identity_sessions n
 JOIN sessions s ON s.project_id=n.project_id AND s.sid=n.sid
 WHERE n.project_id=$1 AND n.identity_id=$2 AND s.revoked_at_ms=0 ORDER BY n.created_at_ms DESC,n.sid DESC`, r.projectID, identityID)
	if err != nil {
		return nil, wrapErr(op, err)
	}
	defer rs.Close()
	sessions := make([]*service.NonHumanIdentitySession, 0)
	for rs.Next() {
		session, within, err := scanNonHumanIdentitySession(rs)
		if err != nil {
			return nil, wrapErr(op, err)
		}
		if within {
			sessions = append(sessions, session)
		}
	}
	return sessions, wrapErr(op, rs.Err())
}

func (r *sqliteRepository) RevokeNonHumanIdentitySessions(ctx context.Context, identityID, sid string) ([]string, error) {
	const op = "RevokeNonHumanIdentitySessions"
	t, nowMs, err := r.beginNonHumanIdentityWrite(ctx)
	if err != nil {
		return nil, wrapErr(op, err)
	}
	defer func() { _ = t.Rollback(ctx) }()
	which, args := `n.identity_id=$2`, []any{identityID}
	if sid != "" {
		which, args = `n.identity_id=$2 AND n.sid=$3`, []any{identityID, sid}
	}
	sids, err := r.revokeNonHumanIdentitySessions(ctx, t, nowMs, which, args...)
	if err != nil {
		return nil, wrapErr(op, err)
	}
	return sids, wrapErr(op, t.Commit(ctx))
}

// jsonList is values as the JSON array json_each reads, so that a statement
// takes any number of values as one parameter.
func jsonList(values []string) (string, error) {
	if values == nil {
		values = []string{}
	}
	encoded, err := json.Marshal(values)
	return string(encoded), err
}

func (r *sqliteRepository) GetNonHumanIdentityStates(ctx context.Context, identityIDs []string) (map[string]*service.NonHumanIdentityState, error) {
	const op = "GetNonHumanIdentityStates"
	states := make(map[string]*service.NonHumanIdentityState, len(identityIDs))
	for _, id := range identityIDs {
		states[id] = &service.NonHumanIdentityState{IdentityID: id}
	}
	if len(identityIDs) == 0 {
		return states, nil
	}
	ids, err := jsonList(identityIDs)
	if err != nil {
		return nil, err
	}
	rs, err := r.db.Query(ctx, `SELECT identity_id,allowed_networks,unowned_since_ms,last_active_at_ms,last_rotated_at_ms,suspended_authority FROM non_human_identity_states WHERE project_id=$1 AND identity_id IN (SELECT value FROM json_each($2))`, r.projectID, ids)
	if err != nil {
		return nil, wrapErr(op, err)
	}
	defer rs.Close()
	for rs.Next() {
		var state service.NonHumanIdentityState
		var networks string
		if err = rs.Scan(&state.IdentityID, &networks, &state.UnownedSinceMs, &state.LastActiveAtMs, &state.LastRotatedAtMs, &state.SuspendedBy); err != nil {
			return nil, wrapErr(op, err)
		}
		if err = json.Unmarshal([]byte(networks), &state.AllowedNetworks); err != nil {
			return nil, err
		}
		states[state.IdentityID] = &state
	}
	return states, wrapErr(op, rs.Err())
}

func (r *sqliteRepository) SetNonHumanIdentityAllowedNetworks(ctx context.Context, identityID string, networks []string) error {
	const op = "SetNonHumanIdentityAllowedNetworks"
	encoded, err := jsonList(networks)
	if err != nil {
		return err
	}
	tag, err := r.db.Exec(ctx, `INSERT INTO non_human_identity_states(project_id,identity_id,allowed_networks)
 SELECT u.project_id,u.id,$3 FROM users u WHERE u.project_id=$1 AND u.id=$2
 ON CONFLICT (project_id,identity_id) DO UPDATE SET allowed_networks=excluded.allowed_networks`, r.projectID, identityID, encoded)
	if err != nil {
		return wrapErr(op, err)
	}
	if tag.RowsAffected() == 0 {
		return notAccountOfProject(op, identityID)
	}
	return nil
}

// suspendNonHumanIdentities deactivates, at nowMs, the accounts ids names,
// which the caller read in t as active non-human identities or as deactivated
// by an authority below by (none recorded is below every authority), records by as the authority each was suspended
// with, and revokes their sessions that are not revoked yet. An account that
// is already deactivated keeps the time it was.
func (r *sqliteRepository) suspendNonHumanIdentities(ctx context.Context, t *tx, nowMs int64, ids []string, by service.NonHumanIdentityAuthority) error {
	if len(ids) == 0 {
		return nil
	}
	list, err := jsonList(ids)
	if err != nil {
		return err
	}
	if _, err = t.Exec(ctx, `UPDATE users SET deactivated_at_ms=CASE WHEN lower(status)=$4 THEN deactivated_at_ms ELSE $3 END,status=$4,updated_at_ms=$3 WHERE project_id=$1 AND id IN (SELECT value FROM json_each($2))`, r.projectID, list, nowMs, service.StatusDeactivated); err != nil {
		return err
	}
	if _, err = t.Exec(ctx, `INSERT INTO non_human_identity_states(project_id,identity_id,suspended_authority) SELECT $1,value,$3 FROM json_each($2) WHERE true
 ON CONFLICT (project_id,identity_id) DO UPDATE SET suspended_authority=excluded.suspended_authority`, r.projectID, list, int(by)); err != nil {
		return err
	}
	_, err = t.Exec(ctx, `UPDATE sessions SET revoked_at_ms=MAX(1,$3) WHERE project_id=$1 AND revoked_at_ms=0 AND user_id IN (SELECT value FROM json_each($2))`, r.projectID, list, nowMs)
	return err
}

// scanIDs reads one string column from every row of rs and closes it.
func scanIDs(rs rows) ([]string, error) {
	defer rs.Close()
	ids := make([]string, 0)
	for rs.Next() {
		var id string
		if err := rs.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rs.Err()
}

// suspendWhere suspends with authority by, in one transaction, every
// non-human identity of the project that is active or suspended by a lower
// authority and that the condition which holds for, on the users row aliased
// u with $2 as arg, and returns their ids ascending.
func (r *sqliteRepository) suspendWhere(ctx context.Context, op, which string, arg any, by service.NonHumanIdentityAuthority) ([]string, error) {
	if !by.Acts() {
		return nil, fmt.Errorf("sqlite: %s: authority %d: %w", op, by, service.ErrInvalidArgument)
	}
	t, nowMs, err := r.beginNonHumanIdentityWrite(ctx)
	if err != nil {
		return nil, wrapErr(op, err)
	}
	defer func() { _ = t.Rollback(ctx) }()
	rs, err := t.Query(ctx, `SELECT u.id FROM users u LEFT JOIN non_human_identity_states t ON t.project_id=u.project_id AND t.identity_id=u.id
 WHERE u.project_id=$1 AND u.identity_kind='`+service.UserKindNonHuman+`' AND (`+which+`)
  AND (lower(u.status) IN ('', '`+service.StatusActive+`') OR (lower(u.status)='`+service.StatusDeactivated+`' AND COALESCE(t.suspended_authority,0)<$3))
 ORDER BY u.id`, r.projectID, arg, int(by))
	if err != nil {
		return nil, wrapErr(op, err)
	}
	ids, err := scanIDs(rs)
	if err != nil {
		return nil, wrapErr(op, err)
	}
	if err = r.suspendNonHumanIdentities(ctx, t, nowMs, ids, by); err != nil {
		return nil, wrapErr(op, err)
	}
	return ids, wrapErr(op, t.Commit(ctx))
}

func (r *sqliteRepository) SuspendNonHumanIdentities(ctx context.Context, ownerUserID string, by service.NonHumanIdentityAuthority) ([]string, error) {
	return r.suspendWhere(ctx, "SuspendNonHumanIdentities", `$2='' OR u.owner_user_id=$2`, ownerUserID, by)
}

func (r *sqliteRepository) SuspendNonHumanIdentity(ctx context.Context, identityID string, by service.NonHumanIdentityAuthority) (bool, error) {
	ids, err := r.suspendWhere(ctx, "SuspendNonHumanIdentity", `u.id=$2`, identityID, by)
	return len(ids) > 0, err
}

func (r *sqliteRepository) ReactivateNonHumanIdentity(ctx context.Context, identityID string, by service.NonHumanIdentityAuthority) (bool, error) {
	const op = "ReactivateNonHumanIdentity"
	if !by.Acts() {
		return false, fmt.Errorf("sqlite: %s: authority %d: %w", op, by, service.ErrInvalidArgument)
	}
	t, nowMs, err := r.beginNonHumanIdentityWrite(ctx)
	if err != nil {
		return false, wrapErr(op, err)
	}
	defer func() { _ = t.Rollback(ctx) }()
	tag, err := t.Exec(ctx, `UPDATE users SET status=$4,updated_at_ms=$3 WHERE project_id=$1 AND id=$2 AND identity_kind='`+service.UserKindNonHuman+`' AND lower(status)='`+service.StatusDeactivated+`'
  AND COALESCE((SELECT t.suspended_authority FROM non_human_identity_states t WHERE t.project_id=users.project_id AND t.identity_id=users.id),0)<=$5`,
		r.projectID, identityID, nowMs, service.StatusActive, int(by))
	if err != nil {
		return false, wrapErr(op, err)
	}
	return tag.RowsAffected() > 0, wrapErr(op, t.Commit(ctx))
}

// SweepNonHumanIdentities is one transaction that holds the write lock from
// its first statement, so it takes no row another transaction holds and can be
// in no deadlock: a writer that has the lock finishes first, and the sweep
// then sees what it left.
func (r *sqliteRepository) SweepNonHumanIdentities(ctx context.Context, policy service.NonHumanIdentitySweepPolicy, limit int) (service.NonHumanIdentitySweep, error) {
	const op = "SweepNonHumanIdentities"
	var out service.NonHumanIdentitySweep
	if limit < 1 || limit > service.MaxNonHumanIdentitySweepLimit {
		return out, fmt.Errorf("sqlite: %s: limit %d: %w", op, limit, service.ErrInvalidArgument)
	}
	t, nowMs, err := r.beginNonHumanIdentityWrite(ctx)
	if err != nil {
		return out, wrapErr(op, err)
	}
	defer func() { _ = t.Rollback(ctx) }()
	if err = r.sweepNonHumanIdentityRows(ctx, t, nowMs, limit); err != nil {
		return out, wrapErr(op, err)
	}
	if out, err = r.sweepNonHumanIdentityAccounts(ctx, t, nowMs, policy, limit); err != nil {
		return out, wrapErr(op, err)
	}
	return out, wrapErr(op, t.Commit(ctx))
}

// sweepNonHumanIdentityRows deletes, each up to limit: the uses of assertions
// that have expired, the keys that stopped more than the retention ago, and
// the sessions, each with its SessionRecord, whose SessionRecord is revoked
// or gone or whose stored deadline, absolute or idle, has come.
func (r *sqliteRepository) sweepNonHumanIdentityRows(ctx context.Context, t *tx, nowMs int64, limit int) error {
	if _, err := t.Exec(ctx, `DELETE FROM non_human_identity_assertions WHERE project_id=$1 AND (identity_id,jti) IN (
 SELECT identity_id,jti FROM non_human_identity_assertions WHERE project_id=$1 AND expires_at_ms<=$3 ORDER BY expires_at_ms,identity_id,jti LIMIT $2)`, r.projectID, limit, nowMs); err != nil {
		return err
	}
	if _, err := t.Exec(ctx, `DELETE FROM non_human_identity_keys WHERE project_id=$1 AND id IN (
 SELECT k.id FROM non_human_identity_keys k WHERE k.project_id=$1 AND `+nonHumanIdentityKeyStops+`<$3-$4 ORDER BY `+nonHumanIdentityKeyStops+`,k.id LIMIT $2)`, r.projectID, limit, nowMs, service.NonHumanIdentityKeyRetention.Milliseconds()); err != nil {
		return err
	}
	rs, err := t.Query(ctx, `SELECT n.sid FROM non_human_identity_sessions n LEFT JOIN sessions s ON s.project_id=n.project_id AND s.sid=n.sid
 WHERE n.project_id=$1 AND (s.sid IS NULL OR s.revoked_at_ms<>0
  OR (n.expires_at_ms<>0 AND n.expires_at_ms<=$3)
  OR (n.idle_timeout_ms<>0 AND n.renewed_at_ms+n.idle_timeout_ms<=$3))
 ORDER BY n.sid LIMIT $2`, r.projectID, limit, nowMs)
	if err != nil {
		return err
	}
	sids, err := scanIDs(rs)
	if err != nil || len(sids) == 0 {
		return err
	}
	list, err := jsonList(sids)
	if err != nil {
		return err
	}
	if _, err = t.Exec(ctx, `DELETE FROM non_human_identity_sessions WHERE project_id=$1 AND sid IN (SELECT value FROM json_each($2))`, r.projectID, list); err != nil {
		return err
	}
	_, err = t.Exec(ctx, `DELETE FROM sessions WHERE project_id=$1 AND sid IN (SELECT value FROM json_each($2))`, r.projectID, list)
	return err
}

// sweepNonHumanIdentityAccounts suspends, up to limit in all and in id order,
// the active non-human identities the policy finds unowned past its grace or
// dormant. One that is both is reported as orphaned.
func (r *sqliteRepository) sweepNonHumanIdentityAccounts(ctx context.Context, t *tx, nowMs int64, policy service.NonHumanIdentitySweepPolicy, limit int) (service.NonHumanIdentitySweep, error) {
	out := service.NonHumanIdentitySweep{}
	const orphaned = `(t.unowned_since_ms<>0 AND $2-t.unowned_since_ms>=$3)`
	rs, err := t.Query(ctx, `SELECT u.id,COALESCE(`+orphaned+`,0) FROM users u
 LEFT JOIN non_human_identity_states t ON t.project_id=u.project_id AND t.identity_id=u.id
 WHERE u.project_id=$1 AND `+nonHumanIdentityActive+` AND (`+orphaned+`
  OR ($4>0 AND $2-(CASE WHEN COALESCE(t.last_active_at_ms,0)<>0 THEN t.last_active_at_ms ELSE u.created_at_ms END)>=$4))
 ORDER BY u.id LIMIT $5`, r.projectID, nowMs, policy.OrphanGrace.Milliseconds(), policy.Dormant.Milliseconds(), limit)
	if err != nil {
		return out, err
	}
	var ids []string
	for rs.Next() {
		var id string
		var isOrphaned bool
		if err = rs.Scan(&id, &isOrphaned); err != nil {
			rs.Close()
			return out, err
		}
		ids = append(ids, id)
		if isOrphaned {
			out.Orphaned = append(out.Orphaned, id)
		} else {
			out.Dormant = append(out.Dormant, id)
		}
	}
	rs.Close()
	if err = rs.Err(); err != nil {
		return out, err
	}
	return out, r.suspendNonHumanIdentities(ctx, t, nowMs, ids, service.NonHumanIdentityAuthoritySweep)
}

var _ service.NonHumanIdentityRepository = (*sqliteRepository)(nil)
