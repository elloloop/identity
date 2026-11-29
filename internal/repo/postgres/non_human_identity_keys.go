package postgres

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/elloloop/identity/internal/service"
)

const nonHumanIdentityKeyColumns = `id,external_id,agent_user_id,labels,public_key,algorithm,approval_id,approved_by_user_id,agent_owner_user_id,provisioner_credential_id,created_at_ms,expires_at_ms,revoked_at_ms,revocation_reason`

const (
	// nonHumanIdentityKeyClock is the database's clock in milliseconds, the
	// only clock this store reads: no method takes the caller's time.
	// nonHumanIdentityKeyClockRow is it as a one-row table named clock, read
	// once for a statement.
	nonHumanIdentityKeyClock    = `(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT`
	nonHumanIdentityKeyClockRow = `(SELECT ` + nonHumanIdentityKeyClock + ` AS now_ms) clock`
	// nonHumanIdentityKeyStops is when the non_human_identity_keys row
	// aliased k stops working: its revocation, else its expiry
	// (service.NonHumanIdentityKey.StopsAtMs). The stops index is on it.
	nonHumanIdentityKeyStops = `(CASE WHEN k.revoked_at_ms <> 0 THEN k.revoked_at_ms ELSE k.expires_at_ms END)`
	// nonHumanIdentityKeyProvisionerActive holds for the row aliased k while
	// the credential that registered it is active: a key registered by a
	// credential that is revoked, or gone, works for nothing.
	nonHumanIdentityKeyProvisionerActive = `EXISTS (SELECT 1 FROM project_credentials pc WHERE pc.id=k.provisioner_credential_id AND pc.project_id=k.project_id AND pc.status='` + credentialStatusActive + `')`
)

// scanNonHumanIdentityKeyAsOf reads a row of nonHumanIdentityKeyColumns and
// the clock, and returns the key as it reads at that time.
func scanNonHumanIdentityKeyAsOf(row pgx.Row) (*service.NonHumanIdentityKey, error) {
	var key service.NonHumanIdentityKey
	var labels []byte
	var nowMs int64
	err := row.Scan(&key.ID, &key.ExternalID, &key.AgentUserID, &labels, &key.PublicKey, &key.Algorithm, &key.ApprovalID, &key.ApprovedByUserID, &key.AgentOwnerUserID, &key.ProvisionerCredentialID, &key.CreatedAtMs, &key.ExpiresAtMs, &key.RevokedAtMs, &key.RevocationReason, &nowMs)
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(labels, &key.Labels); err != nil {
		return nil, err
	}
	return key.AsOf(nowMs), nil
}

// nonHumanIdentityKeyLabelsJSON is labels as the labels column stores them: a
// JSON object, empty when there are none.
func nonHumanIdentityKeyLabelsJSON(labels map[string]string) (string, error) {
	if labels == nil {
		return "{}", nil
	}
	encoded, err := json.Marshal(labels)
	return string(encoded), err
}

// nonHumanIdentityKeyExternalIDLockKey serialises registering and revoking
// one external id, so an external id revoked before it has a key can never
// gain one.
func nonHumanIdentityKeyExternalIDLockKey(projectID, externalID string) string {
	return advisoryKey("non_human_identity_key_external_id", projectID, externalID)
}

func (r *pgRepository) CreateNonHumanIdentityKeyApproval(ctx context.Context, approval *service.NonHumanIdentityKeyApproval) (*service.NonHumanIdentityKeyApproval, error) {
	labels, err := nonHumanIdentityKeyLabelsJSON(approval.Labels)
	if err != nil {
		return nil, err
	}
	stored := *approval
	stored.UsedExternalID = ""
	err = r.pool.QueryRow(ctx, `INSERT INTO non_human_identity_key_approvals(project_id,id,approved_by_user_id,agent_owner_user_id,agent_user_id,external_id,labels,public_key_sha256,lifetime_ms,created_at_ms,expires_at_ms)
 SELECT $1::TEXT,$2::TEXT,$3::TEXT,$4::TEXT,$5::TEXT,$6::TEXT,$7::JSONB,$8::BYTEA,$9::BIGINT,clock.now_ms,clock.now_ms+$10::BIGINT FROM `+nonHumanIdentityKeyClockRow+` RETURNING created_at_ms,expires_at_ms`,
		r.projectID, approval.ID, approval.ApprovedByUserID, approval.AgentOwnerUserID, approval.AgentUserID, approval.ExternalID, labels, approval.PublicKeySHA256, approval.Lifetime.Milliseconds(), service.NonHumanIdentityKeyApprovalLifetime.Milliseconds()).Scan(&stored.CreatedAtMs, &stored.ExpiresAtMs)
	if err != nil {
		return nil, wrapPgErr("CreateNonHumanIdentityKeyApproval", err)
	}
	return &stored, nil
}

func (r *pgRepository) GetNonHumanIdentityKeyApproval(ctx context.Context, id string) (*service.NonHumanIdentityKeyApproval, error) {
	var approval service.NonHumanIdentityKeyApproval
	var labels []byte
	var lifetimeMs int64
	err := r.pool.QueryRow(ctx, `SELECT id,approved_by_user_id,agent_owner_user_id,agent_user_id,external_id,labels,public_key_sha256,lifetime_ms,created_at_ms,expires_at_ms,used_external_id FROM non_human_identity_key_approvals WHERE project_id=$1 AND id=$2`, r.projectID, id).
		Scan(&approval.ID, &approval.ApprovedByUserID, &approval.AgentOwnerUserID, &approval.AgentUserID, &approval.ExternalID, &labels, &approval.PublicKeySHA256, &lifetimeMs, &approval.CreatedAtMs, &approval.ExpiresAtMs, &approval.UsedExternalID)
	if noRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, wrapPgErr("GetNonHumanIdentityKeyApproval", err)
	}
	if err = json.Unmarshal(labels, &approval.Labels); err != nil {
		return nil, err
	}
	approval.Lifetime = time.Duration(lifetimeMs) * time.Millisecond
	return &approval, nil
}

// RegisterNonHumanIdentityKey holds the external id's lock from its first
// read to its commit, so a concurrent registration under the same external id
// waits and then finds the key stored, and a concurrent revocation runs
// wholly before or after it. An external id that already has a key leaves the
// approval unused.
func (r *pgRepository) RegisterNonHumanIdentityKey(ctx context.Context, key *service.NonHumanIdentityKey, maxLifetime time.Duration) (*service.NonHumanIdentityKey, error) {
	const op = "RegisterNonHumanIdentityKey"
	labels, err := nonHumanIdentityKeyLabelsJSON(key.Labels)
	if err != nil {
		return nil, err
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err = lockXact(ctx, tx, op, nonHumanIdentityKeyExternalIDLockKey(r.projectID, key.ExternalID)); err != nil {
		return nil, err
	}
	stored, err := scanNonHumanIdentityKeyAsOf(tx.QueryRow(ctx, `SELECT `+nonHumanIdentityKeyColumns+`,clock.now_ms FROM non_human_identity_keys k, `+nonHumanIdentityKeyClockRow+` WHERE k.project_id=$1 AND k.external_id=$2`, r.projectID, key.ExternalID))
	if err == nil {
		return stored, nil
	}
	if !noRows(err) {
		return nil, wrapPgErr(op, err)
	}
	var revoked bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM non_human_identity_key_revoked_external_ids WHERE project_id=$1 AND external_id=$2)`, r.projectID, key.ExternalID).Scan(&revoked); err != nil {
		return nil, wrapPgErr(op, err)
	}
	if revoked {
		return nil, service.ErrNonHumanIdentityKeyExternalIDRevoked
	}

	registered := *key
	registered.RevokedAtMs, registered.RevocationReason = 0, ""
	if registered.Labels == nil {
		registered.Labels = map[string]string{}
	}
	// The rule of service.NonHumanIdentityKeyApproval.Mismatch, with the
	// approval unused and unexpired by this statement's clock.
	// agent_owner_user_id<>'' keeps an approval made before owners were
	// recorded from matching an agent that has none.
	var lifetimeMs int64
	err = tx.QueryRow(ctx, `UPDATE non_human_identity_key_approvals a SET used_at_ms=clock.now_ms,used_external_id=$3 FROM `+nonHumanIdentityKeyClockRow+`
 WHERE a.project_id=$1 AND a.id=$2 AND a.used_external_id='' AND a.expires_at_ms>clock.now_ms
   AND a.agent_user_id=$4 AND a.agent_owner_user_id=$5 AND a.agent_owner_user_id<>'' AND a.approved_by_user_id=$6
   AND a.external_id=$3 AND a.labels=$7::jsonb AND a.public_key_sha256=$8
 RETURNING a.lifetime_ms,a.used_at_ms`,
		r.projectID, key.ApprovalID, key.ExternalID, key.AgentUserID, key.AgentOwnerUserID, key.ApprovedByUserID, labels, service.NonHumanIdentityPublicKeySHA256(key.PublicKey)).Scan(&lifetimeMs, &registered.CreatedAtMs)
	if noRows(err) {
		return nil, service.ErrNonHumanIdentityKeyApprovalRefused
	}
	if err != nil {
		return nil, wrapPgErr(op, err)
	}
	registered.ExpiresAtMs = registered.CreatedAtMs + service.NonHumanIdentityKeyLifetime(time.Duration(lifetimeMs)*time.Millisecond, maxLifetime).Milliseconds()
	if _, err = tx.Exec(ctx, `INSERT INTO non_human_identity_keys(project_id,`+nonHumanIdentityKeyColumns+`) VALUES($1,$2,$3,$4,$5::jsonb,$6,$7,$8,$9,$10,$11,$12,$13,0,'')`,
		r.projectID, registered.ID, registered.ExternalID, registered.AgentUserID, labels, registered.PublicKey, registered.Algorithm, registered.ApprovalID, registered.ApprovedByUserID, registered.AgentOwnerUserID, registered.ProvisionerCredentialID, registered.CreatedAtMs, registered.ExpiresAtMs); err != nil {
		return nil, wrapPgErr(op, err)
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, wrapPgErr(op, err)
	}
	return &registered, nil
}

func (r *pgRepository) GetNonHumanIdentityKey(ctx context.Context, id string) (*service.NonHumanIdentityKey, error) {
	key, err := scanNonHumanIdentityKeyAsOf(r.pool.QueryRow(ctx, `SELECT `+nonHumanIdentityKeyColumns+`,clock.now_ms FROM non_human_identity_keys k, `+nonHumanIdentityKeyClockRow+` WHERE k.project_id=$1 AND k.id=$2`, r.projectID, id))
	if noRows(err) {
		return nil, nil
	}
	return key, err
}

func (r *pgRepository) ListNonHumanIdentityKeys(ctx context.Context, agentUserID, after string, limit int) ([]*service.NonHumanIdentityKey, error) {
	if agentUserID == "" || limit < 1 || limit > service.MaxNonHumanIdentityKeyListLimit {
		return nil, service.ErrInvalidArgument
	}
	rows, err := r.pool.Query(ctx, `SELECT `+nonHumanIdentityKeyColumns+`,clock.now_ms FROM non_human_identity_keys k, `+nonHumanIdentityKeyClockRow+` WHERE k.project_id=$1 AND k.agent_user_id=$2 AND k.id>$3 ORDER BY k.id LIMIT $4`, r.projectID, agentUserID, after, limit)
	if err != nil {
		return nil, wrapPgErr("ListNonHumanIdentityKeys", err)
	}
	defer rows.Close()
	keys := make([]*service.NonHumanIdentityKey, 0)
	for rows.Next() {
		key, err := scanNonHumanIdentityKeyAsOf(rows)
		if err != nil {
			return nil, wrapPgErr("ListNonHumanIdentityKeys", err)
		}
		keys = append(keys, key)
	}
	return keys, wrapPgErr("ListNonHumanIdentityKeys", rows.Err())
}

// RevokeNonHumanIdentityKey reads the clock once it holds the external id's
// lock, and judges the deadline and records the revocation by that reading.
func (r *pgRepository) RevokeNonHumanIdentityKey(ctx context.Context, externalID, reason string, deadlineMs int64) (service.NonHumanIdentityKeyRevocation, error) {
	const op = "RevokeNonHumanIdentityKey"
	var out service.NonHumanIdentityKeyRevocation
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err = lockXact(ctx, tx, op, nonHumanIdentityKeyExternalIDLockKey(r.projectID, externalID)); err != nil {
		return out, err
	}
	var nowMs int64
	if err = tx.QueryRow(ctx, `SELECT `+nonHumanIdentityKeyClock).Scan(&nowMs); err != nil {
		return out, wrapPgErr(op, err)
	}
	if deadlineMs > nowMs+service.MaxNonHumanIdentityKeyDrain.Milliseconds() {
		return out, service.ErrInvalidArgument
	}
	atMs := max(deadlineMs, nowMs)
	err = tx.QueryRow(ctx, `UPDATE non_human_identity_keys k SET revoked_at_ms=$3,revocation_reason=$4 WHERE k.project_id=$1 AND k.external_id=$2 AND $3<`+nonHumanIdentityKeyStops+` RETURNING k.id`, r.projectID, externalID, atMs, reason).Scan(&out.KeyID)
	switch {
	case err == nil:
		out.StopsAtMs, out.Changed, out.Scheduled = atMs, true, atMs > nowMs
	case noRows(err):
		out, err = r.revocationThatMovedNoKey(ctx, tx, externalID, reason, nowMs)
	}
	if err != nil {
		return service.NonHumanIdentityKeyRevocation{}, wrapPgErr(op, err)
	}
	if err = tx.Commit(ctx); err != nil {
		return service.NonHumanIdentityKeyRevocation{}, wrapPgErr(op, err)
	}
	return out, nil
}

// revocationThatMovedNoKey is the outcome of a revocation that changed no
// key's time: the key under the external id and the time it already stops
// at, or, for an external id with no key, the external id recorded as revoked
// at nowMs.
func (r *pgRepository) revocationThatMovedNoKey(ctx context.Context, tx pgx.Tx, externalID, reason string, nowMs int64) (service.NonHumanIdentityKeyRevocation, error) {
	var out service.NonHumanIdentityKeyRevocation
	err := tx.QueryRow(ctx, `SELECT k.id,`+nonHumanIdentityKeyStops+` FROM non_human_identity_keys k WHERE k.project_id=$1 AND k.external_id=$2`, r.projectID, externalID).Scan(&out.KeyID, &out.StopsAtMs)
	if !noRows(err) {
		return out, err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO non_human_identity_key_revoked_external_ids(project_id,external_id,revoked_at_ms,revocation_reason) VALUES($1,$2,$3,$4) ON CONFLICT (project_id,external_id) DO NOTHING`, r.projectID, externalID, nowMs, reason)
	if err != nil {
		return out, err
	}
	out.Changed = tag.RowsAffected() == 1
	return out, nil
}

// UseNonHumanIdentityKeyAssertion is one statement, on one reading of the
// clock: it inserts the use only while the key works and the assertion is
// within its window, and the primary key refuses an id the key has used. It
// returns when the key stops as that statement read it, so a deadline
// committed before it is not missed.
func (r *pgRepository) UseNonHumanIdentityKeyAssertion(ctx context.Context, use service.NonHumanIdentityKeyAssertionUse) (int64, bool, error) {
	var stopsAtMs int64
	err := r.pool.QueryRow(ctx, `INSERT INTO non_human_identity_key_assertions(project_id,key_id,jti,expires_at_ms)
 SELECT k.project_id,k.id,$3::TEXT,$5::BIGINT FROM non_human_identity_keys k, `+nonHumanIdentityKeyClockRow+`
  WHERE k.project_id=$1 AND k.id=$2 AND clock.now_ms<`+nonHumanIdentityKeyStops+` AND `+nonHumanIdentityKeyProvisionerActive+`
    AND $4::BIGINT-$6::BIGINT<=clock.now_ms AND clock.now_ms<$5::BIGINT
 ON CONFLICT (project_id,key_id,jti) DO NOTHING
 RETURNING (SELECT `+nonHumanIdentityKeyStops+` FROM non_human_identity_keys k WHERE k.project_id=$1 AND k.id=$2)`,
		r.projectID, use.KeyID, use.JWTID, use.NotBeforeMs, use.ExpiresAtMs, service.NonHumanIdentityKeyAssertionLead.Milliseconds()).Scan(&stopsAtMs)
	if noRows(err) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, wrapPgErr("UseNonHumanIdentityKeyAssertion", err)
	}
	return stopsAtMs, true, nil
}

// SweepNonHumanIdentityKeys takes each batch FOR UPDATE SKIP LOCKED: a row a
// registration, a revocation or an account change holds is left for the next
// sweep, so the sweep never waits on one and can be in no deadlock.
func (r *pgRepository) SweepNonHumanIdentityKeys(ctx context.Context, limit int) error {
	if limit < 1 || limit > service.MaxNonHumanIdentityKeySweepLimit {
		return service.ErrInvalidArgument
	}
	retentionMs := service.NonHumanIdentityKeyRetention.Milliseconds()
	for _, sweep := range []struct {
		statement string
		args      []any
	}{
		{`DELETE FROM non_human_identity_key_assertions WHERE project_id=$1 AND (key_id,jti) IN (SELECT key_id,jti FROM non_human_identity_key_assertions WHERE project_id=$1 AND expires_at_ms<=` + nonHumanIdentityKeyClock + ` ORDER BY expires_at_ms,key_id,jti LIMIT $2 FOR UPDATE SKIP LOCKED)`, []any{r.projectID, limit}},
		{`DELETE FROM non_human_identity_key_approvals WHERE project_id=$1 AND id IN (SELECT id FROM non_human_identity_key_approvals WHERE project_id=$1 AND expires_at_ms<=` + nonHumanIdentityKeyClock + ` ORDER BY expires_at_ms,id LIMIT $2 FOR UPDATE SKIP LOCKED)`, []any{r.projectID, limit}},
		{`DELETE FROM non_human_identity_keys WHERE project_id=$1 AND id IN (SELECT k.id FROM non_human_identity_keys k WHERE k.project_id=$1 AND ` + nonHumanIdentityKeyStops + `<` + nonHumanIdentityKeyClock + `-$3 ORDER BY ` + nonHumanIdentityKeyStops + `,k.id LIMIT $2 FOR UPDATE SKIP LOCKED)`, []any{r.projectID, limit, retentionMs}},
		{`DELETE FROM non_human_identity_key_revoked_external_ids WHERE project_id=$1 AND external_id IN (SELECT external_id FROM non_human_identity_key_revoked_external_ids WHERE project_id=$1 AND revoked_at_ms<` + nonHumanIdentityKeyClock + `-$3 ORDER BY revoked_at_ms,external_id LIMIT $2 FOR UPDATE SKIP LOCKED)`, []any{r.projectID, limit, retentionMs}},
	} {
		if _, err := r.pool.Exec(ctx, sweep.statement, sweep.args...); err != nil {
			return wrapPgErr("SweepNonHumanIdentityKeys", err)
		}
	}
	return nil
}
