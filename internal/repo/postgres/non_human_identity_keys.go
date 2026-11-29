package postgres

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/elloloop/identity/internal/service"
)

const nonHumanIdentityKeyColumns = `id,enrollment_id,agent_user_id,reference,device_id,public_key,algorithm,approval_id,approved_by_user_id,agent_owner_user_id,registrar_credential_id,created_at_ms,revoked_at_ms,revocation_reason`

// nonHumanIdentityKeyRegistrarActive holds for the non_human_identity_keys
// row aliased k while the credential that registered it is active: a key
// registered by a credential that is revoked, or gone, works for nothing.
const nonHumanIdentityKeyRegistrarActive = `EXISTS (SELECT 1 FROM project_credentials pc WHERE pc.id=k.registrar_credential_id AND pc.project_id=k.project_id AND pc.status='` + credentialStatusActive + `')`

func scanNonHumanIdentityKey(row pgx.Row) (*service.NonHumanIdentityKey, error) {
	var key service.NonHumanIdentityKey
	err := row.Scan(&key.ID, &key.EnrollmentID, &key.AgentUserID, &key.Reference, &key.DeviceID, &key.PublicKey, &key.Algorithm, &key.ApprovalID, &key.ApprovedByUserID, &key.AgentOwnerUserID, &key.RegistrarCredentialID, &key.CreatedAtMs, &key.RevokedAtMs, &key.RevocationReason)
	if err != nil {
		return nil, err
	}
	return &key, nil
}

// nonHumanIdentityKeyEnrollmentLockKey serialises registering and revoking one
// enrollment, so an enrollment revoked before it has a key can never gain
// one.
func nonHumanIdentityKeyEnrollmentLockKey(projectID, enrollmentID string) string {
	return advisoryKey("non_human_identity_key_enrollment", projectID, enrollmentID)
}

func (r *pgRepository) CreateNonHumanIdentityKeyApproval(ctx context.Context, approval *service.NonHumanIdentityKeyApproval) error {
	_, err := r.pool.Exec(ctx, `INSERT INTO non_human_identity_key_approvals(project_id,id,approved_by_user_id,agent_owner_user_id,agent_user_id,reference,created_at_ms,expires_at_ms) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, r.projectID, approval.ID, approval.ApprovedByUserID, approval.AgentOwnerUserID, approval.AgentUserID, approval.Reference, approval.CreatedAtMs, approval.ExpiresAtMs)
	return wrapPgErr("CreateNonHumanIdentityKeyApproval", err)
}

// RegisterNonHumanIdentityKey holds the enrollment's lock from its first read
// to its commit, so a concurrent registration of the same enrollment waits
// and then finds the key stored, and a concurrent revocation runs wholly
// before or after it. An enrollment that already has a key leaves the
// approval unused.
func (r *pgRepository) RegisterNonHumanIdentityKey(ctx context.Context, key *service.NonHumanIdentityKey) (*service.NonHumanIdentityKey, error) {
	const op = "RegisterNonHumanIdentityKey"
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err = lockXact(ctx, tx, op, nonHumanIdentityKeyEnrollmentLockKey(r.projectID, key.EnrollmentID)); err != nil {
		return nil, err
	}
	stored, err := scanNonHumanIdentityKey(tx.QueryRow(ctx, `SELECT `+nonHumanIdentityKeyColumns+` FROM non_human_identity_keys WHERE project_id=$1 AND enrollment_id=$2`, r.projectID, key.EnrollmentID))
	if err == nil {
		return stored, nil
	}
	if !noRows(err) {
		return nil, wrapPgErr(op, err)
	}
	var revoked bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM non_human_identity_key_revoked_enrollments WHERE project_id=$1 AND enrollment_id=$2)`, r.projectID, key.EnrollmentID).Scan(&revoked); err != nil {
		return nil, wrapPgErr(op, err)
	}
	if revoked {
		return nil, service.ErrNonHumanIdentityKeyEnrollmentRevoked
	}

	registered := *key
	registered.RevokedAtMs, registered.RevocationReason = 0, ""
	// agent_owner_user_id<>'' keeps an approval made before owners were
	// recorded from matching an agent that has none, and reference<>'' one
	// made before an approval named a single reference.
	err = tx.QueryRow(ctx, `UPDATE non_human_identity_key_approvals SET used_at_ms=$3,used_enrollment_id=$4 WHERE project_id=$1 AND id=$2 AND used_enrollment_id='' AND expires_at_ms>$3 AND agent_user_id=$5 AND agent_owner_user_id=$6 AND agent_owner_user_id<>'' AND reference=$7 AND reference<>'' RETURNING approved_by_user_id`,
		r.projectID, key.ApprovalID, key.CreatedAtMs, key.EnrollmentID, key.AgentUserID, key.AgentOwnerUserID, key.Reference).Scan(&registered.ApprovedByUserID)
	if noRows(err) {
		return nil, service.ErrNonHumanIdentityKeyApprovalRefused
	}
	if err != nil {
		return nil, wrapPgErr(op, err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO non_human_identity_keys(project_id,`+nonHumanIdentityKeyColumns+`) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,0,'')`,
		r.projectID, registered.ID, registered.EnrollmentID, registered.AgentUserID, registered.Reference, registered.DeviceID, registered.PublicKey, registered.Algorithm, registered.ApprovalID, registered.ApprovedByUserID, registered.AgentOwnerUserID, registered.RegistrarCredentialID, registered.CreatedAtMs); err != nil {
		return nil, wrapPgErr(op, err)
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, wrapPgErr(op, err)
	}
	return &registered, nil
}

func (r *pgRepository) GetNonHumanIdentityKey(ctx context.Context, id string) (*service.NonHumanIdentityKey, error) {
	key, err := scanNonHumanIdentityKey(r.pool.QueryRow(ctx, `SELECT `+nonHumanIdentityKeyColumns+` FROM non_human_identity_keys WHERE project_id=$1 AND id=$2`, r.projectID, id))
	if noRows(err) {
		return nil, nil
	}
	return key, err
}

func (r *pgRepository) ListNonHumanIdentityKeys(ctx context.Context, agentUserID, after string, limit int) ([]*service.NonHumanIdentityKey, error) {
	if agentUserID == "" || limit < 1 || limit > service.MaxNonHumanIdentityKeyListLimit {
		return nil, service.ErrInvalidArgument
	}
	rows, err := r.pool.Query(ctx, `SELECT `+nonHumanIdentityKeyColumns+` FROM non_human_identity_keys WHERE project_id=$1 AND agent_user_id=$2 AND id>$3 ORDER BY id LIMIT $4`, r.projectID, agentUserID, after, limit)
	if err != nil {
		return nil, wrapPgErr("ListNonHumanIdentityKeys", err)
	}
	defer rows.Close()
	keys := make([]*service.NonHumanIdentityKey, 0)
	for rows.Next() {
		key, err := scanNonHumanIdentityKey(rows)
		if err != nil {
			return nil, wrapPgErr("ListNonHumanIdentityKeys", err)
		}
		keys = append(keys, key)
	}
	return keys, wrapPgErr("ListNonHumanIdentityKeys", rows.Err())
}

func (r *pgRepository) RevokeNonHumanIdentityKey(ctx context.Context, enrollmentID, reason string, atMs, nowMs int64) (service.NonHumanIdentityKeyRevocation, error) {
	const op = "RevokeNonHumanIdentityKey"
	var out service.NonHumanIdentityKeyRevocation
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err = lockXact(ctx, tx, op, nonHumanIdentityKeyEnrollmentLockKey(r.projectID, enrollmentID)); err != nil {
		return out, err
	}
	err = tx.QueryRow(ctx, `WITH revoked AS (UPDATE non_human_identity_keys SET revoked_at_ms=$3,revocation_reason=$4 WHERE project_id=$1 AND enrollment_id=$2 AND (revoked_at_ms=0 OR revoked_at_ms>$3) RETURNING id,revoked_at_ms)
 , cleared AS (DELETE FROM non_human_identity_key_challenges WHERE project_id=$1 AND $3<=$5 AND key_id IN (SELECT id FROM revoked))
 SELECT id,revoked_at_ms FROM revoked`, r.projectID, enrollmentID, atMs, reason, nowMs).Scan(&out.KeyID, &out.StopsAtMs)
	switch {
	case err == nil:
		out.Changed = true
	case noRows(err):
		out, err = r.revocationThatMovedNoKey(ctx, tx, enrollmentID, reason, nowMs)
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
// key's time: the enrollment's key and the time it already stops at, or, for
// an enrollment with no key, the enrollment recorded as revoked at nowMs.
func (r *pgRepository) revocationThatMovedNoKey(ctx context.Context, tx pgx.Tx, enrollmentID, reason string, nowMs int64) (service.NonHumanIdentityKeyRevocation, error) {
	var out service.NonHumanIdentityKeyRevocation
	err := tx.QueryRow(ctx, `SELECT id,revoked_at_ms FROM non_human_identity_keys WHERE project_id=$1 AND enrollment_id=$2`, r.projectID, enrollmentID).Scan(&out.KeyID, &out.StopsAtMs)
	if !noRows(err) {
		return out, err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO non_human_identity_key_revoked_enrollments(project_id,enrollment_id,revoked_at_ms,revocation_reason) VALUES($1,$2,$3,$4) ON CONFLICT (project_id,enrollment_id) DO NOTHING`, r.projectID, enrollmentID, nowMs, reason)
	if err != nil {
		return out, err
	}
	out.Changed = tag.RowsAffected() == 1
	return out, nil
}

func (r *pgRepository) CreateNonHumanIdentityKeyChallenge(ctx context.Context, challenge *service.NonHumanIdentityKeyChallenge) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var revoked int64
	var registrarActive bool
	err = tx.QueryRow(ctx, `SELECT k.revoked_at_ms,`+nonHumanIdentityKeyRegistrarActive+` FROM non_human_identity_keys k WHERE k.project_id=$1 AND k.id=$2 FOR UPDATE OF k`, r.projectID, challenge.KeyID).Scan(&revoked, &registrarActive)
	if noRows(err) || err == nil && (!registrarActive || revoked != 0 && revoked <= challenge.CreatedAtMs) {
		return service.ErrUnauthenticated
	}
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `DELETE FROM non_human_identity_key_challenges WHERE project_id=$1 AND key_id=$2 AND expires_at_ms<=$3`, r.projectID, challenge.KeyID, challenge.CreatedAtMs); err != nil {
		return err
	}
	var count int
	if err = tx.QueryRow(ctx, `SELECT COUNT(*) FROM non_human_identity_key_challenges WHERE project_id=$1 AND key_id=$2`, r.projectID, challenge.KeyID).Scan(&count); err != nil {
		return err
	}
	if count >= service.MaxNonHumanIdentityKeyChallenges {
		return service.ErrNonHumanIdentityKeyChallengeLimit
	}
	if _, err = tx.Exec(ctx, `INSERT INTO non_human_identity_key_challenges(project_id,id,key_id,message,created_at_ms,expires_at_ms) VALUES($1,$2,$3,$4,$5,$6)`, r.projectID, challenge.ID, challenge.KeyID, challenge.Message, challenge.CreatedAtMs, challenge.ExpiresAtMs); err != nil {
		return wrapPgErr("CreateNonHumanIdentityKeyChallenge", err)
	}
	return tx.Commit(ctx)
}

func (r *pgRepository) GetNonHumanIdentityKeyChallenge(ctx context.Context, id string) (*service.NonHumanIdentityKeyChallenge, error) {
	var challenge service.NonHumanIdentityKeyChallenge
	err := r.pool.QueryRow(ctx, `SELECT id,key_id,message,created_at_ms,expires_at_ms FROM non_human_identity_key_challenges WHERE project_id=$1 AND id=$2`, r.projectID, id).Scan(&challenge.ID, &challenge.KeyID, &challenge.Message, &challenge.CreatedAtMs, &challenge.ExpiresAtMs)
	if noRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &challenge, nil
}

func (r *pgRepository) ConsumeNonHumanIdentityKeyChallenge(ctx context.Context, id, keyID string, now int64) (bool, int64, error) {
	var stopsAt int64
	err := r.pool.QueryRow(ctx, `DELETE FROM non_human_identity_key_challenges c USING non_human_identity_keys k WHERE c.project_id=$1 AND c.id=$2 AND c.key_id=$3 AND c.created_at_ms<=$4 AND c.expires_at_ms>$4 AND k.project_id=c.project_id AND k.id=c.key_id AND (k.revoked_at_ms=0 OR k.revoked_at_ms>$4) AND `+nonHumanIdentityKeyRegistrarActive+` RETURNING k.revoked_at_ms`, r.projectID, id, keyID, now).Scan(&stopsAt)
	if noRows(err) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, err
	}
	return true, stopsAt, nil
}

func (r *pgRepository) DeleteExpiredNonHumanIdentityKeyChallenges(ctx context.Context, before int64, limit int) error {
	if limit < 1 || limit > 10000 {
		return service.ErrInvalidArgument
	}
	_, err := r.pool.Exec(ctx, `DELETE FROM non_human_identity_key_challenges WHERE project_id=$1 AND id IN (SELECT id FROM non_human_identity_key_challenges WHERE project_id=$1 AND expires_at_ms<=$2 ORDER BY expires_at_ms,id LIMIT $3)`, r.projectID, before, limit)
	return err
}

func (r *pgRepository) DeleteNonHumanIdentityKeyApprovalsExpiredBefore(ctx context.Context, before int64, limit int) error {
	if limit < 1 || limit > 10000 {
		return service.ErrInvalidArgument
	}
	_, err := r.pool.Exec(ctx, `DELETE FROM non_human_identity_key_approvals WHERE project_id=$1 AND id IN (SELECT id FROM non_human_identity_key_approvals WHERE project_id=$1 AND expires_at_ms<=$2 ORDER BY expires_at_ms,id LIMIT $3)`, r.projectID, before, limit)
	return err
}

func (r *pgRepository) DeleteNonHumanIdentityKeysRevokedBefore(ctx context.Context, before int64, limit int) error {
	if limit < 1 || limit > 10000 {
		return service.ErrInvalidArgument
	}
	if _, err := r.pool.Exec(ctx, `DELETE FROM non_human_identity_keys WHERE project_id=$1 AND id IN (SELECT id FROM non_human_identity_keys WHERE project_id=$1 AND revoked_at_ms<>0 AND revoked_at_ms<$2 ORDER BY revoked_at_ms,id LIMIT $3)`, r.projectID, before, limit); err != nil {
		return err
	}
	_, err := r.pool.Exec(ctx, `DELETE FROM non_human_identity_key_revoked_enrollments WHERE project_id=$1 AND enrollment_id IN (SELECT enrollment_id FROM non_human_identity_key_revoked_enrollments WHERE project_id=$1 AND revoked_at_ms<$2 ORDER BY revoked_at_ms,enrollment_id LIMIT $3)`, r.projectID, before, limit)
	return err
}
