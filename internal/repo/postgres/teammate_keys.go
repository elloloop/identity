package postgres

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/elloloop/identity/internal/service"
)

const teammateKeyColumns = `id,claim_id,teammate_id,company_id,workstation_id,public_key,algorithm,grant_id,owner_user_id,teammate_owner_id,registrar_credential_id,created_at_ms,revoked_at_ms,revocation_reason`

// teammateKeyRegistrarActive holds for the teammate_keys row aliased k while
// the credential that registered it is active: a key registered by a
// credential that is revoked, or gone, works for nothing.
const teammateKeyRegistrarActive = `EXISTS (SELECT 1 FROM project_credentials pc WHERE pc.id=k.registrar_credential_id AND pc.project_id=k.project_id AND pc.status='` + credentialStatusActive + `')`

func scanTeammateKey(row pgx.Row) (*service.TeammateKey, error) {
	var key service.TeammateKey
	err := row.Scan(&key.ID, &key.ClaimID, &key.TeammateID, &key.CompanyID, &key.WorkstationID, &key.PublicKey, &key.Algorithm, &key.GrantID, &key.OwnerUserID, &key.TeammateOwnerID, &key.RegistrarCredentialID, &key.CreatedAtMs, &key.RevokedAtMs, &key.RevocationReason)
	if err != nil {
		return nil, err
	}
	return &key, nil
}

// teammateClaimLockKey serialises registering and revoking one claim, so a
// claim revoked before it has a key can never gain one.
func teammateClaimLockKey(projectID, claimID string) string {
	return advisoryKey("teammate_claim", projectID, claimID)
}

func (r *pgRepository) CreateHireGrant(ctx context.Context, grant *service.HireGrant) error {
	_, err := r.pool.Exec(ctx, `INSERT INTO hire_grants(project_id,id,owner_user_id,teammate_owner_id,teammate_id,placement_id,company_id,created_at_ms,expires_at_ms) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, r.projectID, grant.ID, grant.OwnerUserID, grant.TeammateOwnerID, grant.TeammateID, grant.PlacementID, grant.CompanyID, grant.CreatedAtMs, grant.ExpiresAtMs)
	return wrapPgErr("CreateHireGrant", err)
}

// RegisterTeammateKey holds the claim's lock from its first read to its
// commit, so a concurrent registration of the same claim waits and then
// finds the key stored, and a concurrent revocation runs wholly before or
// after it. A claim that already has a key leaves the grant unused.
func (r *pgRepository) RegisterTeammateKey(ctx context.Context, key *service.TeammateKey, placementID string) (*service.TeammateKey, error) {
	const op = "RegisterTeammateKey"
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err = lockXact(ctx, tx, op, teammateClaimLockKey(r.projectID, key.ClaimID)); err != nil {
		return nil, err
	}
	stored, err := scanTeammateKey(tx.QueryRow(ctx, `SELECT `+teammateKeyColumns+` FROM teammate_keys WHERE project_id=$1 AND claim_id=$2`, r.projectID, key.ClaimID))
	if err == nil {
		return stored, nil
	}
	if !noRows(err) {
		return nil, wrapPgErr(op, err)
	}
	var revoked bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM revoked_teammate_claims WHERE project_id=$1 AND claim_id=$2)`, r.projectID, key.ClaimID).Scan(&revoked); err != nil {
		return nil, wrapPgErr(op, err)
	}
	if revoked {
		return nil, service.ErrTeammateClaimRevoked
	}

	registered := *key
	registered.RevokedAtMs, registered.RevocationReason = 0, ""
	// teammate_owner_id<>'' keeps a grant made before owners were recorded
	// from matching a teammate that has none.
	err = tx.QueryRow(ctx, `UPDATE hire_grants SET used_at_ms=$3,used_claim_id=$4 WHERE project_id=$1 AND id=$2 AND used_claim_id='' AND expires_at_ms>$3 AND teammate_id=$5 AND teammate_owner_id=$6 AND teammate_owner_id<>'' AND placement_id=$7 AND company_id=$8 RETURNING owner_user_id`,
		r.projectID, key.GrantID, key.CreatedAtMs, key.ClaimID, key.TeammateID, key.TeammateOwnerID, placementID, key.CompanyID).Scan(&registered.OwnerUserID)
	if noRows(err) {
		return nil, service.ErrHireGrantRefused
	}
	if err != nil {
		return nil, wrapPgErr(op, err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO teammate_keys(project_id,`+teammateKeyColumns+`) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,0,'')`,
		r.projectID, registered.ID, registered.ClaimID, registered.TeammateID, registered.CompanyID, registered.WorkstationID, registered.PublicKey, registered.Algorithm, registered.GrantID, registered.OwnerUserID, registered.TeammateOwnerID, registered.RegistrarCredentialID, registered.CreatedAtMs); err != nil {
		return nil, wrapPgErr(op, err)
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, wrapPgErr(op, err)
	}
	return &registered, nil
}

func (r *pgRepository) GetTeammateKey(ctx context.Context, id string) (*service.TeammateKey, error) {
	key, err := scanTeammateKey(r.pool.QueryRow(ctx, `SELECT `+teammateKeyColumns+` FROM teammate_keys WHERE project_id=$1 AND id=$2`, r.projectID, id))
	if noRows(err) {
		return nil, nil
	}
	return key, err
}

func (r *pgRepository) ListTeammateKeys(ctx context.Context, teammateID, after string, limit int) ([]*service.TeammateKey, error) {
	if teammateID == "" || limit < 1 || limit > service.MaxTeammateKeyListLimit {
		return nil, service.ErrInvalidArgument
	}
	rows, err := r.pool.Query(ctx, `SELECT `+teammateKeyColumns+` FROM teammate_keys WHERE project_id=$1 AND teammate_id=$2 AND id>$3 ORDER BY id LIMIT $4`, r.projectID, teammateID, after, limit)
	if err != nil {
		return nil, wrapPgErr("ListTeammateKeys", err)
	}
	defer rows.Close()
	keys := make([]*service.TeammateKey, 0)
	for rows.Next() {
		key, err := scanTeammateKey(rows)
		if err != nil {
			return nil, wrapPgErr("ListTeammateKeys", err)
		}
		keys = append(keys, key)
	}
	return keys, wrapPgErr("ListTeammateKeys", rows.Err())
}

func (r *pgRepository) RevokeTeammateKey(ctx context.Context, claimID, reason string, atMs, nowMs int64) (service.TeammateKeyRevocation, error) {
	const op = "RevokeTeammateKey"
	var out service.TeammateKeyRevocation
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err = lockXact(ctx, tx, op, teammateClaimLockKey(r.projectID, claimID)); err != nil {
		return out, err
	}
	err = tx.QueryRow(ctx, `WITH revoked AS (UPDATE teammate_keys SET revoked_at_ms=$3,revocation_reason=$4 WHERE project_id=$1 AND claim_id=$2 AND (revoked_at_ms=0 OR revoked_at_ms>$3) RETURNING id,revoked_at_ms)
 , cleared AS (DELETE FROM teammate_key_challenges WHERE project_id=$1 AND $3<=$5 AND key_id IN (SELECT id FROM revoked))
 SELECT id,revoked_at_ms FROM revoked`, r.projectID, claimID, atMs, reason, nowMs).Scan(&out.KeyID, &out.StopsAtMs)
	switch {
	case err == nil:
		out.Changed = true
	case noRows(err):
		out, err = r.revocationThatMovedNoKey(ctx, tx, claimID, reason, nowMs)
	}
	if err != nil {
		return service.TeammateKeyRevocation{}, wrapPgErr(op, err)
	}
	if err = tx.Commit(ctx); err != nil {
		return service.TeammateKeyRevocation{}, wrapPgErr(op, err)
	}
	return out, nil
}

// revocationThatMovedNoKey is the outcome of a revocation that changed no
// key's time: the claim's key and the time it already stops at, or, for a
// claim with no key, the claim recorded as revoked at nowMs.
func (r *pgRepository) revocationThatMovedNoKey(ctx context.Context, tx pgx.Tx, claimID, reason string, nowMs int64) (service.TeammateKeyRevocation, error) {
	var out service.TeammateKeyRevocation
	err := tx.QueryRow(ctx, `SELECT id,revoked_at_ms FROM teammate_keys WHERE project_id=$1 AND claim_id=$2`, r.projectID, claimID).Scan(&out.KeyID, &out.StopsAtMs)
	if !noRows(err) {
		return out, err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO revoked_teammate_claims(project_id,claim_id,revoked_at_ms,revocation_reason) VALUES($1,$2,$3,$4) ON CONFLICT (project_id,claim_id) DO NOTHING`, r.projectID, claimID, nowMs, reason)
	if err != nil {
		return out, err
	}
	out.Changed = tag.RowsAffected() == 1
	return out, nil
}

func (r *pgRepository) CreateTeammateKeyChallenge(ctx context.Context, challenge *service.TeammateKeyChallenge) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var revoked int64
	var registrarActive bool
	err = tx.QueryRow(ctx, `SELECT k.revoked_at_ms,`+teammateKeyRegistrarActive+` FROM teammate_keys k WHERE k.project_id=$1 AND k.id=$2 FOR UPDATE OF k`, r.projectID, challenge.KeyID).Scan(&revoked, &registrarActive)
	if noRows(err) || err == nil && (!registrarActive || revoked != 0 && revoked <= challenge.CreatedAtMs) {
		return service.ErrUnauthenticated
	}
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `DELETE FROM teammate_key_challenges WHERE project_id=$1 AND key_id=$2 AND expires_at_ms<=$3`, r.projectID, challenge.KeyID, challenge.CreatedAtMs); err != nil {
		return err
	}
	var count int
	if err = tx.QueryRow(ctx, `SELECT COUNT(*) FROM teammate_key_challenges WHERE project_id=$1 AND key_id=$2`, r.projectID, challenge.KeyID).Scan(&count); err != nil {
		return err
	}
	if count >= service.MaxTeammateKeyChallenges {
		return service.ErrTeammateKeyChallengeLimit
	}
	if _, err = tx.Exec(ctx, `INSERT INTO teammate_key_challenges(project_id,id,key_id,message,created_at_ms,expires_at_ms) VALUES($1,$2,$3,$4,$5,$6)`, r.projectID, challenge.ID, challenge.KeyID, challenge.Message, challenge.CreatedAtMs, challenge.ExpiresAtMs); err != nil {
		return wrapPgErr("CreateTeammateKeyChallenge", err)
	}
	return tx.Commit(ctx)
}

func (r *pgRepository) GetTeammateKeyChallenge(ctx context.Context, id string) (*service.TeammateKeyChallenge, error) {
	var challenge service.TeammateKeyChallenge
	err := r.pool.QueryRow(ctx, `SELECT id,key_id,message,created_at_ms,expires_at_ms FROM teammate_key_challenges WHERE project_id=$1 AND id=$2`, r.projectID, id).Scan(&challenge.ID, &challenge.KeyID, &challenge.Message, &challenge.CreatedAtMs, &challenge.ExpiresAtMs)
	if noRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &challenge, nil
}

func (r *pgRepository) ConsumeTeammateKeyChallenge(ctx context.Context, id, keyID string, now int64) (bool, int64, error) {
	var stopsAt int64
	err := r.pool.QueryRow(ctx, `DELETE FROM teammate_key_challenges c USING teammate_keys k WHERE c.project_id=$1 AND c.id=$2 AND c.key_id=$3 AND c.created_at_ms<=$4 AND c.expires_at_ms>$4 AND k.project_id=c.project_id AND k.id=c.key_id AND (k.revoked_at_ms=0 OR k.revoked_at_ms>$4) AND `+teammateKeyRegistrarActive+` RETURNING k.revoked_at_ms`, r.projectID, id, keyID, now).Scan(&stopsAt)
	if noRows(err) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, err
	}
	return true, stopsAt, nil
}

func (r *pgRepository) DeleteExpiredTeammateKeyChallenges(ctx context.Context, before int64, limit int) error {
	if limit < 1 || limit > 10000 {
		return service.ErrInvalidArgument
	}
	_, err := r.pool.Exec(ctx, `DELETE FROM teammate_key_challenges WHERE project_id=$1 AND id IN (SELECT id FROM teammate_key_challenges WHERE project_id=$1 AND expires_at_ms<=$2 ORDER BY expires_at_ms,id LIMIT $3)`, r.projectID, before, limit)
	return err
}

func (r *pgRepository) DeleteHireGrantsExpiredBefore(ctx context.Context, before int64, limit int) error {
	if limit < 1 || limit > 10000 {
		return service.ErrInvalidArgument
	}
	_, err := r.pool.Exec(ctx, `DELETE FROM hire_grants WHERE project_id=$1 AND id IN (SELECT id FROM hire_grants WHERE project_id=$1 AND expires_at_ms<=$2 ORDER BY expires_at_ms,id LIMIT $3)`, r.projectID, before, limit)
	return err
}

func (r *pgRepository) DeleteTeammateKeysRevokedBefore(ctx context.Context, before int64, limit int) error {
	if limit < 1 || limit > 10000 {
		return service.ErrInvalidArgument
	}
	if _, err := r.pool.Exec(ctx, `DELETE FROM teammate_keys WHERE project_id=$1 AND id IN (SELECT id FROM teammate_keys WHERE project_id=$1 AND revoked_at_ms<>0 AND revoked_at_ms<$2 ORDER BY revoked_at_ms,id LIMIT $3)`, r.projectID, before, limit); err != nil {
		return err
	}
	_, err := r.pool.Exec(ctx, `DELETE FROM revoked_teammate_claims WHERE project_id=$1 AND claim_id IN (SELECT claim_id FROM revoked_teammate_claims WHERE project_id=$1 AND revoked_at_ms<$2 ORDER BY revoked_at_ms,claim_id LIMIT $3)`, r.projectID, before, limit)
	return err
}
