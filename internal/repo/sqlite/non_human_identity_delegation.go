package sqlite

import (
	"context"
	"encoding/json"

	"github.com/elloloop/identity/internal/service"
)

var _ service.NonHumanIdentityDelegationRepository = (*sqliteRepository)(nil)

// nonHumanIdentityAuthorizationColumns are a grant's record and the keys
// stored beside it, which scanNonHumanIdentityAuthorization holds the record
// to (MatchesStoredKeys).
const nonHumanIdentityAuthorizationColumns = "data_json,revision,revoked_at_ms,owner_id,non_human_identity_id,human_sid"

func scanNonHumanIdentityAuthorization(row scanner) (*service.NonHumanIdentityAuthorization, error) {
	var encoded []byte
	var revision, revoked int64
	var ownerID, nonHumanIdentityID, humanSID string
	if err := row.Scan(&encoded, &revision, &revoked, &ownerID, &nonHumanIdentityID, &humanSID); err != nil {
		return nil, err
	}
	var out service.NonHumanIdentityAuthorization
	if err := json.Unmarshal(encoded, &out); err != nil {
		return nil, err
	}
	if err := out.MatchesStoredKeys(ownerID, nonHumanIdentityID, humanSID); err != nil {
		return nil, err
	}
	out.Revision = revision
	out.RevokedAtMs = revoked
	return &out, nil
}

func (r *sqliteRepository) CreateNonHumanIdentityAuthorization(ctx context.Context, request *service.NonHumanIdentityAuthorization) error {
	if err := service.ValidateNonHumanIdentityAuthorization(request); err != nil {
		return err
	}
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, "UPDATE oauth_clients SET id=id WHERE project_id=$1 AND id=$2", r.projectID, request.ClientID); err != nil {
		return err
	}
	client, err := scanOAuthClient(tx.QueryRow(ctx, `SELECT `+oauthClientColumns+` FROM oauth_clients WHERE project_id=$1 AND id=$2`, r.projectID, request.ClientID))
	if noRows(err) {
		return service.ErrPermissionDenied
	}
	if err != nil {
		return err
	}
	if client.ConsentRevision != request.ClientRevision || client.ValidateOAuthRequest(request.RedirectURI, request.Resource, request.Scopes, service.OAuthGrantAuthorizationCode) != nil {
		return service.ErrPermissionDenied
	}
	data, err := json.Marshal(request)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO non_human_identity_authorizations(project_id,id,client_id,data_json,revision,expires_at_ms) VALUES($1,$2,$3,$4,$5,$6)`, r.projectID, request.ID, request.ClientID, string(data), request.Revision, request.ExpiresAtMs)
	if err != nil {
		return wrapErr("CreateNonHumanIdentityAuthorization", err)
	}
	return tx.Commit(ctx)
}

func (r *sqliteRepository) GetNonHumanIdentityAuthorization(ctx context.Context, id string) (*service.NonHumanIdentityAuthorization, error) {
	out, err := scanNonHumanIdentityAuthorization(r.db.QueryRow(ctx, `SELECT `+nonHumanIdentityAuthorizationColumns+` FROM non_human_identity_authorizations WHERE project_id=$1 AND id=$2`, r.projectID, id))
	if noRows(err) {
		return nil, nil
	}
	return out, wrapErr("GetNonHumanIdentityAuthorization", err)
}

func (r *sqliteRepository) FindNonHumanIdentityAuthorizationByCode(ctx context.Context, hash string) (*service.NonHumanIdentityAuthorization, error) {
	out, err := scanNonHumanIdentityAuthorization(r.db.QueryRow(ctx, `SELECT `+nonHumanIdentityAuthorizationColumns+` FROM non_human_identity_authorizations WHERE project_id=$1 AND code_hash=$2 AND code_hash<>''`, r.projectID, hash))
	if noRows(err) {
		return nil, nil
	}
	return out, wrapErr("FindNonHumanIdentityAuthorizationByCode", err)
}

func (r *sqliteRepository) FindNonHumanIdentityAuthorizationByRefresh(ctx context.Context, hash string) (*service.NonHumanIdentityAuthorization, error) {
	out, err := scanNonHumanIdentityAuthorization(r.db.QueryRow(ctx, `SELECT a.data_json,a.revision,a.revoked_at_ms,a.owner_id,a.non_human_identity_id,a.human_sid FROM non_human_identity_authorizations a JOIN non_human_identity_delegation_refresh_tokens t ON t.project_id=a.project_id AND t.authorization_id=a.id WHERE a.project_id=$1 AND t.token_hash=$2`, r.projectID, hash))
	if noRows(err) {
		return nil, nil
	}
	return out, wrapErr("FindNonHumanIdentityAuthorizationByRefresh", err)
}

func (r *sqliteRepository) NonHumanIdentityDelegationAuthority(ctx context.Context, owner, nonHumanIdentity, sid, client string) (service.NonHumanIdentityDelegationAuthority, error) {
	var a service.NonHumanIdentityDelegationAuthority
	var err error
	a.Owner, err = r.GetUser(ctx, owner)
	if err != nil {
		return a, err
	}
	if nonHumanIdentity != "" {
		a.NonHumanIdentity, err = r.GetUser(ctx, nonHumanIdentity)
		if err != nil {
			return a, err
		}
	}
	a.HumanSession, err = r.GetSessionBySid(ctx, sid)
	if err != nil {
		return a, err
	}
	a.Client, err = r.GetOAuthClient(ctx, client)
	if err != nil {
		return a, err
	}
	guardians, err := r.ListGuardiansOfChild(ctx, owner, 1, 0)
	a.HasGuardian = len(guardians) > 0
	return a, err
}

func (r *sqliteRepository) nonHumanIdentityDelegationLockedAuthority(ctx context.Context, tx *tx, owner, nonHumanIdentity, sid, client string) (service.NonHumanIdentityDelegationAuthority, error) {
	var a service.NonHumanIdentityDelegationAuthority
	var err error
	a.Owner, err = scanUser(tx.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE project_id=$1 AND id=$2`, r.projectID, owner))
	if noRows(err) {
		return a, nil
	}
	if err != nil {
		return a, err
	}
	guardians, err := tx.Query(ctx, `SELECT guardian_user_id FROM guardian_edges WHERE project_id=$1 AND child_user_id=$2 ORDER BY guardian_user_id`, r.projectID, owner)
	if err != nil {
		return a, err
	}
	for guardians.Next() {
		a.HasGuardian = true
		var guardian string
		if err = guardians.Scan(&guardian); err != nil {
			guardians.Close()
			return a, err
		}
	}
	err = guardians.Err()
	guardians.Close()
	if err != nil {
		return a, err
	}
	if nonHumanIdentity != "" {
		a.NonHumanIdentity, err = scanUser(tx.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE project_id=$1 AND id=$2`, r.projectID, nonHumanIdentity))
		if noRows(err) {
			return a, nil
		}
		if err != nil {
			return a, err
		}
	}
	a.Client, err = scanOAuthClient(tx.QueryRow(ctx, `SELECT `+oauthClientColumns+` FROM oauth_clients WHERE project_id=$1 AND id=$2`, r.projectID, client))
	if noRows(err) {
		return a, nil
	}
	if err != nil {
		return a, err
	}
	a.HumanSession, err = scanSession(tx.QueryRow(ctx, `SELECT `+sessionColumns+` FROM sessions WHERE project_id=$1 AND sid=$2`, r.projectID, sid))
	if noRows(err) {
		return a, nil
	}
	return a, err
}

func (r *sqliteRepository) MutateNonHumanIdentityAuthorization(ctx context.Context, id string, m service.NonHumanIdentityDelegationMutation) (*service.NonHumanIdentityAuthorization, error) {
	initial, err := r.GetNonHumanIdentityAuthorization(ctx, id)
	if err != nil {
		return nil, err
	}
	if initial == nil {
		return nil, service.ErrNonHumanIdentityDelegationGrant
	}
	owner, nonHumanIdentity, sid := initial.OwnerID, initial.NonHumanIdentityID, initial.HumanSID
	if m.Operation == service.NonHumanIdentityDelegationApprove || m.Operation == service.NonHumanIdentityDelegationDeny {
		owner, nonHumanIdentity, sid = m.OwnerID, m.NonHumanIdentityID, m.HumanSID
	}
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if m.Operation != service.NonHumanIdentityDelegationValidate {
		if _, err = tx.Exec(ctx, "UPDATE users SET id=id WHERE project_id=$1 AND id=$2", r.projectID, owner); err != nil {
			return nil, err
		}
	}
	authority, err := r.nonHumanIdentityDelegationLockedAuthority(ctx, tx, owner, nonHumanIdentity, sid, initial.ClientID)
	if err != nil {
		return nil, err
	}
	current, err := scanNonHumanIdentityAuthorization(tx.QueryRow(ctx, `SELECT `+nonHumanIdentityAuthorizationColumns+` FROM non_human_identity_authorizations WHERE project_id=$1 AND id=$2`, r.projectID, id))
	if noRows(err) {
		return nil, service.ErrNonHumanIdentityDelegationGrant
	}
	if err != nil {
		return nil, err
	}
	var refresh *service.NonHumanIdentityDelegationRefresh
	if m.RefreshHash != "" {
		refresh = &service.NonHumanIdentityDelegationRefresh{}
		err = tx.QueryRow(ctx, `SELECT token_hash,authorization_id,expires_at_ms,consumed_at_ms FROM non_human_identity_delegation_refresh_tokens WHERE project_id=$1 AND token_hash=$2`, r.projectID, m.RefreshHash).Scan(&refresh.Hash, &refresh.AuthorizationID, &refresh.ExpiresAtMs, &refresh.ConsumedAtMs)
		if noRows(err) {
			refresh = nil
		} else if err != nil {
			return nil, err
		}
	}
	next, applyErr := service.ApplyNonHumanIdentityDelegationMutation(current, authority, refresh, m)
	if next == nil {
		return nil, applyErr
	}
	if m.Operation == service.NonHumanIdentityDelegationValidate {
		return next, nil
	}
	data, err := json.Marshal(next)
	if err != nil {
		return nil, err
	}
	_, err = tx.Exec(ctx, `UPDATE non_human_identity_authorizations SET owner_id=$3,non_human_identity_id=$4,human_sid=$5,code_hash=$6,data_json=$7,revision=$8,revoked_at_ms=$9,expires_at_ms=$10 WHERE project_id=$1 AND id=$2`, r.projectID, id, next.OwnerID, next.NonHumanIdentityID, next.HumanSID, next.CodeHash, string(data), next.Revision, next.RevokedAtMs, max(next.ExpiresAtMs, next.GrantExpiresAtMs))
	if err != nil {
		return nil, wrapErr("MutateNonHumanIdentityAuthorization", err)
	}
	if applyErr == nil && m.Operation == service.NonHumanIdentityDelegationRotate {
		_, err = tx.Exec(ctx, `UPDATE non_human_identity_delegation_refresh_tokens SET consumed_at_ms=$3 WHERE project_id=$1 AND token_hash=$2 AND consumed_at_ms=0`, r.projectID, m.RefreshHash, m.AtMs)
		if err != nil {
			return nil, err
		}
	}
	if applyErr == nil && m.NextRefreshHash != "" {
		_, err = tx.Exec(ctx, `INSERT INTO non_human_identity_delegation_refresh_tokens(project_id,token_hash,authorization_id,expires_at_ms) VALUES($1,$2,$3,$4)`, r.projectID, m.NextRefreshHash, id, m.RefreshExpiresAtMs)
		if err != nil {
			return nil, wrapErr("MutateNonHumanIdentityAuthorization", err)
		}
	}
	if applyErr == nil && m.RecordsActivity() {
		// The throttle is in the WHERE: a state written within the interval is left
		// alone, so a busy grant does not rewrite the identity's state on every
		// refresh.
		_, err = tx.Exec(ctx, `INSERT INTO non_human_identity_states(project_id,identity_id,last_active_at_ms) VALUES($1,$2,$3)
 ON CONFLICT (project_id,identity_id) DO UPDATE SET last_active_at_ms=excluded.last_active_at_ms
 WHERE non_human_identity_states.last_active_at_ms<=excluded.last_active_at_ms-$4`, r.projectID, next.NonHumanIdentityID, m.AtMs, m.ActivityIntervalMs)
		if err != nil {
			return nil, wrapErr("MutateNonHumanIdentityAuthorization", err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	return next, applyErr
}

func (r *sqliteRepository) ListNonHumanIdentityAuthorizations(ctx context.Context, owner, after string, limit int) ([]*service.NonHumanIdentityAuthorization, error) {
	if owner == "" || limit < 1 || limit > service.MaxNonHumanIdentityDelegationListLimit {
		return nil, service.ErrInvalidArgument
	}
	rows, err := r.db.Query(ctx, `SELECT `+nonHumanIdentityAuthorizationColumns+` FROM non_human_identity_authorizations WHERE project_id=$1 AND owner_id=$2 AND id COLLATE BINARY>$3 ORDER BY id COLLATE BINARY ASC LIMIT $4`, r.projectID, owner, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*service.NonHumanIdentityAuthorization, 0)
	for rows.Next() {
		record, err := scanNonHumanIdentityAuthorization(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, record)
	}
	return out, rows.Err()
}

func (r *sqliteRepository) DeleteExpiredNonHumanIdentityAuthorizations(ctx context.Context, beforeMs int64, limit int) error {
	if limit < 1 || limit > service.MaxUserListLimit {
		return service.ErrInvalidArgument
	}
	_, err := r.db.Exec(ctx, `DELETE FROM non_human_identity_authorizations WHERE project_id=$1 AND id IN(SELECT id FROM non_human_identity_authorizations WHERE project_id=$1 AND expires_at_ms>0 AND expires_at_ms<$2 ORDER BY expires_at_ms,id LIMIT $3)`, r.projectID, beforeMs, limit)
	return err
}
