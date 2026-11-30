package sqlite

import (
	"context"

	"github.com/elloloop/identity/internal/service"
)

func (r *sqliteRepository) CreateNonHumanIdentity(ctx context.Context, request service.NonHumanIdentityCreation) (*service.User, bool, error) {
	if err := service.ValidateNonHumanIdentityCreation(request); err != nil {
		return nil, false, err
	}
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Become the SQLite writer before reading; a deferred read transaction
	// cannot safely upgrade after another writer commits the same retry key.
	if _, err = tx.Exec(ctx, `UPDATE users SET id=id WHERE project_id=$1 AND id=$2`, r.projectID, request.CallerID); err != nil {
		return nil, false, err
	}
	people := make(map[string]*service.User, 2)
	for _, id := range []string{request.CallerID, request.NonHumanIdentity.OwnerUserID} {
		human, readErr := scanUser(tx.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE project_id=$1 AND id=$2`, r.projectID, id))
		if readErr != nil && !noRows(readErr) {
			return nil, false, readErr
		}
		people[id] = human
	}

	if err = service.CheckNonHumanIdentityCreationAuthority(request, people[request.CallerID], people[request.NonHumanIdentity.OwnerUserID]); err != nil {
		return nil, false, err
	}
	if request.RequestID != "" {
		receipt := service.NonHumanIdentityCreationReceipt{CallerID: request.CallerID, RequestID: request.RequestID}
		const lookup = `SELECT fingerprint,non_human_identity_id,owner_id,invalidated FROM non_human_identity_creation_receipts WHERE project_id=$1 AND caller_id=$2 AND request_id=$3`
		err = tx.QueryRow(ctx, lookup, r.projectID, request.CallerID, request.RequestID).Scan(&receipt.Fingerprint, &receipt.NonHumanIdentityID, &receipt.OwnerID, &receipt.Invalidated)
		if err == nil {
			nonHumanIdentity, readErr := scanUser(tx.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE project_id=$1 AND id=$2`, r.projectID, receipt.NonHumanIdentityID))
			if readErr != nil && !noRows(readErr) {
				return nil, false, readErr
			}
			if err = service.CheckNonHumanIdentityCreationReplay(receipt, request, nonHumanIdentity); err != nil {
				return nil, false, err
			}
			if err = tx.Commit(ctx); err != nil {
				return nil, false, err
			}
			return nonHumanIdentity, false, nil
		}
		if !noRows(err) {
			return nil, false, err
		}
	}
	var count int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM users WHERE project_id=$1 AND identity_kind='non_human' AND owner_user_id<>'' AND owner_user_id=$2`, r.projectID, request.NonHumanIdentity.OwnerUserID).Scan(&count); err != nil {
		return nil, false, err
	}
	if count >= request.OwnerLimit {
		return nil, false, service.ErrNonHumanIdentityLimitReached
	}
	nonHumanIdentity := *request.NonHumanIdentity
	id, role, status := defaultNewUserFields(&nonHumanIdentity)
	if _, err = tx.Exec(ctx, insertUserQuery, insertUserArgs(r.projectID, id, role, status, &nonHumanIdentity)...); err != nil {
		return nil, false, wrapErr("create non-human identity subject", err)
	}
	if request.RequestID != "" {
		if _, err = tx.Exec(ctx, `INSERT INTO non_human_identity_creation_receipts(project_id,caller_id,request_id,fingerprint,non_human_identity_id,owner_id,invalidated) VALUES($1,$2,$3,$4,$5,$6,false)`, r.projectID, request.CallerID, request.RequestID, request.Fingerprint, id, nonHumanIdentity.OwnerUserID); err != nil {
			return nil, false, wrapErr("create non-human identity receipt", err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, false, err
	}
	nonHumanIdentity.ID = id
	return &nonHumanIdentity, true, nil
}

func (r *sqliteRepository) InvalidateCallerNonHumanIdentityCreations(ctx context.Context, callerID string) error {
	_, err := r.db.Exec(ctx, `UPDATE non_human_identity_creation_receipts SET invalidated=true WHERE project_id=$1 AND caller_id=$2`, r.projectID, callerID)
	return err
}
