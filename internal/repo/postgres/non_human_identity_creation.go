package postgres

import (
	"context"
	"sort"

	"github.com/elloloop/identity/internal/service"
)

func (r *pgRepository) CreateNonHumanIdentity(ctx context.Context, request service.NonHumanIdentityCreation) (*service.User, bool, error) {
	if err := service.ValidateNonHumanIdentityCreation(request); err != nil {
		return nil, false, err
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// A row lock serializes retries by caller and creations against the same
	// owner, across replicas. Stable ordering avoids opposite-owner deadlocks.
	ids := []string{request.CallerID, request.NonHumanIdentity.OwnerUserID}
	sort.Strings(ids)
	people := make(map[string]*service.User, 2)
	for _, id := range ids {
		if people[id] != nil {
			continue
		}
		human, readErr := scanUser(tx.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE project_id=$1 AND id=$2 FOR UPDATE`, r.projectID, id))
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
			nonHumanIdentity, readErr := scanUser(tx.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE project_id=$1 AND id=$2 FOR UPDATE`, r.projectID, receipt.NonHumanIdentityID))
			if readErr != nil && !noRows(readErr) {
				return nil, false, readErr
			}
			// A concurrent lifecycle writer may have invalidated the receipt while
			// we waited for the subject lock; read its committed tombstone again.
			if err = tx.QueryRow(ctx, lookup, r.projectID, request.CallerID, request.RequestID).Scan(&receipt.Fingerprint, &receipt.NonHumanIdentityID, &receipt.OwnerID, &receipt.Invalidated); err != nil {
				return nil, false, err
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
		return nil, false, wrapPgErr("create non-human identity subject", err)
	}
	if request.RequestID != "" {
		if _, err = tx.Exec(ctx, `INSERT INTO non_human_identity_creation_receipts(project_id,caller_id,request_id,fingerprint,non_human_identity_id,owner_id,invalidated) VALUES($1,$2,$3,$4,$5,$6,false)`, r.projectID, request.CallerID, request.RequestID, request.Fingerprint, id, nonHumanIdentity.OwnerUserID); err != nil {
			return nil, false, wrapPgErr("create non-human identity receipt", err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, false, err
	}
	nonHumanIdentity.ID = id
	return &nonHumanIdentity, true, nil
}

func (r *pgRepository) InvalidateCallerNonHumanIdentityCreations(ctx context.Context, callerID string) error {
	_, err := r.pool.Exec(ctx, `UPDATE non_human_identity_creation_receipts SET invalidated=true WHERE project_id=$1 AND caller_id=$2`, r.projectID, callerID)
	return err
}
