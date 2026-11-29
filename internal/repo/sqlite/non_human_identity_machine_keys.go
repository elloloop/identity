package sqlite

import (
	"context"
	"encoding/json"

	"github.com/elloloop/identity/internal/service"
)

func (r *sqliteRepository) GetNonHumanIdentityMachineDelegation(ctx context.Context, machine, nonHumanIdentity string) (*service.NonHumanIdentityAuthorization, error) {
	grant, err := scanNonHumanIdentityAuthorization(r.db.QueryRow(ctx, `SELECT `+nonHumanIdentityAuthorizationColumns+` FROM non_human_identity_authorizations WHERE project_id=$1 AND machine_id=$2 AND non_human_identity_id=$3`, r.projectID, machine, nonHumanIdentity))
	if noRows(err) {
		return nil, nil
	}
	return grant, err
}

func (r *sqliteRepository) CreateNonHumanIdentityMachineChallenge(ctx context.Context, input *service.NonHumanIdentityMachineChallenge) error {
	if !service.ValidNonHumanIdentityMachineChallenge(input) {
		return service.ErrInvalidArgument
	}
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, "UPDATE non_human_identity_machines SET id=id WHERE project_id=$1 AND id=$2", r.projectID, input.MachineID); err != nil {
		return err
	}
	var revoked int64
	err = tx.QueryRow(ctx, `SELECT revoked_at_ms FROM non_human_identity_machines WHERE project_id=$1 AND id=$2`, r.projectID, input.MachineID).Scan(&revoked)
	if noRows(err) {
		return service.ErrNonHumanIdentityOAuthGrant
	}
	if err != nil {
		return err
	}
	if revoked != 0 {
		return service.ErrNonHumanIdentityOAuthGrant
	}
	if _, err = tx.Exec(ctx, `DELETE FROM non_human_identity_machine_challenges WHERE project_id=$1 AND machine_id=$2 AND expires_at_ms<=$3`, r.projectID, input.MachineID, input.CreatedAtMs); err != nil {
		return err
	}
	var count int
	if err = tx.QueryRow(ctx, `SELECT COUNT(*) FROM non_human_identity_machine_challenges WHERE project_id=$1 AND machine_id=$2`, r.projectID, input.MachineID).Scan(&count); err != nil {
		return err
	}
	if count >= service.MaxNonHumanIdentityMachineChallenges {
		return service.ErrNonHumanIdentityMachineChallengeLimit
	}
	data, err := json.Marshal(input)
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO non_human_identity_machine_challenges(project_id,id,machine_id,data_json,created_at_ms,expires_at_ms) VALUES($1,$2,$3,$4,$5,$6)`, r.projectID, input.ID, input.MachineID, string(data), input.CreatedAtMs, input.ExpiresAtMs); err != nil {
		return wrapErr("CreateNonHumanIdentityMachineChallenge", err)
	}
	return tx.Commit(ctx)
}

func (r *sqliteRepository) GetNonHumanIdentityMachineChallenge(ctx context.Context, id string) (*service.NonHumanIdentityMachineChallenge, error) {
	var data []byte
	err := r.db.QueryRow(ctx, `SELECT data_json FROM non_human_identity_machine_challenges WHERE project_id=$1 AND id=$2`, r.projectID, id).Scan(&data)
	if noRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var challenge service.NonHumanIdentityMachineChallenge
	if err = json.Unmarshal(data, &challenge); err != nil {
		return nil, err
	}
	return &challenge, nil
}

func (r *sqliteRepository) ConsumeNonHumanIdentityMachineChallenge(ctx context.Context, id string, now int64) (bool, error) {
	tag, err := r.db.Exec(ctx, `DELETE FROM non_human_identity_machine_challenges WHERE project_id=$1 AND id=$2 AND created_at_ms<=$3 AND expires_at_ms>$3`, r.projectID, id, now)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (r *sqliteRepository) DeleteExpiredNonHumanIdentityMachineChallenges(ctx context.Context, before int64, limit int) error {
	if limit < 1 || limit > 10000 {
		return service.ErrInvalidArgument
	}
	_, err := r.db.Exec(ctx, `DELETE FROM non_human_identity_machine_challenges WHERE project_id=$1 AND id IN (SELECT id FROM non_human_identity_machine_challenges WHERE project_id=$1 AND expires_at_ms<=$2 ORDER BY expires_at_ms,id LIMIT $3)`, r.projectID, before, limit)
	return err
}
