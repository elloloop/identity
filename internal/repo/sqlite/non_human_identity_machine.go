package sqlite

import (
	"context"
	"encoding/json"

	"github.com/elloloop/identity/internal/service"
)

var _ service.NonHumanIdentityMachineRepository = (*sqliteRepository)(nil)

const nonHumanIdentityMachineColumns = "data_json,revision,revoked_at_ms"

func scanNonHumanIdentityMachine(row interface{ Scan(...any) error }) (*service.NonHumanIdentityMachine, error) {
	var data []byte
	var revision, revoked int64
	if err := row.Scan(&data, &revision, &revoked); err != nil {
		return nil, err
	}
	var m service.NonHumanIdentityMachine
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	m.Revision, m.RevokedAtMs = revision, revoked
	return &m, nil
}

func (r *sqliteRepository) GetNonHumanIdentityMachine(ctx context.Context, id string) (*service.NonHumanIdentityMachine, error) {
	m, err := scanNonHumanIdentityMachine(r.db.QueryRow(ctx, `SELECT `+nonHumanIdentityMachineColumns+` FROM non_human_identity_machines WHERE project_id=$1 AND id=$2`, r.projectID, id))
	if noRows(err) {
		return nil, nil
	}
	return m, wrapErr("GetNonHumanIdentityMachine", err)
}

func (r *sqliteRepository) CreateNonHumanIdentityMachine(ctx context.Context, input *service.NonHumanIdentityMachine, fingerprint string) (*service.NonHumanIdentityMachine, error) {
	if err := service.ValidateNonHumanIdentityMachine(input); err != nil {
		return nil, err
	}
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, "UPDATE users SET id=id WHERE project_id=$1 AND id=$2", r.projectID, input.OwnerID); err != nil {
		return nil, err
	}
	a, err := r.nonHumanIdentityOAuthLockedAuthority(ctx, tx, input.OwnerID, "", input.RegistrationSID, input.ClientID)
	if err != nil {
		return nil, err
	}
	if !a.ValidMachineRegistration(input) || a.Fingerprint() != fingerprint {
		return nil, service.ErrNonHumanIdentityOAuthGrant
	}
	current, err := scanNonHumanIdentityMachine(tx.QueryRow(ctx, `SELECT `+nonHumanIdentityMachineColumns+` FROM non_human_identity_machines WHERE project_id=$1 AND id=$2`, r.projectID, input.ID))
	if err != nil && !noRows(err) {
		return nil, err
	}
	if current != nil {
		var data []byte
		if err = tx.QueryRow(ctx, `SELECT registration_json FROM non_human_identity_machines WHERE project_id=$1 AND id=$2`, r.projectID, input.ID).Scan(&data); err != nil {
			return nil, err
		}
		var original service.NonHumanIdentityMachine
		if err = json.Unmarshal(data, &original); err != nil {
			return nil, err
		}
		if service.SameNonHumanIdentityMachineRegistration(&original, input) {
			return current, tx.Commit(ctx)
		}
		// A revoked registration is replaced when the same owner registers the
		// installation again with a key it has never held
		// (service.RenewedNonHumanIdentityMachine).
		renewed, renewErr := service.RenewedNonHumanIdentityMachine(current, input)
		if renewErr != nil {
			return nil, renewErr
		}
		return r.replaceRevokedNonHumanIdentityMachine(ctx, tx, current, renewed, input)
	}
	data, err := json.Marshal(input)
	if err != nil {
		return nil, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO non_human_identity_machines(project_id,id,owner_id,client_id,data_json,registration_json,revision,revoked_at_ms) VALUES($1,$2,$3,$4,$5,$5,$6,$7)`, r.projectID, input.ID, input.OwnerID, input.ClientID, string(data), input.Revision, input.RevokedAtMs)
	if err != nil {
		return nil, wrapErr("CreateNonHumanIdentityMachine", err)
	}
	return input.Clone(), tx.Commit(ctx)
}

func (r *sqliteRepository) ListNonHumanIdentityMachines(ctx context.Context, owner, after string, limit int) ([]*service.NonHumanIdentityMachine, error) {
	if owner == "" || limit < 1 || limit > service.MaxNonHumanIdentityOAuthListLimit {
		return nil, service.ErrInvalidArgument
	}
	rows, err := r.db.Query(ctx, `SELECT `+nonHumanIdentityMachineColumns+` FROM non_human_identity_machines WHERE project_id=$1 AND owner_id=$2 AND id COLLATE BINARY>$3 ORDER BY id COLLATE BINARY LIMIT $4`, r.projectID, owner, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*service.NonHumanIdentityMachine, 0)
	for rows.Next() {
		m, err := scanNonHumanIdentityMachine(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (r *sqliteRepository) NonHumanIdentityMachineAuthority(ctx context.Context, id, nonHumanIdentity string) (service.NonHumanIdentityOAuthAuthority, error) {
	m, err := r.GetNonHumanIdentityMachine(ctx, id)
	if err != nil || m == nil {
		return service.NonHumanIdentityOAuthAuthority{}, err
	}
	a, err := r.NonHumanIdentityOAuthAuthority(ctx, m.OwnerID, nonHumanIdentity, "", m.ClientID)
	a.Machine = m
	return a, err
}

func (r *sqliteRepository) MutateNonHumanIdentityMachine(ctx context.Context, id string, mutation service.NonHumanIdentityMachineMutation) (*service.NonHumanIdentityMachine, error) {
	initial, err := r.GetNonHumanIdentityMachine(ctx, id)
	if err != nil {
		return nil, err
	}
	if initial == nil {
		return nil, service.ErrPermissionDenied
	}
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, "UPDATE users SET id=id WHERE project_id=$1 AND id=$2", r.projectID, initial.OwnerID); err != nil {
		return nil, err
	}
	a, err := r.nonHumanIdentityOAuthLockedAuthority(ctx, tx, initial.OwnerID, "", "", initial.ClientID)
	if err != nil {
		return nil, err
	}
	current, err := scanNonHumanIdentityMachine(tx.QueryRow(ctx, `SELECT `+nonHumanIdentityMachineColumns+` FROM non_human_identity_machines WHERE project_id=$1 AND id=$2`, r.projectID, id))
	if noRows(err) {
		return nil, service.ErrPermissionDenied
	}
	if err != nil {
		return nil, err
	}
	next, err := service.ApplyNonHumanIdentityMachineMutation(current, mutation)
	if err != nil {
		return nil, err
	}
	if mutation.Operation != service.NonHumanIdentityMachineRevoke && !a.ValidMachine(current) {
		return nil, service.ErrNonHumanIdentityOAuthGrant
	}
	data, err := json.Marshal(next)
	if err != nil {
		return nil, err
	}
	_, err = tx.Exec(ctx, `UPDATE non_human_identity_machines SET data_json=$3,revision=$4,revoked_at_ms=$5 WHERE project_id=$1 AND id=$2`, r.projectID, id, string(data), next.Revision, next.RevokedAtMs)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT `+nonHumanIdentityAuthorizationColumns+` FROM non_human_identity_authorizations WHERE project_id=$1 AND machine_id=$2 AND revoked_at_ms=0 ORDER BY id`, r.projectID, id)
	if err != nil {
		return nil, err
	}
	var revoked []string
	for rows.Next() {
		child, err := scanNonHumanIdentityAuthorization(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		if !next.Allows(child.NonHumanIdentityID) {
			revoked = append(revoked, child.ID)
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	for _, child := range revoked {
		if _, err = tx.Exec(ctx, `UPDATE non_human_identity_authorizations SET revoked_at_ms=$3,revision=revision+1 WHERE project_id=$1 AND id=$2 AND revoked_at_ms=0`, r.projectID, child, mutation.AtMs); err != nil {
			return nil, err
		}
	}
	return next, tx.Commit(ctx)
}

func (r *sqliteRepository) EnsureNonHumanIdentityMachineDelegation(ctx context.Context, id string, candidate *service.NonHumanIdentityAuthorization, hash, fingerprint string) (*service.NonHumanIdentityAuthorization, error) {
	if candidate == nil {
		return nil, service.ErrNonHumanIdentityOAuthGrant
	}
	initial, err := r.GetNonHumanIdentityMachine(ctx, id)
	if err != nil {
		return nil, err
	}
	if initial == nil {
		return nil, service.ErrNonHumanIdentityOAuthGrant
	}
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, "UPDATE users SET id=id WHERE project_id=$1 AND id=$2", r.projectID, initial.OwnerID); err != nil {
		return nil, err
	}
	a, err := r.nonHumanIdentityOAuthLockedAuthority(ctx, tx, initial.OwnerID, candidate.NonHumanIdentityID, "", initial.ClientID)
	if err != nil {
		return nil, err
	}
	machine, err := scanNonHumanIdentityMachine(tx.QueryRow(ctx, `SELECT `+nonHumanIdentityMachineColumns+` FROM non_human_identity_machines WHERE project_id=$1 AND id=$2`, r.projectID, id))
	if noRows(err) {
		return nil, service.ErrNonHumanIdentityOAuthGrant
	}
	if err != nil {
		return nil, err
	}
	a.Machine = machine
	if err = service.ValidateMachineDelegation(machine, a, candidate, hash, fingerprint); err != nil {
		return nil, err
	}
	existing, err := scanNonHumanIdentityAuthorization(tx.QueryRow(ctx, `SELECT `+nonHumanIdentityAuthorizationColumns+` FROM non_human_identity_authorizations WHERE project_id=$1 AND machine_id=$2 AND non_human_identity_id=$3`, r.projectID, id, candidate.NonHumanIdentityID))
	if err != nil && !noRows(err) {
		return nil, err
	}
	if existing != nil {
		// The revocation that ended this delegation is the one the machine
		// registered again after (CreateNonHumanIdentityMachine): the
		// delegation is renewed for the new registration, under a new
		// non-human identity key. One ended at another time, such as by the
		// owner excluding the non-human identity, stays ended.
		if renewed, renews, renewErr := service.RenewedNonHumanIdentityMachineDelegation(machine, existing, candidate); renews {
			if renewErr != nil {
				return nil, renewErr
			}
			return r.renewRevokedNonHumanIdentityDelegation(ctx, tx, renewed)
		}
		if !a.Valid(existing) || existing.MachinePublicKey != candidate.MachinePublicKey {
			return nil, service.ErrNonHumanIdentityOAuthGrant
		}
		return existing, tx.Commit(ctx)
	}
	data, err := json.Marshal(candidate)
	if err != nil {
		return nil, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO non_human_identity_authorizations(project_id,id,client_id,owner_id,non_human_identity_id,machine_id,data_json,revision,revoked_at_ms,expires_at_ms) VALUES($1,$2,$3,$4,$5,$6,$7,$8,0,0)`, r.projectID, candidate.ID, candidate.ClientID, candidate.OwnerID, candidate.NonHumanIdentityID, candidate.MachineID, string(data), candidate.Revision)
	if err != nil {
		return nil, wrapErr("EnsureNonHumanIdentityMachineDelegation", err)
	}
	return candidate.Clone(), tx.Commit(ctx)
}

// replaceRevokedNonHumanIdentityMachine stores renewed
// (service.RenewedNonHumanIdentityMachine) over current, the revoked
// registration of the same installation id: the row takes the renewed record,
// keeps input as the registration presented so its replay is recognised, and
// the challenges issued to the old key are dropped. Delegations the revocation
// ended stay ended until each is ensured again for the renewal.
func (r *sqliteRepository) replaceRevokedNonHumanIdentityMachine(ctx context.Context, tx *tx, current, renewed, input *service.NonHumanIdentityMachine) (*service.NonHumanIdentityMachine, error) {
	data, err := json.Marshal(renewed)
	if err != nil {
		return nil, err
	}
	// registration_json keeps the request as presented, so a replay of this
	// renewal reads as the same registration.
	requested, err := json.Marshal(input)
	if err != nil {
		return nil, err
	}
	if _, err = tx.Exec(ctx, `UPDATE non_human_identity_machines SET owner_id=$3,client_id=$4,data_json=$5,registration_json=$6,revision=$7,revoked_at_ms=0 WHERE project_id=$1 AND id=$2`,
		r.projectID, renewed.ID, renewed.OwnerID, renewed.ClientID, string(data), string(requested), renewed.Revision); err != nil {
		return nil, wrapErr("CreateNonHumanIdentityMachine", err)
	}
	if _, err = tx.Exec(ctx, `DELETE FROM non_human_identity_machine_challenges WHERE project_id=$1 AND machine_id=$2`, r.projectID, renewed.ID); err != nil {
		return nil, wrapErr("CreateNonHumanIdentityMachine", err)
	}
	// A delegation left at the revocation this registration had itself recovered
	// from, never ensured again since, follows to the latest one, so it is not
	// stranded behind two renewals.
	if current.RenewedAfterRevokedAtMs != 0 {
		if _, err = tx.Exec(ctx, `UPDATE non_human_identity_authorizations SET revoked_at_ms=$3,revision=revision+1 WHERE project_id=$1 AND machine_id=$2 AND revoked_at_ms=$4`,
			r.projectID, renewed.ID, current.RevokedAtMs, current.RenewedAfterRevokedAtMs); err != nil {
			return nil, wrapErr("CreateNonHumanIdentityMachine", err)
		}
	}
	return renewed, tx.Commit(ctx)
}

// renewRevokedNonHumanIdentityDelegation stores renewed
// (service.RenewedNonHumanIdentityMachineDelegation) over the delegation it
// replaces, in place: the row keeps its id and takes the candidate's key and
// terms with the next revision and no revocation.
func (r *sqliteRepository) renewRevokedNonHumanIdentityDelegation(ctx context.Context, tx *tx, renewed *service.NonHumanIdentityAuthorization) (*service.NonHumanIdentityAuthorization, error) {
	data, err := json.Marshal(renewed)
	if err != nil {
		return nil, err
	}
	if _, err = tx.Exec(ctx, `UPDATE non_human_identity_authorizations SET client_id=$3,owner_id=$4,non_human_identity_id=$5,machine_id=$6,data_json=$7,revision=$8,revoked_at_ms=0,expires_at_ms=0 WHERE project_id=$1 AND id=$2`,
		r.projectID, renewed.ID, renewed.ClientID, renewed.OwnerID, renewed.NonHumanIdentityID, renewed.MachineID, string(data), renewed.Revision); err != nil {
		return nil, wrapErr("EnsureNonHumanIdentityMachineDelegation", err)
	}
	return renewed, tx.Commit(ctx)
}
