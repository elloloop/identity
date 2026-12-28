package postgres

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/elloloop/identity/internal/service"
)

// developerProjectLockNamespace names the advisory lock that serializes the
// boot seeding of the developer project across replicas.
const developerProjectLockNamespace = "developer_project"

var _ service.ProjectScopeReader = (*ProjectStore)(nil)

// ResolveByID resolves the project projectID as a request that named it would,
// read from the store at the time of the call: nothing is cached, so a project
// suspended a moment ago already says so (ResolvedProject.Suspended). An
// unknown id is a clean miss (nil, nil).
func (s *ProjectStore) ResolveByID(ctx context.Context, projectID string) (*service.ResolvedProject, error) {
	proj, err := s.GetProjectByID(ctx, projectID)
	if err != nil {
		return nil, err
	}
	if proj == nil {
		return nil, nil
	}
	return s.described(ctx, proj)
}

// ProjectPublishableKey returns the public id of projectID's oldest active
// publishable credential, or "" when it has none.
func (s *ProjectStore) ProjectPublishableKey(ctx context.Context, projectID string) (string, error) {
	var key string
	err := s.pool.QueryRow(ctx, `
		SELECT public_id FROM project_credentials
		WHERE project_id = $1 AND kind = $2 AND status = $3
		ORDER BY created_at_ms, id
		LIMIT 1`,
		projectID, service.CredentialKindPublishable, credentialStatusActive,
	).Scan(&key)
	if noRows(err) {
		return "", nil
	}
	if err != nil {
		return "", wrapPgErr("ProjectPublishableKey", err)
	}
	return key, nil
}

// EnsureDeveloperProject idempotently ensures the project console accounts
// belong to: a project with id projectID that is its own storage scope, and
// one publishable credential on it. A project that already has that id is
// adopted as it is, whatever its storage scope, config or name; it is given
// publishableKey only if it has no active publishable credential. A new one
// is created with an empty config, so it has no access mode and nobody signs
// in to it until an operator chooses one.
//
// A storage scope named projectID that another project already maps onto is
// service.ErrAlreadyExists: the developer project cannot share another
// project's accounts.
//
// It is safe on every boot and from several replicas at once: the read, the
// inserts and the credential check run in one transaction under an advisory
// lock keyed on the project.
func (s *ProjectStore) EnsureDeveloperProject(ctx context.Context, projectID, name, publishableKey string) (*Project, error) {
	if projectID == "" || publishableKey == "" {
		return nil, fmt.Errorf("%w: project id and publishable key are required", service.ErrInvalidArgument)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, wrapPgErr("EnsureDeveloperProject", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockXact(ctx, tx, "EnsureDeveloperProject", advisoryKey(developerProjectLockNamespace, projectID)); err != nil {
		return nil, err
	}

	const selectProject = `SELECT ` + projectColumns + ` FROM projects WHERE id = $1`
	project, err := scanProject(tx.QueryRow(ctx, selectProject, projectID))
	if noRows(err) {
		var scopeOwner string
		err = tx.QueryRow(ctx, `SELECT id FROM projects WHERE storage_scope_id = $1`, projectID).Scan(&scopeOwner)
		if err == nil {
			return nil, fmt.Errorf("%w: storage scope %q already belongs to project %q", service.ErrAlreadyExists, projectID, scopeOwner)
		}
		if !noRows(err) {
			return nil, wrapPgErr("EnsureDeveloperProject(scope)", err)
		}
		now := nowMs()
		if _, err := tx.Exec(ctx, `
			INSERT INTO projects (
				id, storage_scope_id, name, status, config_json,
				created_at_ms, updated_at_ms
			) VALUES ($1, $1, $2, $3, '{}'::jsonb, $4, $4)`,
			projectID, name, projectStatusActive, now,
		); err != nil {
			return nil, wrapPgErr("EnsureDeveloperProject(project)", err)
		}
		project, err = scanProject(tx.QueryRow(ctx, selectProject, projectID))
	}
	if err != nil {
		return nil, wrapPgErr("EnsureDeveloperProject(read)", err)
	}

	var hasKey bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM project_credentials
			WHERE project_id = $1 AND kind = $2 AND status = $3
		)`,
		projectID, service.CredentialKindPublishable, credentialStatusActive,
	).Scan(&hasKey); err != nil {
		return nil, wrapPgErr("EnsureDeveloperProject(credential)", err)
	}
	if !hasKey {
		if _, err := tx.Exec(ctx, `
			INSERT INTO project_credentials (
				id, project_id, kind, public_id, secret_hash, status,
				created_at_ms, last_used_at_ms, revoked_at_ms
			) VALUES ($1, $2, $3, $4, '', $5, $6, 0, 0)`,
			newID(), projectID, service.CredentialKindPublishable, publishableKey,
			credentialStatusActive, nowMs(),
		); err != nil {
			return nil, wrapPgErr("EnsureDeveloperProject(credential)", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, wrapPgErr("EnsureDeveloperProject(commit)", err)
	}
	return project, nil
}

// AppointProjectOwner makes userID an owner of projectID. It reports whether
// the call changed anything: a new membership, or an admin made an owner. An
// account that is already an owner is left as it is. A project that does not
// exist is service.ErrNotFound.
func (s *ProjectStore) AppointProjectOwner(ctx context.Context, projectID, userID string, nowMs int64) (bool, error) {
	if projectID == "" || userID == "" {
		return false, fmt.Errorf("%w: project_id and user_id are required", service.ErrInvalidArgument)
	}
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO project_members (project_id, user_id, role, created_at_ms)
		SELECT p.id, $2, $3, $4 FROM projects p WHERE p.id = $1
		ON CONFLICT (project_id, user_id) DO UPDATE SET role = EXCLUDED.role
		WHERE project_members.role <> EXCLUDED.role`,
		projectID, userID, service.ProjectRoleOwner, nowMs)
	if err != nil {
		return false, wrapPgErr("AppointProjectOwner", err)
	}
	if tag.RowsAffected() > 0 {
		return true, nil
	}
	// Nothing written: the account already owns the project, or there is no
	// such project.
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM projects WHERE id = $1)`, projectID).Scan(&exists); err != nil {
		return false, wrapPgErr("AppointProjectOwner(project)", err)
	}
	if !exists {
		return false, fmt.Errorf("%w: project", service.ErrNotFound)
	}
	return false, nil
}

// ListProjectMembers returns projectID's members, oldest first.
func (s *ProjectStore) ListProjectMembers(ctx context.Context, projectID string) ([]*service.ProjectMember, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT project_id, user_id, role, created_at_ms FROM project_members
		WHERE project_id = $1
		ORDER BY created_at_ms, user_id`, projectID)
	if err != nil {
		return nil, wrapPgErr("ListProjectMembers", err)
	}
	members, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*service.ProjectMember, error) {
		var m service.ProjectMember
		err := row.Scan(&m.ProjectID, &m.UserID, &m.Role, &m.CreatedAtMs)
		return &m, err
	})
	if err != nil {
		return nil, wrapPgErr("ListProjectMembers", err)
	}
	return members, nil
}

// RemoveProjectMember ends userID's membership of projectID and returns it as
// it stood, or (nil, nil) when there was none. Inside a transaction (store.DB)
// it is part of it: what the member made in the project ends together with the
// membership.
func (s *ProjectStore) RemoveProjectMember(ctx context.Context, projectID, userID string) (*service.ProjectMember, error) {
	var m service.ProjectMember
	err := s.pool.QueryRow(ctx, `
		DELETE FROM project_members WHERE project_id = $1 AND user_id = $2
		RETURNING project_id, user_id, role, created_at_ms`,
		projectID, userID,
	).Scan(&m.ProjectID, &m.UserID, &m.Role, &m.CreatedAtMs)
	if noRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, wrapPgErr("RemoveProjectMember", err)
	}
	return &m, nil
}

const ownerAdmissionColumns = `
	id, project_id, method, email, COALESCE(user_id, ''), invitation_id,
	expires_at_ms, created_at_ms`

func scanOwnerAdmission(row pgx.Row) (*service.OwnerAdmission, error) {
	var a service.OwnerAdmission
	if err := row.Scan(
		&a.ID, &a.ProjectID, &a.Method, &a.Email, &a.UserID, &a.InvitationID,
		&a.ExpiresAtMs, &a.CreatedAtMs,
	); err != nil {
		return nil, err
	}
	return &a, nil
}

// SaveOwnerAdmission records adm, replacing the pending admission of the same
// project, method and address, and writes the stored id back: a second
// appointment of an address supersedes the first, whose invitation then
// redeems nothing.
func (s *ProjectStore) SaveOwnerAdmission(ctx context.Context, adm *service.OwnerAdmission) error {
	if adm == nil || adm.ProjectID == "" || adm.Email == "" {
		return fmt.Errorf("%w: project_id and email are required", service.ErrInvalidArgument)
	}
	id := adm.ID
	if id == "" {
		id = newID()
	}
	createdAt := adm.CreatedAtMs
	if createdAt == 0 {
		createdAt = nowMs()
	}
	var userID *string
	if adm.UserID != "" {
		userID = &adm.UserID
	}
	err := s.pool.QueryRow(ctx, `
		INSERT INTO project_owner_admissions (
			id, project_id, method, email, user_id, invitation_id,
			expires_at_ms, created_at_ms
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (project_id, method, lower(email)) DO UPDATE SET
			id = EXCLUDED.id, email = EXCLUDED.email, user_id = EXCLUDED.user_id,
			invitation_id = EXCLUDED.invitation_id,
			expires_at_ms = EXCLUDED.expires_at_ms, created_at_ms = EXCLUDED.created_at_ms
		RETURNING id`,
		id, adm.ProjectID, adm.Method, adm.Email, userID, adm.InvitationID,
		adm.ExpiresAtMs, createdAt,
	).Scan(&adm.ID)
	if err != nil {
		return wrapPgErr("SaveOwnerAdmission", err)
	}
	adm.CreatedAtMs = createdAt
	return nil
}

// ListOwnerAdmissions returns projectID's pending admissions, expired
// invitations included, oldest first.
func (s *ProjectStore) ListOwnerAdmissions(ctx context.Context, projectID string) ([]*service.OwnerAdmission, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+ownerAdmissionColumns+` FROM project_owner_admissions
		WHERE project_id = $1
		ORDER BY created_at_ms, id`, projectID)
	if err != nil {
		return nil, wrapPgErr("ListOwnerAdmissions", err)
	}
	admissions, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*service.OwnerAdmission, error) {
		return scanOwnerAdmission(row)
	})
	if err != nil {
		return nil, wrapPgErr("ListOwnerAdmissions", err)
	}
	return admissions, nil
}

// RemoveOwnerAdmission withdraws projectID's pending admission admissionID
// and returns it as it stood, or (nil, nil) when the project has none by that
// id.
func (s *ProjectStore) RemoveOwnerAdmission(ctx context.Context, projectID, admissionID string) (*service.OwnerAdmission, error) {
	adm, err := scanOwnerAdmission(s.pool.QueryRow(ctx, `
		DELETE FROM project_owner_admissions WHERE project_id = $1 AND id = $2
		RETURNING `+ownerAdmissionColumns, projectID, admissionID))
	if noRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, wrapPgErr("RemoveOwnerAdmission", err)
	}
	return adm, nil
}

// OwnerInvitationAdmission returns the pending admission the account
// invitation invitationID redeems, or (nil, nil).
func (s *ProjectStore) OwnerInvitationAdmission(ctx context.Context, invitationID string) (*service.OwnerAdmission, error) {
	if invitationID == "" {
		return nil, nil
	}
	adm, err := scanOwnerAdmission(s.pool.QueryRow(ctx, `
		SELECT `+ownerAdmissionColumns+` FROM project_owner_admissions
		WHERE invitation_id = $1 AND method = $2`,
		invitationID, service.OwnerAdmissionInvitation))
	if noRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, wrapPgErr("OwnerInvitationAdmission", err)
	}
	return adm, nil
}

// RedeemOwnerInvitations makes userID an owner of every project that has a
// pending invitation for that account at email, unexpired at nowMs, and
// removes those admissions, in one transaction. It returns the projects.
func (s *ProjectStore) RedeemOwnerInvitations(ctx context.Context, userID, email string, nowMs int64) ([]string, error) {
	return s.redeemOwnerAdmissions(ctx, "RedeemOwnerInvitations", userID, nowMs, `
		DELETE FROM project_owner_admissions
		WHERE method = $1 AND user_id = $2 AND lower(email) = lower($3) AND expires_at_ms > $4
		RETURNING project_id`,
		service.OwnerAdmissionInvitation, userID, email, nowMs)
}

// ClaimOwnerships makes userID an owner of every project that has a pending
// claim for email and removes those claims, in one transaction.
//
// The DELETE is what makes a claim first-wins: it locks each row it takes, so
// of two accounts claiming one address at once, the second waits, finds the
// row gone and takes nothing.
func (s *ProjectStore) ClaimOwnerships(ctx context.Context, userID, email string, nowMs int64) ([]string, error) {
	return s.redeemOwnerAdmissions(ctx, "ClaimOwnerships", userID, nowMs, `
		DELETE FROM project_owner_admissions
		WHERE method = $1 AND lower(email) = lower($2)
		RETURNING project_id`,
		service.OwnerAdmissionVerifiedEmail, email)
}

// redeemOwnerAdmissions runs take, a DELETE of pending admissions that
// returns their project ids, and makes userID an owner of each project, in
// one transaction: an admission is never spent without its membership, nor
// granted twice. An account that is already a member becomes an owner.
//
// Inside a transaction (store.DB) it is part of it, whichever project that
// one is for: both tables are the server's own. A transaction beside it would
// wait for the account that one holds, while that one waits for this call.
func (s *ProjectStore) redeemOwnerAdmissions(ctx context.Context, op, userID string, nowMs int64, take string, args ...any) ([]string, error) {
	if userID == "" {
		return nil, fmt.Errorf("%w: user_id is required", service.ErrInvalidArgument)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, wrapPgErr(op, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	rows, err := tx.Query(ctx, take, args...)
	if err != nil {
		return nil, wrapPgErr(op, err)
	}
	projectIDs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, wrapPgErr(op, err)
	}
	if len(projectIDs) == 0 {
		return nil, nil
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO project_members (project_id, user_id, role, created_at_ms)
		SELECT project_id, $2, $3, $4 FROM unnest($1::text[]) AS taken(project_id)
		ON CONFLICT (project_id, user_id) DO UPDATE SET role = EXCLUDED.role`,
		projectIDs, userID, service.ProjectRoleOwner, nowMs,
	); err != nil {
		return nil, wrapPgErr(op+"(members)", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, wrapPgErr(op+"(commit)", err)
	}
	return projectIDs, nil
}
