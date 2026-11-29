package postgres

import (
	"context"
	"fmt"

	"github.com/elloloop/identity/internal/service"
)

// PlatformAdminStore is the Postgres store of platform-admin grants (the
// platform_admin_grants table, migration 0074). Like the other control-plane
// stores it is platform-global and shares its caller's connection pool.
type PlatformAdminStore struct {
	pool *tracedPool
}

var _ service.PlatformAdminStore = (*PlatformAdminStore)(nil)

// NewPlatformAdminStore builds a platform-admin store sharing the given
// repository's connection pool. The store must NOT be closed independently:
// closing the owning *pgRepository releases the pool for every derived store.
func NewPlatformAdminStore(r *pgRepository) *PlatformAdminStore {
	return &PlatformAdminStore{pool: r.pool}
}

// platformAdminLockNamespace names the advisory lock that serializes a staff
// project's grant changes, so "is this the first grant?" and "is this the
// last one?" are each decided and acted on under one lock.
const platformAdminLockNamespace = "platform_admin_grants"

// GrantPlatformAdmin grants g.UserID platform admin in g.ProjectID. The
// insert reads the account from users in the same statement, under the
// project's row-level-security binding, so only an account of that project
// can be granted: an account of any other project is ErrNotFound.
func (s *PlatformAdminStore) GrantPlatformAdmin(ctx context.Context, g service.PlatformAdminGrant, firstOnly bool) (bool, error) {
	if g.ProjectID == "" || g.UserID == "" {
		return false, fmt.Errorf("%w: project_id and user_id are required", service.ErrInvalidArgument)
	}
	if g.CreatedAtMs == 0 {
		g.CreatedAtMs = nowMs()
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, wrapPgErr("GrantPlatformAdmin", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockXact(ctx, tx, "GrantPlatformAdmin", advisoryKey(platformAdminLockNamespace, g.ProjectID)); err != nil {
		return false, err
	}
	if err := bindProject(ctx, tx, g.ProjectID); err != nil {
		return false, wrapPgErr("GrantPlatformAdmin(bind)", err)
	}
	if firstOnly {
		var held int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM platform_admin_grants WHERE project_id = $1`, g.ProjectID).Scan(&held); err != nil {
			return false, wrapPgErr("GrantPlatformAdmin(count)", err)
		}
		if held > 0 {
			return false, service.ErrPlatformAdminExists
		}
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE project_id = $1 AND id = $2)`, g.ProjectID, g.UserID).Scan(&exists); err != nil {
		return false, wrapPgErr("GrantPlatformAdmin(user)", err)
	}
	if !exists {
		return false, fmt.Errorf("%w: no account %q in the staff project", service.ErrNotFound, g.UserID)
	}
	tag, err := tx.Exec(ctx, `
		INSERT INTO platform_admin_grants (project_id, user_id, granted_by, created_at_ms)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (project_id, user_id) DO NOTHING`,
		g.ProjectID, g.UserID, g.GrantedBy, g.CreatedAtMs,
	)
	if err != nil {
		return false, wrapPgErr("GrantPlatformAdmin(insert)", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return false, wrapPgErr("GrantPlatformAdmin(commit)", err)
	}
	return tag.RowsAffected() == 1, nil
}

// RevokePlatformAdmin removes userID's grant in staffProjectID.
func (s *PlatformAdminStore) RevokePlatformAdmin(ctx context.Context, staffProjectID, userID string, allowLast bool) (bool, error) {
	if staffProjectID == "" || userID == "" {
		return false, fmt.Errorf("%w: project_id and user_id are required", service.ErrInvalidArgument)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, wrapPgErr("RevokePlatformAdmin", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockXact(ctx, tx, "RevokePlatformAdmin", advisoryKey(platformAdminLockNamespace, staffProjectID)); err != nil {
		return false, err
	}
	var held int
	var holds bool
	if err := tx.QueryRow(ctx, `
		SELECT count(*), COALESCE(bool_or(user_id = $2), false)
		FROM platform_admin_grants WHERE project_id = $1`,
		staffProjectID, userID,
	).Scan(&held, &holds); err != nil {
		return false, wrapPgErr("RevokePlatformAdmin(count)", err)
	}
	if !holds {
		return false, nil
	}
	if held == 1 && !allowLast {
		return false, service.ErrLastPlatformAdmin
	}
	if _, err := tx.Exec(ctx, `DELETE FROM platform_admin_grants WHERE project_id = $1 AND user_id = $2`, staffProjectID, userID); err != nil {
		return false, wrapPgErr("RevokePlatformAdmin(delete)", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return false, wrapPgErr("RevokePlatformAdmin(commit)", err)
	}
	return true, nil
}

// IsPlatformAdmin reports whether userID holds a grant in staffProjectID.
func (s *PlatformAdminStore) IsPlatformAdmin(ctx context.Context, staffProjectID, userID string) (bool, error) {
	if staffProjectID == "" || userID == "" {
		return false, nil
	}
	var holds bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM platform_admin_grants WHERE project_id = $1 AND user_id = $2)`,
		staffProjectID, userID,
	).Scan(&holds)
	if err != nil {
		return false, wrapPgErr("IsPlatformAdmin", err)
	}
	return holds, nil
}

// ListPlatformAdmins returns staffProjectID's grants, oldest first.
func (s *PlatformAdminStore) ListPlatformAdmins(ctx context.Context, staffProjectID string) ([]*service.PlatformAdminGrant, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT project_id, user_id, granted_by, created_at_ms
		FROM platform_admin_grants
		WHERE project_id = $1
		ORDER BY created_at_ms, user_id`, staffProjectID)
	if err != nil {
		return nil, wrapPgErr("ListPlatformAdmins", err)
	}
	defer rows.Close()
	var out []*service.PlatformAdminGrant
	for rows.Next() {
		var g service.PlatformAdminGrant
		if err := rows.Scan(&g.ProjectID, &g.UserID, &g.GrantedBy, &g.CreatedAtMs); err != nil {
			return nil, wrapPgErr("ListPlatformAdmins scan", err)
		}
		out = append(out, &g)
	}
	if err := rows.Err(); err != nil {
		return nil, wrapPgErr("ListPlatformAdmins rows", err)
	}
	return out, nil
}
