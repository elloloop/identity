package postgres

import (
	"context"

	"github.com/elloloop/identity/internal/service"
)

// TenantStore reads the state of the tenant a token was made for, on every
// request that comes with one.
type TenantStore struct {
	pool *tracedPool
}

var _ service.TenantStore = (*TenantStore)(nil)

// NewTenantStore builds a tenant store sharing the repository's pool. Do
// not close it independently; closing the *pgRepository releases the pool.
func NewTenantStore(r *pgRepository) *TenantStore {
	return &TenantStore{pool: r.pool}
}

// GetTenantStatus returns the status of the tenant by id within a project,
// or "" when there is none. It selects the one column, since the access-token
// check calls it on every request a selected-tenant token makes.
func (s *TenantStore) GetTenantStatus(ctx context.Context, projectID, tenantID string) (string, error) {
	if projectID == "" || tenantID == "" {
		return "", nil
	}
	var status string
	err := s.pool.QueryRow(ctx, `SELECT status FROM tenants WHERE project_id = $1 AND id = $2`,
		projectID, tenantID).Scan(&status)
	if noRows(err) {
		return "", nil
	}
	if err != nil {
		return "", wrapPgErr("GetTenantStatus", err)
	}
	return status, nil
}

// ── domains ─────────────────────────────────────────────────────────────
