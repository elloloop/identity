package service

import "context"

// TenantStatusClaimed is a tenant in force: its members may ask for tokens for
// it, and its login policy holds.
const TenantStatusClaimed = "claimed"

// TenantStore reads a tenant's state.
type TenantStore interface {
	// GetTenantStatus returns the status of the tenant by id within a
	// project, or "" when the project has no such tenant. It reads nothing
	// else, for the check every request with a selected-tenant token makes.
	GetTenantStatus(ctx context.Context, projectID, tenantID string) (string, error)
}
