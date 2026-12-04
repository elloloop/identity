package service

import "github.com/elloloop/identity/internal/config"

// ProjectTenantsConfig is a project's policy for the tenants its users make
// for themselves.
//
// The creation limit is the operator's budget as much as the project's: it
// bounds the rows one account can make the operator answerable for. So the
// host's value (GATEWAY_SELF_SERVICE_TENANTS_*) is the ceiling, and a project
// may only tighten it: fewer tenants per user, over a longer window. 0 chooses
// none, and the host's value applies.
type ProjectTenantsConfig struct {
	// SelfService lets a signed-in user create a tenant they own
	// (CreateTenant). Absent/false means the RPC is refused with
	// ErrSelfServiceTenantsDisabled. ListMyTenants and the tenant selection
	// on RefreshToken do not depend on it: they serve every tenant a user is
	// an active member of, however that tenant was made.
	SelfService bool `json:"self_service"`
	// MaxPerUser caps the tenants one user may create in each window.
	MaxPerUser int `json:"max_per_user"`
	// WindowSeconds is the window MaxPerUser counts over.
	WindowSeconds int `json:"window_seconds"`
}

func (c ProjectTenantsConfig) bounds(h HostBounds) []projectBound {
	return []projectBound{
		{"tenants.max_per_user", c.MaxPerUser, h.TenantsMaxPerUser(), config.MaxSelfServiceTenantsMaxPerUser},
		{"tenants.window_seconds", c.WindowSeconds, h.TenantsWindowSeconds(), config.MaxSelfServiceTenantsWindowSeconds},
	}
}
