package app

import (
	"github.com/elloloop/identity/internal/service"
)

// stubTenantStore satisfies the interface so that the check for what is missing
// passes. Its methods are never called, so the embedded nil interface is fine.
type stubTenantStore struct{ service.TenantStore }
