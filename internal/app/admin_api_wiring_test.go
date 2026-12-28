package app

import (
	"testing"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
)

// stubControlPlaneStore satisfies service.ControlPlaneProjectStore so
// buildControlPlaneAdminService's non-nil check passes. Its methods are never
// called (the selector only stores it).
type stubControlPlaneStore struct {
	service.ControlPlaneProjectStore
}

func TestBuildControlPlaneAdminService(t *testing.T) {
	logger := zap.NewNop()

	full := Deps{
		Config:            &config.Config{AdminAPISecret: "operator-secret"},
		ControlPlaneStore: &stubControlPlaneStore{},
		TenantStore:       &stubTenantStore{},
	}

	// The service is there with a secret and without one: without one its own check of who calls
	// refuses, and the calls are served all the same.
	for name, cfg := range map[string]*config.Config{
		"a secret":         full.Config,
		"no secret":        {},
		"no configuration": nil,
	} {
		d := full
		d.Config = cfg
		if buildControlPlaneAdminService(d, nil, logger) == nil {
			t.Errorf("%s: want a ControlPlaneAdminService, got nil", name)
		}
	}
}
