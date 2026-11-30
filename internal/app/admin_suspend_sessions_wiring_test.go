package app

import (
	"context"
	"testing"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
)

// movingTenantStore holds one tenant, whose status SetTenantStatus moves.
type movingTenantStore struct {
	service.TenantStore
	tenant service.Tenant
}

func (s *movingTenantStore) GetTenant(context.Context, string, string) (*service.Tenant, error) {
	t := s.tenant
	return &t, nil
}

func (s *movingTenantStore) SetTenantStatus(_ context.Context, _, _, from, to string) (bool, error) {
	if s.tenant.Status != from {
		return false, nil
	}
	s.tenant.Status = to
	return true, nil
}

// countingInvalidator counts the times the whole session cache was emptied.
type countingInvalidator struct{ all int }

func (*countingInvalidator) Invalidate(string) {}
func (c *countingInvalidator) InvalidateAll()  { c.all++ }

// The session cache the app builds reaches the operator service, so
// suspending a tenant empties it.
func TestBuildControlPlaneAdminService_SuspendingATenantEmptiesTheSessionCache(t *testing.T) {
	const secret = "operator-secret"
	deps := Deps{
		Config:            &config.Config{AdminAPISecret: secret},
		ControlPlaneStore: &stubControlPlaneStore{},
		TenantStore:       &movingTenantStore{tenant: service.Tenant{ID: "t-1", ProjectID: "proj", Status: service.TenantStatusClaimed}},
		MembershipStore:   &stubMembershipStore{},
	}
	sessions := &countingInvalidator{}
	svc := buildControlPlaneAdminService(deps, &stubUserDirectory{}, nil, zap.NewNop(), sessions)
	if svc == nil {
		t.Fatal("want a service")
	}

	if _, err := svc.AdminSuspendTenant(context.Background(), service.OperatorCredentials{AdminSecret: secret}, "proj", "t-1", "drill", "", ""); err != nil {
		t.Fatalf("AdminSuspendTenant: %v", err)
	}
	if sessions.all != 1 {
		t.Fatalf("session cache emptied %d times, want once", sessions.all)
	}
}
