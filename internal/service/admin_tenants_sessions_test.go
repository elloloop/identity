package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A suspension that lands empties the session cache, so a session that chose
// the tenant stops at once. A refused call, a suspension that changes nothing
// and a restore leave it alone.
func TestAdminSuspendTenant_EmptiesTheSessionCache(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newAdminFixture(testAdminSecret)
	sessions := &recordingInvalidator{}
	f.svc.WithSessionInvalidator(sessions)
	f.tenants.put(&Tenant{ID: "t-1", ProjectID: "proj", Status: TenantStatusClaimed, CreatedBy: "u-1"})

	_, err := f.svc.AdminSuspendTenant(ctx, asAdmin("wrong-secret"), "proj", "t-1", "why", "", "")
	require.Error(t, err)
	assert.Zero(t, sessions.all, "a refused call drops nothing")

	_, err = f.svc.AdminSuspendTenant(ctx, asAdmin(testAdminSecret), "proj", "t-1", "why", "", "")
	require.NoError(t, err)
	assert.Equal(t, 1, sessions.all)

	_, err = f.svc.AdminSuspendTenant(ctx, asAdmin(testAdminSecret), "proj", "t-1", "again", "", "")
	require.NoError(t, err)
	assert.Equal(t, 1, sessions.all, "suspending a suspended tenant changes nothing")

	_, err = f.svc.AdminRestoreTenant(ctx, asAdmin(testAdminSecret), "proj", "t-1", "back", "", "")
	require.NoError(t, err)
	assert.Equal(t, 1, sessions.all, "a restore ends no session")
}

// Without a session cache (GATEWAY_REVOCATION_MODE=ttl) a suspension still
// lands.
func TestAdminSuspendTenant_WithoutASessionCache(t *testing.T) {
	t.Parallel()
	f := newAdminFixture(testAdminSecret)
	f.tenants.put(&Tenant{ID: "t-1", ProjectID: "proj", Status: TenantStatusClaimed, CreatedBy: "u-1"})
	got, err := f.svc.AdminSuspendTenant(context.Background(), asAdmin(testAdminSecret), "proj", "t-1", "why", "", "")
	require.NoError(t, err)
	assert.Equal(t, TenantStatusSuspended, got.Status)
}
