package middleware

import (
	"context"

	"github.com/elloloop/identity/internal/service"
)

const (
	ttDefault = "storage-default"
	ttProject = "proj-acme"

	// Two statuses a tenant can have beside the one a session is good in.
	tenantSuspended = "suspended"
	tenantLatent    = "latent"
)

// fakeTenantLookup answers with the status of a tenant, kept by project and id.
type fakeTenantLookup struct {
	byKey map[string]string
	err   error
	calls int
}

func (f *fakeTenantLookup) GetTenantStatus(_ context.Context, projectID, tenantID string) (string, error) {
	f.calls++
	if f.err != nil {
		return "", f.err
	}
	return f.byKey[projectID+"/"+tenantID], nil
}

func newTenantLookup() *fakeTenantLookup {
	return &fakeTenantLookup{byKey: map[string]string{
		ttProject + "/t-claimed":   service.TenantStatusClaimed,
		ttProject + "/t-suspended": tenantSuspended,
		ttProject + "/t-latent":    tenantLatent,
		"proj-other/t-elsewhere":   service.TenantStatusClaimed,
	}}
}
