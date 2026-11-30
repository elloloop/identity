//go:build integration && realpostgres

package integration

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/config"
)

// sessionCacheTTLSeconds holds a live session in the cache for far longer than
// a test runs, so a write that ends it and does not drop its entry is seen.
const sessionCacheTTLSeconds = 300

// An identity's tenant session that the session cache holds as live is
// refused the moment the write that ends it commits, on every path that ends
// it: the database ends the session, which no single statement names, so each
// path must drop the cache's entries itself. The existing tenant-session suite
// runs with the cache in strict mode (TTL 0), where every request reads the
// store, so it cannot see a missing invalidation.
//
// A suspended tenant is also refused by the selected-tenant status check, so
// tenant_suspended does not isolate the cache; TestAdminSuspendTenant_EmptiesTheSessionCache
// does, by counting the invalidations.
func TestNonHumanIdentityTenantSessions_EndingReachesACachingReplica(t *testing.T) {
	s := startNonHumanIdentityStack(t, func(c *config.Config) { c.SessionCacheTTLSeconds = sessionCacheTTLSeconds })
	ctx := context.Background()
	owner := s.human(t, "owner", "member", true)
	operator := s.adminClient(harnessAdminSecret)

	for name, end := range map[string]func(tenant, identity string) error{
		"tenant_kill_switch": func(tenant, _ string) error {
			_, err := owner.client.SuspendNonHumanIdentities(ctx, connect.NewRequest(&identitypb.SuspendNonHumanIdentitiesRequest{Scope: &identitypb.SuspendNonHumanIdentitiesRequest_TenantId{TenantId: tenant}}))
			return err
		},
		"operator_tenant_kill_switch": func(tenant, _ string) error {
			_, err := operator.AdminSuspendNonHumanIdentities(ctx, connect.NewRequest(&identitypb.AdminSuspendNonHumanIdentitiesRequest{ProjectId: s.ProjectID, Request: &identitypb.SuspendNonHumanIdentitiesRequest{Scope: &identitypb.SuspendNonHumanIdentitiesRequest_TenantId{TenantId: tenant}}}))
			return err
		},
		"member_suspended": func(tenant, identity string) error {
			_, err := owner.client.SuspendTenantMember(ctx, connect.NewRequest(&identitypb.SuspendTenantMemberRequest{TenantId: tenant, UserId: identity}))
			return err
		},
		"member_removed": func(tenant, identity string) error {
			_, err := owner.client.RemoveTenantMember(ctx, connect.NewRequest(&identitypb.RemoveTenantMemberRequest{TenantId: tenant, UserId: identity}))
			return err
		},
		"tenant_suspended": func(tenant, _ string) error {
			_, err := operator.AdminSuspendTenant(ctx, connect.NewRequest(&identitypb.AdminSuspendTenantRequest{ProjectId: s.ProjectID, TenantId: tenant, Reason: "test"}))
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			tenant := tenantOf(t, owner, "cached-"+name)
			identity := s.identity(t, owner)
			addToTenant(t, owner, tenant, identity)
			key := s.enroll(t, identity, newKey(t))
			session := s.signInToTenant(t, identity, key, tenant)
			client := s.AuthedClient(session.GetAccessToken())
			_, err := client.GetCurrentUser(ctx, connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
			require.NoError(t, err, "the session is cached as live")

			require.NoError(t, end(tenant, identity))

			_, err = client.GetCurrentUser(ctx, connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
			requireRefusedAs(t, "the cached session still served", err, connect.CodeUnauthenticated, connect.CodePermissionDenied)
		})
	}
}
