package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// roleProvenanceVersion is the migration that adds tenant_memberships'
// role_granted_by.
const roleProvenanceVersion = 84

// TestMembershipStore_ListTenantRolesForUser: the reach rule asks for every
// role a user holds in a tenant of the project, so nothing a restore, a
// verification or a tenant's return could bring back is left out: an active,
// a suspended and an ended membership are all listed, a membership of a
// suspended tenant too, each with who granted its role, ordered by tenant;
// another user's roles are not, and asking for no one gives nothing.
func TestMembershipStore_ListTenantRolesForUser(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	require.NoError(t, truncateAll(ctx, dsn))
	ms, _, projectID, active, user1, user2 := newMembershipFixture(ctx, t, dsn)
	_, tenants, _ := newTenantDomainStores(ctx, t, dsn)
	newTenant := func() string {
		t.Helper()
		id, err := tenants.CreateTenant(ctx, &service.Tenant{ProjectID: projectID, Status: service.TenantStatusClaimed})
		require.NoError(t, err)
		return id
	}
	hold := func(tenant, user, role, grantedBy, status string) {
		t.Helper()
		_, err := ms.UpsertMembership(ctx, &service.TenantMembership{
			ProjectID: projectID, TenantID: tenant, UserID: user, Source: service.MembershipSourceAdded,
			Role: role, RoleGrantedBy: grantedBy, Status: status,
		})
		require.NoError(t, err)
	}
	suspendedMembership, ended, shutTenant := newTenant(), newTenant(), newTenant()
	hold(active, user1, service.RoleAdmin, user2, service.MembershipStatusActive)
	hold(suspendedMembership, user1, service.RoleOwner, service.OperatorActorID, service.MembershipStatusSuspended)
	hold(ended, user1, service.RoleAdmin, "", service.MembershipStatusInactive)
	hold(shutTenant, user1, service.RoleMember, user2, service.MembershipStatusActive)
	moved, err := tenants.SetTenantStatus(ctx, projectID, shutTenant, service.TenantStatusClaimed, service.TenantStatusSuspended)
	require.NoError(t, err)
	require.True(t, moved)
	hold(active, user2, service.RoleOwner, user2, service.MembershipStatusActive)

	got, err := ms.ListTenantRolesForUser(ctx, projectID, user1)
	require.NoError(t, err)
	want := map[string]service.TenantRole{
		active:              {TenantID: active, Role: service.RoleAdmin, RoleGrantedBy: user2},
		suspendedMembership: {TenantID: suspendedMembership, Role: service.RoleOwner, RoleGrantedBy: service.OperatorActorID},
		ended:               {TenantID: ended, Role: service.RoleAdmin},
		shutTenant:          {TenantID: shutTenant, Role: service.RoleMember, RoleGrantedBy: user2},
	}
	require.Len(t, got, len(want))
	for i, role := range got {
		require.Equal(t, want[role.TenantID], *role)
		if i > 0 {
			require.Less(t, got[i-1].TenantID, role.TenantID, "ordered by tenant")
		}
	}

	none, err := ms.ListTenantRolesForUser(ctx, projectID, "no-such-user")
	require.NoError(t, err)
	require.Empty(t, none)
	none, err = ms.ListTenantRolesForUser(ctx, projectID, "")
	require.NoError(t, err)
	require.Empty(t, none)
	none, err = ms.ListTenantRolesForUser(ctx, "other-project", user1)
	require.NoError(t, err)
	require.Empty(t, none, "another project's roles are another project's")
}

// TestMembershipStore_RecordsWhoGrantedTheRole: every write that sets a
// role sets who granted it, and a write that keeps the role keeps its
// grantor: a grant a held role outranks leaves the grantor, a renewal or a
// higher grant replaces it, a change of role and a transfer name the
// account that made them, a domain join and a tenant's creation name the
// member.
func TestMembershipStore_RecordsWhoGrantedTheRole(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := newJoinFixture(ctx, t, dsn)
	grantedBy := func(user string) string {
		t.Helper()
		m, err := f.ms.GetMembership(ctx, f.projectID, f.tenantID, user)
		require.NoError(t, err)
		require.NotNil(t, m)
		return m.RoleGrantedBy
	}

	require.Empty(t, grantedBy(f.other), "a grant that names no grantor records none")
	joined, _, err := f.join(ctx)
	require.NoError(t, err)
	require.Equal(t, f.user, joined.RoleGrantedBy, "a member who joins by their domain granted their own membership")
	require.Equal(t, f.user, grantedBy(f.user))

	_, _, err = f.ms.GrantMembership(ctx, &service.TenantMembership{
		ProjectID: f.projectID, TenantID: f.tenantID, UserID: f.user,
		Source: service.MembershipSourceInvited, Role: service.RoleMember, RoleGrantedBy: f.other,
	})
	require.NoError(t, err)
	require.Equal(t, f.user, grantedBy(f.user), "a grant the held role outranks leaves who granted it")

	raised, changed, err := f.ms.GrantMembership(ctx, &service.TenantMembership{
		ProjectID: f.projectID, TenantID: f.tenantID, UserID: f.user,
		Source: service.MembershipSourceInvited, Role: service.RoleAdmin, RoleGrantedBy: f.other,
	})
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, f.other, raised.RoleGrantedBy, "a higher grant names its own grantor")

	demoted, was, err := f.ms.SetMemberRole(ctx, service.MemberRoleChange{
		ProjectID: f.projectID, TenantID: f.tenantID, UserID: f.user, Role: service.RoleMember, By: f.other,
	})
	require.NoError(t, err)
	require.Equal(t, service.RoleAdmin, was, "the role it was")
	require.Equal(t, f.other, demoted.RoleGrantedBy)
	promoted, _, err := f.ms.SetMemberRole(ctx, service.MemberRoleChange{
		ProjectID: f.projectID, TenantID: f.tenantID, UserID: f.user, Role: service.RoleAdmin, By: f.other, MayBeAdmin: true,
	})
	require.NoError(t, err)
	require.Equal(t, f.other, promoted.RoleGrantedBy, "a change of role names the owner or admin who made it")
	require.Equal(t, f.other, grantedBy(f.user))

	from, to, err := f.ms.TransferOwnership(ctx, f.projectID, f.tenantID, f.other, f.user)
	require.NoError(t, err)
	require.Equal(t, f.other, to.RoleGrantedBy, "the new owner got ownership from the old")
	require.Equal(t, f.other, from.RoleGrantedBy, "and the old owner made themselves an admin")

	user3, err := f.accounts.CreateUser(ctx, &service.User{Email: "u3@acme.com", Status: "active", CreatedAt: time.Now(), UpdatedAt: time.Now()})
	require.NoError(t, err)
	owned, membership, err := f.tenants.CreateOwnedTenant(ctx, service.OwnedTenantRequest{ProjectID: f.projectID, Name: "Side project", OwnerID: user3, MaxPerWindow: 10})
	require.NoError(t, err)
	require.Equal(t, user3, membership.RoleGrantedBy)
	stored, err := f.ms.GetMembership(ctx, f.projectID, owned.ID, user3)
	require.NoError(t, err)
	require.Equal(t, user3, stored.RoleGrantedBy, "the creator of a tenant made themselves its owner")
}

// TestRoleProvenanceMigration: 0084, run by a role under forced row-level
// security, gives every membership that exists no grantor (”), and the
// column takes a value from then on; rolled back, the column is gone and the
// membership with it untouched; it applies a second time, again with no
// grantor for what exists, whatever was written while it was there.
func TestRoleProvenanceMigration(t *testing.T) {
	adminDSN := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if adminDSN == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	dsn := ownedScratchDatabase(ctx, t, adminDSN)
	migrateToVersion(t, dsn, roleProvenanceVersion-1)
	conn, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	d := machineRemovalDB{ctx: ctx, t: t, conn: conn}

	d.exec(`INSERT INTO projects(id,storage_scope_id,created_at_ms,updated_at_ms) VALUES('acme','acme',1,1)`)
	d.scope("acme")
	d.exec(`INSERT INTO users(id,project_id,email,created_at_ms,updated_at_ms) VALUES('ann','acme','ann@example.test',1,1),('bob','acme','bob@example.test',1,1)`)
	d.exec(`INSERT INTO tenants(id,project_id,status,created_at_ms,updated_at_ms) VALUES('tenant','acme','claimed',1,1)`)
	d.exec(`INSERT INTO tenant_memberships(id,project_id,tenant_id,user_id,source,role,status,created_at_ms,updated_at_ms)
		VALUES('ann-membership','acme','tenant','ann','added','owner','active',1,1)`)

	grantors := func() map[string]string {
		t.Helper()
		rows, err := conn.Query(ctx, `SELECT user_id, role_granted_by FROM tenant_memberships WHERE project_id = 'acme'`)
		require.NoError(t, err)
		defer rows.Close()
		out := map[string]string{}
		for rows.Next() {
			var user, by string
			require.NoError(t, rows.Scan(&user, &by))
			out[user] = by
		}
		require.NoError(t, rows.Err())
		return out
	}
	columnExists := func() bool {
		t.Helper()
		return hasColumn(ctx, t, conn, "tenant_memberships", "role_granted_by")
	}

	require.False(t, columnExists())
	migrateToVersion(t, dsn, roleProvenanceVersion)
	require.True(t, columnExists())
	require.Equal(t, map[string]string{"ann": ""}, grantors(), "what exists has no grantor")

	d.exec(`INSERT INTO tenant_memberships(id,project_id,tenant_id,user_id,source,role,role_granted_by,status,created_at_ms,updated_at_ms)
		VALUES('bob-membership','acme','tenant','bob','added','admin','ann','active',1,1)`)
	require.Equal(t, map[string]string{"ann": "", "bob": "ann"}, grantors())

	migrateToVersion(t, dsn, roleProvenanceVersion-1)
	require.False(t, columnExists(), "rolled back, the column is gone")
	var roles int
	require.NoError(t, conn.QueryRow(ctx, `SELECT count(*) FROM tenant_memberships WHERE project_id = 'acme'`).Scan(&roles))
	require.Equal(t, 2, roles, "and the memberships are as they were")

	migrateToVersion(t, dsn, roleProvenanceVersion)
	require.Equal(t, map[string]string{"ann": "", "bob": ""}, grantors(), "migrated again, what exists has no grantor")
}
