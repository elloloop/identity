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

// ownerInvitationsVersion is the migration that revokes the invitations
// and set-up links that would give a tenant's ownership.
const ownerInvitationsVersion = 81

// TestOwnerInvitationsMigration: 0081, run by a role under forced row-level
// security, revokes every pending invitation or set-up link that would grant
// the owner role, in every project, and nothing else: a managed owner's
// reset link, which grants nothing, an admin's invitation and an owner
// invitation already accepted are left as they were. Rolled back, it
// restores nothing, and it applies a second time.
func TestOwnerInvitationsMigration(t *testing.T) {
	adminDSN := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if adminDSN == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	dsn := ownedScratchDatabase(ctx, t, adminDSN)
	migrateToVersion(t, dsn, ownerInvitationsVersion-1)
	conn, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	d := machineRemovalDB{ctx: ctx, t: t, conn: conn}

	invite := func(project, id, userID, role, status string) {
		t.Helper()
		d.exec(`INSERT INTO tenant_invitations(id,project_id,tenant_id,token_hash,email,invited_by,role,status,expires_at_ms,created_at_ms,user_id)
			VALUES($2,$1,$3,$2,$4,$5,$6,$7,$8,1,$9)`,
			project, project+"-"+id, project+"-tenant", id+"@example.test", project+"-owner", role, status, time.Now().Add(time.Hour).UnixMilli(), userID)
	}
	for _, project := range []string{"acme", "other"} {
		owner, managed, waiting := project+"-owner", project+"-managed-owner", project+"-waiting"
		d.exec(`INSERT INTO projects(id,storage_scope_id,created_at_ms,updated_at_ms) VALUES($1,$1,1,1)`, project)
		d.scope(project)
		d.exec(`INSERT INTO users(id,project_id,email,created_at_ms,updated_at_ms) VALUES($2,$1,$3,1,1),($4,$1,$5,1,1),($6,$1,$7,1,1)`,
			project, owner, owner+"@example.test", managed, managed+"@example.test", waiting, waiting+"@example.test")
		d.exec(`INSERT INTO tenants(id,project_id,status,created_at_ms,updated_at_ms) VALUES($2,$1,'claimed',1,1)`, project, project+"-tenant")
		for _, member := range []string{owner, managed} {
			d.exec(`INSERT INTO tenant_memberships(id,project_id,tenant_id,user_id,source,role,status,created_at_ms,updated_at_ms)
				VALUES($2,$1,$3,$4,'added','owner','active',1,1)`, project, member+"-membership", project+"-tenant", member)
		}
		invite(project, "ordinary-owner", "", service.RoleOwner, service.InvitationStatusPending)
		invite(project, "setup-owner", waiting, service.RoleOwner, service.InvitationStatusPending)
		invite(project, "reset-owner", managed, service.RoleOwner, service.InvitationStatusPending)
		invite(project, "ordinary-admin", "", service.RoleAdmin, service.InvitationStatusPending)
		invite(project, "accepted-owner", "", service.RoleOwner, service.InvitationStatusAccepted)
	}

	migrateToVersion(t, dsn, ownerInvitationsVersion)
	statuses := func(project string) map[string]string {
		t.Helper()
		rows, err := conn.Query(ctx, `SELECT id, status FROM tenant_invitations WHERE project_id=$1`, project)
		require.NoError(t, err)
		defer rows.Close()
		out := map[string]string{}
		for rows.Next() {
			var id, status string
			require.NoError(t, rows.Scan(&id, &status))
			out[id[len(project)+1:]] = status
		}
		require.NoError(t, rows.Err())
		return out
	}
	want := map[string]string{
		"ordinary-owner": service.InvitationStatusRevoked,
		"setup-owner":    service.InvitationStatusRevoked,
		"reset-owner":    service.InvitationStatusPending,
		"ordinary-admin": service.InvitationStatusPending,
		"accepted-owner": service.InvitationStatusAccepted,
	}
	for _, project := range []string{"acme", "other"} {
		require.Equal(t, want, statuses(project), project)
	}

	migrateToVersion(t, dsn, ownerInvitationsVersion-1)
	require.Equal(t, want, statuses("acme"), "rolled back, nothing is restored")
	migrateToVersion(t, dsn, ownerInvitationsVersion)
	require.Equal(t, want, statuses("acme"))
}
