package postgres

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/graph"

	"github.com/elloloop/identity/internal/repo/conformance"
	"github.com/elloloop/identity/internal/service"
)

// TestPostgres_Smoke exercises postgres-driver-specific behaviour
// (case-insensitive email lookup, pgerror→service.ErrAlreadyExists
// translation, OAuth-identity composite uniqueness via the Postgres
// unique index) against a live Postgres pointed to by
// GATEWAY_TEST_POSTGRES_DSN. Skips when the env var is unset so the
// default unit-test job in CI passes without a backing service.
//
// Driver-agnostic Repository semantics live in TestConformance.
func TestPostgres_Smoke(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping postgres smoke test")
	}
	runRepositorySmoke(t, dsn, "smoke-tenant")
}

// TestConformance runs the driver-agnostic Repository conformance suite
// against a live Postgres. CI's `Conformance / postgres` matrix entry
// invokes this test; locally `make conformance-all` does the same
// after `make services-up`.
//
// Each subtest gets a fresh tenant id so state never leaks between
// subtests, and Close() is registered on every constructed pool.
func TestConformance(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping postgres conformance")
	}
	// truncateAll is a single one-shot at suite start, so a bounded context is
	// fine here. The per-repo construction below must NOT share this context:
	// a deadline is an absolute wall-clock instant, and the conformance suite
	// makes dozens of NewRepo calls in sequence. Threading one suite-wide
	// deadline through every New() means later subtests inherit a context that
	// has already elapsed — under the slow merged `-race` coverage job the suite
	// runs longer than any fixed budget, so every construction past the deadline
	// fails its pool ping with "ping: context deadline exceeded". Each
	// construction gets its own fresh context (via constructCtx) instead,
	// matching the sqlite/memory conformance drivers that build under an
	// unbounded context.
	truncateCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.NoError(t, truncateAll(truncateCtx, dsn))

	// constructCtx returns a fresh per-call context for one repo construction
	// (pool ping + migrate + project seed), scoped to the calling subtest so it
	// never inherits an already-elapsed suite-wide deadline.
	constructCtx := func(t *testing.T) context.Context {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		t.Cleanup(cancel)
		return ctx
	}

	driver := conformance.Driver{
		Name: "postgres",
		ChangeProjectPolicy: func(t *testing.T, base service.Repository) {
			t.Helper()
			scoped := base.(*pgRepository)
			for _, status := range []string{"suspended", "active"} {
				if _, err := scoped.pool.Exec(context.Background(), "UPDATE projects SET status=$2 WHERE id=$1", scoped.projectID, status); err != nil {
					t.Fatal(err)
				}
			}
		},
		WriteProjectConfig: func(t *testing.T, base service.Repository, configJSON string) {
			t.Helper()
			scoped := base.(*pgRepository)
			if _, err := scoped.pool.Exec(context.Background(), "UPDATE projects SET config_json=$2::jsonb WHERE id=$1", scoped.projectID, configJSON); err != nil {
				t.Fatal(err)
			}
		},
		AdmitToTenant: func(t *testing.T, base service.Repository, name, userID string) string {
			t.Helper()
			scoped := base.(*pgRepository)
			ctx := context.Background()
			// Tenant ids are unique across projects; the project's own prefix
			// keeps each test's tenants apart.
			tenantID := scoped.projectID + "-" + name
			_, err := scoped.pool.Exec(ctx, `INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms)
 VALUES ($1, $2, $1, 'claimed', 1, 1) ON CONFLICT (id) DO NOTHING`, tenantID, scoped.projectID)
			require.NoError(t, err)
			_, err = scoped.pool.Exec(ctx, `INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, source, role, status, created_at_ms, updated_at_ms)
 VALUES ($1, $2, $3, $4, 'added', 'member', 'active', 1, 1) ON CONFLICT (id) DO NOTHING`, tenantID+"-"+userID, scoped.projectID, tenantID, userID)
			require.NoError(t, err)
			return tenantID
		},
		Reopen: func(t *testing.T, base service.Repository) service.Repository {
			t.Helper()
			old := base.(*pgRepository)
			old.Close()
			next, err := New(constructCtx(t), Config{DSN: dsn, MaxConns: 5, ConnTimeout: 5 * time.Second, ProjectID: old.projectID})
			require.NoError(t, err)
			t.Cleanup(next.Close)
			return next
		},
		NewRepo: func(t *testing.T) service.Repository {
			t.Helper()
			ctx := constructCtx(t)
			// Each repo binds to a fresh project (its storage shard). The
			// project_id → projects(id) FK (migration 0015) requires the row
			// to exist before any data-plane write, so seed it here — in
			// production EnsureDefaultProject does the equivalent at boot.
			projectID := fmt.Sprintf("postgres-conformance-%d", time.Now().UnixNano())
			fresh, err := New(ctx, Config{
				DSN:         dsn,
				MaxConns:    5,
				ConnTimeout: 5 * time.Second,
				AutoMigrate: true,
				ProjectID:   projectID,
			})
			require.NoError(t, err)
			t.Cleanup(fresh.Close)
			seedProject(ctx, t, fresh, projectID)
			return fresh
		},
		// Binding a project on postgres seeds its projects(id) row (the
		// project_id FK target from migration 0015) and rebinds the shared
		// pool to it via WithProject, exercising the real per-request scoping.
		BindProject: func(t *testing.T, base service.Repository, projectID string) service.Repository {
			t.Helper()
			pg := base.(*pgRepository)
			seedProject(constructCtx(t), t, pg, projectID)
			return pg.WithProject(projectID)
		},
		Now:            conformanceNow,
		Elapse:         conformanceElapse,
		SeedInvitation: seedInvitation,
	}
	conformance.RunConformance(t, driver)
	conformance.RunNonHumanIdentityDelegationConformance(t, driver)
	conformance.RunOIDCProviderConformance(t, driver)
	conformance.RunNonHumanIdentityConformance(t, driver)
}

// seedInvitation writes inv as an account invitation of repo's project, as the
// graph does.
func seedInvitation(t *testing.T, repo service.Repository, inv service.InvitationRecord) string {
	t.Helper()
	scoped := repo.(*pgRepository)
	id := newID()
	_, err := scoped.pool.Exec(context.Background(), `
		INSERT INTO user_invitations
		  (id, project_id, token_hash, email, user_id, invited_by, role,
		   expires_at_ms, accepted_at_ms, created_at_ms)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		id, scoped.projectID, inv.TokenHash, inv.Email, inv.UserID, inv.InvitedBy, inv.Role,
		inv.ExpiresAt, inv.AcceptedAt, inv.CreatedAt)
	require.NoError(t, err)
	return id
}

// seedProject inserts the projects(id) row a project-scoped data-plane write
// needs to satisfy the project_id foreign key added in migration 0015. The
// storage scope is derived from the id so two distinct projects never
// collide on the projects.storage_scope_id unique index.
func seedProject(ctx context.Context, t *testing.T, repo *pgRepository, projectID string) {
	t.Helper()
	_, err := NewProjectStore(repo, true, nil).createProject(ctx, &Project{
		ID:             projectID,
		StorageScopeID: "scope-" + projectID,
		Name:           projectID,
	})
	require.NoError(t, err)
}

// runRepositorySmoke is the shared driver-specific smoke body called
// from the env-driven TestPostgres_Smoke and the testcontainers-driven
// TestPostgres_Container (see repo_dockertest_test.go). The
// driver-agnostic Repository semantics live in TestConformance — this
// body only covers checks where the Postgres driver layers on top of
// the contract (case-insensitive emails, pg unique-constraint→
// ErrAlreadyExists translation).
func runRepositorySmoke(t *testing.T, dsn, projectID string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	require.NoError(t, truncateAll(ctx, dsn))

	cfg := Config{
		DSN:         dsn,
		MaxConns:    5,
		ConnTimeout: 5 * time.Second,
		AutoMigrate: true,
		ProjectID:   projectID,
	}
	repo, err := New(ctx, cfg)
	require.NoError(t, err)
	defer repo.Close()
	seedProject(ctx, t, repo, projectID)

	now := time.Now()
	id, err := repo.CreateUser(ctx, &service.User{
		Email:     "alice@example.com",
		Name:      "Alice",
		Role:      "admin",
		Status:    "active",
		CreatedAt: now,
		UpdatedAt: now,
	})
	require.NoError(t, err)
	require.NotEmpty(t, id)

	// The lookup goes through the email_fold column its unique index is
	// built on; the conformance suite pins the folding rule itself.
	byEmail, err := repo.FindUserByEmail(ctx, "Alice@Example.com")
	require.NoError(t, err)
	require.NotNil(t, byEmail)
	require.Equal(t, id, byEmail.ID)

	// pgerror → service.ErrAlreadyExists translation lives in
	// wrapPgErr; assert the wiring carries through on duplicate
	// inserts.
	_, err = repo.CreateUser(ctx, &service.User{
		Email: "alice@example.com", Name: "Alice2", CreatedAt: now, UpdatedAt: now,
	})
	require.ErrorIs(t, err, service.ErrAlreadyExists)

	require.NoError(t, repo.CreateOAuthIdentity(ctx, &service.OAuthIdentity{
		UserID: id, Provider: "google", ProviderUserID: "google-uid-1",
		EmailAtLinkTime: "alice@example.com", CreatedAt: time.Now().UnixMilli(),
	}))
	err = repo.CreateOAuthIdentity(ctx, &service.OAuthIdentity{
		UserID: id, Provider: "google", ProviderUserID: "google-uid-1",
		EmailAtLinkTime: "alice@example.com", CreatedAt: time.Now().UnixMilli(),
	})
	require.ErrorIs(t, err, service.ErrAlreadyExists)
}

// truncateAll wipes every table the postgres repo owns. We do this
// directly via a fresh pool because the service.Repository interface
// has no truncate method (and shouldn't).
func truncateAll(ctx context.Context, dsn string) error {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()

	// Migrate up so the tables exist before truncate.
	if err := runMigrations(dsn); err != nil {
		return err
	}

	const stmt = `
		TRUNCATE TABLE
			non_human_identity_creation_receipts,
			admin_help_requests,
			login_challenges,
			recovery_codes,
			totp_secrets,
			passkey_challenges,
			passkeys,
			qr_login_sessions,
			oauth_one_time_codes,
			native_token_redemptions,
			attested_devices,
			assurance_challenges,
			user_invitations,
			audit_events,
			group_memberships,
			groups,
			oauth_identities,
			email_change_tokens,
			email_verification_tokens,
			password_reset_tokens,
			sessions,
			refresh_tokens,
			tenant_invitations,
			tenant_member_removals,
			tenant_memberships,
			login_policies,
			domains,
			tenants,
			project_auth_domains,
			project_credentials,
			platform_admin_grants,
			projects,
			users
		RESTART IDENTITY CASCADE`
	_, err = pool.Exec(ctx, stmt)
	return err
}

// TestPostgres_ConfigValidation exercises the env / default plumbing.
// It does not require a running Postgres.
func TestPostgres_ConfigValidation(t *testing.T) {
	cfg := Config{}
	cfg.applyDefaults()
	require.Equal(t, DefaultMaxConns, cfg.MaxConns)
	require.Equal(t, DefaultConnTimeout, cfg.ConnTimeout)

	require.Error(t, cfg.validate(), "empty DSN must fail validation")

	cfg.DSN = "postgres://x:y@localhost:5432/db"
	require.Error(t, cfg.validate(), "missing tenant must fail")

	cfg.ProjectID = "test"
	require.NoError(t, cfg.validate())
}

func TestPostgres_DBAtomicQueriesAndEdges(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping postgres DB coverage test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	require.NoError(t, truncateAll(ctx, dsn))

	projectID := fmt.Sprintf("db-project-%d", time.Now().UnixNano())
	repo, err := New(ctx, Config{
		DSN:         dsn,
		MaxConns:    5,
		ConnTimeout: 5 * time.Second,
		AutoMigrate: true,
		ProjectID:   projectID,
	})
	require.NoError(t, err)
	defer repo.Close()
	seedProject(ctx, t, repo, projectID)

	userID := "db-user-1"
	groupID := "db-group-1"
	refreshID := "db-refresh-1"
	passkeyID := "db-passkey-1"
	qrID := "db-qr-1"
	createdAt := int64(1_700_000_000_000)

	result, err := repo.ExecuteAtomic(ctx, projectID, "actor", []graph.Operation{
		{
			Type:   graph.OpCreateNode,
			TypeID: dbTypeUser,
			NodeID: userID,
			Data: map[string]any{
				dbUfEmail:            "db-user@example.com",
				dbUfName:             "DB User",
				dbUfRole:             "admin",
				dbUfAvatarURL:        "https://example.com/avatar.png",
				dbUfCreatedAt:        createdAt,
				dbUfUpdatedAt:        createdAt,
				dbUfPasswordHash:     "hash",
				dbUfTOTPRequired:     true,
				dbUfFailedLoginCount: int64(2),
				dbUfLockedUntil:      int64(3),
				dbUfStatus:           "active",
				dbUfRecoveryEmail:    "recover@example.com",
				dbUfInvitedBy:        "inviter",
				dbUfInvitedAt:        int64(4),
				dbUfQuotaBytes:       int64(1024),
				dbUfDeactivatedAt:    int64(0),
				dbUfLastLoginAt:      int64(5),
				dbUfEmailVerified:    true,
				dbUfEmailVerifiedAt:  int64(6),
			},
		},
		{
			Type:   graph.OpCreateNode,
			TypeID: dbTypeWorkingGroup,
			NodeID: groupID,
			Data: map[string]any{
				dbGfName:        "Core Team",
				dbGfDescription: "Core product team",
				dbGfCreatedBy:   userID,
				dbGfCreatedAt:   createdAt,
				dbGfUpdatedAt:   createdAt,
			},
		},
		{
			Type:   graph.OpCreateNode,
			TypeID: dbTypePasswordReset,
			NodeID: "db-reset-1",
			Data: map[string]any{
				dbPrfTokenHash: "reset-hash",
				dbPrfUserID:    userID,
				dbPrfExpiresAt: createdAt + 1000,
				dbPrfCreatedAt: createdAt,
				dbPrfEmail:     "reset@example.com",
			},
		},
		{
			Type:   graph.OpCreateNode,
			TypeID: dbTypeInvitation,
			NodeID: "db-invitation-1",
			Data: map[string]any{
				dbInvTokenHash:  "inv-hash",
				dbInvEmail:      "invitee@example.com",
				dbInvUserID:     userID,
				dbInvInvitedBy:  userID,
				dbInvRole:       "member",
				dbInvExpiresAt:  createdAt + 1000,
				dbInvAcceptedAt: int64(0),
				dbInvCreatedAt:  createdAt,
			},
		},
		{
			Type:   graph.OpCreateNode,
			TypeID: dbTypeAuditEvent,
			NodeID: "db-audit-1",
			Data: map[string]any{
				dbAfEventType:    "user.created",
				dbAfActorUserID:  userID,
				dbAfTargetUserID: userID,
				dbAfIPAddress:    "127.0.0.1",
				dbAfUserAgent:    "test-non-human-identity",
				dbAfSuccess:      true,
				dbAfDetails:      `{"source":"test"}`,
				dbAfCreatedAt:    createdAt,
				dbAfTraceID:      "4bf92f3577b34da6a3ce929d0e0e4736",
				dbAfRequestID:    "req-1",
			},
		},
		{
			Type:   graph.OpCreateNode,
			TypeID: dbTypeAdminHelpReq,
			NodeID: "db-help-1",
			Data: map[string]any{
				dbHfEmail:      "help@example.com",
				dbHfReason:     "locked out",
				dbHfSourceIP:   "127.0.0.2",
				dbHfUserAgent:  "help-non-human-identity",
				dbHfStatus:     "pending",
				dbHfCreatedAt:  createdAt,
				dbHfResolvedAt: int64(0),
			},
		},
		{
			Type:       graph.OpCreateEdge,
			EdgeTypeID: dbEdgeMemberOf,
			FromNodeID: userID,
			ToNodeID:   groupID,
		},
	})
	require.NoError(t, err)
	require.True(t, result.Success)
	require.ElementsMatch(t, []string{userID, groupID, "db-reset-1", "db-invitation-1", "db-audit-1", "db-help-1"}, result.CreatedNodeIDs)

	_, err = repo.CreateRefreshToken(ctx, &service.RefreshTokenRecord{
		NodeID:     refreshID,
		TokenHash:  "refresh-hash",
		UserID:     userID,
		ExpiresAt:  createdAt + 2000,
		CreatedAt:  createdAt,
		LastUsedAt: createdAt,
		DeviceName: "laptop",
		IPAddress:  "127.0.0.3",
		UserAgent:  "refresh-non-human-identity",
	})
	require.NoError(t, err)
	_, err = repo.CreatePasskeyCredential(ctx, &service.PasskeyCredRecord{
		NodeID:       passkeyID,
		CredentialID: "passkey-lookup-id",
		UserID:       userID,
		PublicKey:    "public-key",
		SignCount:    1,
		DeviceName:   "security key",
		CreatedAt:    createdAt,
		LastUsedAt:   createdAt,
	})
	require.NoError(t, err)
	_, err = repo.CreateQrLoginSession(ctx, &service.QrLoginSessionRecord{
		NodeID:        qrID,
		SessionID:     "qr-session",
		Status:        "pending",
		UserID:        userID,
		NewDeviceInfo: "new device",
		ExpiresAt:     createdAt + 3000,
		CreatedAt:     createdAt,
		UpdatedAt:     createdAt,
	})
	require.NoError(t, err)

	userNode, err := repo.GetNode(ctx, projectID, "actor", dbTypeUser, userID)
	require.NoError(t, err)
	require.Equal(t, "db-user@example.com", userNode.Payload[dbUfEmail])
	groupNode, err := repo.GetNode(ctx, projectID, "actor", dbTypeWorkingGroup, groupID)
	require.NoError(t, err)
	require.Equal(t, "Core Team", groupNode.Payload[dbGfName])
	refreshNode, err := repo.GetNode(ctx, projectID, "actor", dbTypeRefreshToken, refreshID)
	require.NoError(t, err)
	require.Equal(t, "refresh-hash", refreshNode.Payload[dbRfTokenHash])
	passkeyNode, err := repo.GetNode(ctx, projectID, "actor", dbTypePasskey, passkeyID)
	require.NoError(t, err)
	require.Equal(t, "passkey-lookup-id", passkeyNode.Payload[dbPkfCredentialID])
	auditNode, err := repo.GetNode(ctx, projectID, "actor", dbTypeAuditEvent, "db-audit-1")
	require.NoError(t, err)
	require.Equal(t, "user.created", auditNode.Payload[dbAfEventType])
	require.Equal(t, "4bf92f3577b34da6a3ce929d0e0e4736", auditNode.Payload[dbAfTraceID])
	require.Equal(t, "req-1", auditNode.Payload[dbAfRequestID])
	helpNode, err := repo.GetNode(ctx, projectID, "actor", dbTypeAdminHelpReq, "db-help-1")
	require.NoError(t, err)
	require.Equal(t, "help@example.com", helpNode.Payload[dbHfEmail])

	requireQueryCount(ctx, t, repo, dbTypeUser, map[string]any{dbUfEmail: "DB-USER@EXAMPLE.COM", dbUfTOTPRequired: true, dbUfFailedLoginCount: int64(2)}, 1)
	requireQueryCount(ctx, t, repo, dbTypeWorkingGroup, map[string]any{dbGfName: "Core Team", dbGfCreatedAt: createdAt}, 1)
	requireQueryCount(ctx, t, repo, dbTypeRefreshToken, map[string]any{dbRfTokenHash: "refresh-hash", dbRfUserID: userID}, 1)
	requireQueryCount(ctx, t, repo, dbTypePasswordReset, map[string]any{dbPrfTokenHash: "reset-hash", dbPrfExpiresAt: createdAt + 1000, dbPrfEmail: "reset@example.com"}, 1)
	reset, err := repo.FindPasswordResetTokenByHash(ctx, "reset-hash")
	require.NoError(t, err)
	require.Equal(t, "reset@example.com", reset.Email)
	requireQueryCount(ctx, t, repo, dbTypePasskey, map[string]any{dbPkfCredentialID: "passkey-lookup-id", dbPkfDeviceName: "security key"}, 1)
	requireQueryCount(ctx, t, repo, dbTypeAuditEvent, map[string]any{dbAfEventType: "user.created", dbAfSuccess: true}, 1)
	requireQueryCount(ctx, t, repo, dbTypeAdminHelpReq, map[string]any{dbHfEmail: "HELP@EXAMPLE.COM", dbHfStatus: "pending"}, 1)

	foundUsers, err := repo.SearchNodes(ctx, projectID, "actor", dbTypeUser, "db-user")
	require.NoError(t, err)
	require.Len(t, foundUsers, 1)
	foundGroups, err := repo.SearchNodes(ctx, projectID, "actor", dbTypeWorkingGroup, "product")
	require.NoError(t, err)
	require.Len(t, foundGroups, 1)
	empty, err := repo.SearchNodes(ctx, projectID, "actor", dbTypeUser, "   ")
	require.NoError(t, err)
	require.Nil(t, empty)

	edgesFrom, err := repo.GetEdgesFrom(ctx, projectID, "actor", userID, dbEdgeMemberOf)
	require.NoError(t, err)
	require.Len(t, edgesFrom, 1)
	edgesTo, err := repo.GetEdgesTo(ctx, projectID, "actor", groupID, dbEdgeMemberOf)
	require.NoError(t, err)
	require.Len(t, edgesTo, 1)
	otherEdges, err := repo.GetEdgesFrom(ctx, projectID, "actor", userID, 999)
	require.NoError(t, err)
	require.Nil(t, otherEdges)

	_, err = repo.ExecuteAtomic(ctx, projectID, "actor", []graph.Operation{
		{Type: graph.OpUpdateNode, TypeID: dbTypeUser, NodeID: userID, Patch: map[string]any{dbUfName: "DB User Updated", dbUfQuotaBytes: int64(2048)}},
		{Type: graph.OpUpdateNode, TypeID: dbTypeWorkingGroup, NodeID: groupID, Patch: map[string]any{dbGfDescription: "Updated description"}},
		{Type: graph.OpUpdateNode, TypeID: dbTypeAdminHelpReq, NodeID: "db-help-1", Patch: map[string]any{dbHfStatus: "resolved", dbHfResolvedBy: userID, dbHfResolvedAt: createdAt + 4000}},
		{Type: graph.OpUpdateNode, TypeID: dbTypePasskey, NodeID: passkeyID, Patch: map[string]any{dbPkfDeviceName: "renamed key", dbPkfLastUsedAt: createdAt + 5000, "4": int64(2)}},
		{Type: graph.OpUpdateNode, TypeID: dbTypeQrLoginSession, NodeID: qrID, Patch: map[string]any{"2": "approved", "3": userID, "7": "approved device", "8": createdAt + 6000, "10": createdAt + 7000}},
	})
	require.NoError(t, err)
	updatedUser, err := repo.GetUser(ctx, userID)
	require.NoError(t, err)
	require.Equal(t, "DB User Updated", updatedUser.Name)
	require.EqualValues(t, 2048, updatedUser.QuotaBytes)

	_, err = repo.ExecuteAtomic(ctx, projectID, "actor", []graph.Operation{
		{Type: graph.OpDeleteEdge, EdgeTypeID: dbEdgeMemberOf, FromNodeID: userID, ToNodeID: groupID},
		{Type: graph.OpDeleteNode, TypeID: dbTypePasskey, NodeID: passkeyID},
		{Type: graph.OpDeleteNode, TypeID: dbTypeRefreshToken, NodeID: refreshID},
		{Type: graph.OpDeleteNode, TypeID: dbTypeWorkingGroup, NodeID: groupID},
	})
	require.NoError(t, err)
	edgesAfterDelete, err := repo.GetEdgesFrom(ctx, projectID, "actor", userID, dbEdgeMemberOf)
	require.NoError(t, err)
	require.Empty(t, edgesAfterDelete)

	_, err = repo.GetNode(ctx, projectID, "actor", 999, "anything")
	require.Error(t, err)
	_, err = repo.QueryNodes(ctx, projectID, "actor", 999, nil)
	require.Error(t, err)
	_, err = repo.SearchNodes(ctx, projectID, "actor", 999, "anything")
	require.Error(t, err)
	_, err = repo.ExecuteAtomic(ctx, projectID, "actor", []graph.Operation{{Type: graph.OpCreateNode, TypeID: 999}})
	require.Error(t, err)
}

func requireQueryCount(ctx context.Context, t *testing.T, repo *pgRepository, typeID int, filter map[string]any, want int) {
	t.Helper()

	nodes, err := repo.QueryNodes(ctx, repo.projectID, "actor", typeID, filter)
	require.NoError(t, err)
	require.Len(t, nodes, want)
}

// The admin surfaces issue a temporary password through the graph layer
// (InviteUser create_immediately, ResetUserPassword): the flag that forces its
// change must travel in the same create or patch as the hash.
func TestPostgres_DBAtomicPasswordChangeRequired(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping postgres DB coverage test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.NoError(t, truncateAll(ctx, dsn))
	projectID := fmt.Sprintf("pcr-project-%d", time.Now().UnixNano())
	repo, err := New(ctx, Config{DSN: dsn, MaxConns: 5, ConnTimeout: 5 * time.Second, AutoMigrate: true, ProjectID: projectID})
	require.NoError(t, err)
	defer repo.Close()
	seedProject(ctx, t, repo, projectID)

	_, err = repo.ExecuteAtomic(ctx, projectID, "actor", []graph.Operation{{
		Type: graph.OpCreateNode, TypeID: dbTypeUser, NodeID: "pcr-user",
		Data: map[string]any{
			dbUfEmail: "pcr@example.com", dbUfStatus: "active", dbUfPasswordHash: "issued",
			dbUfPasswordChangeRequired: true,
		},
	}})
	require.NoError(t, err)
	node, err := repo.GetNode(ctx, projectID, "actor", dbTypeUser, "pcr-user")
	require.NoError(t, err)
	require.Equal(t, true, node.Payload[dbUfPasswordChangeRequired])

	_, err = repo.ExecuteAtomic(ctx, projectID, "actor", []graph.Operation{{
		Type: graph.OpUpdateNode, TypeID: dbTypeUser, NodeID: "pcr-user",
		Patch: map[string]any{dbUfPasswordHash: "own", dbUfPasswordChangeRequired: false},
	}})
	require.NoError(t, err)
	u, err := repo.GetUser(ctx, "pcr-user")
	require.NoError(t, err)
	require.False(t, u.PasswordChangeRequired)
	require.Equal(t, "own", u.PasswordHash)
}

// The admin surfaces read users through the graph layer: a non-human
// identity's kind and owner travel with it, and a human reads back as a human.
func TestPostgres_DBUserNodeCarriesNonHumanIdentityKindAndOwner(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping postgres DB coverage test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.NoError(t, truncateAll(ctx, dsn))
	projectID := fmt.Sprintf("non-human-identity-project-%d", time.Now().UnixNano())
	repo, err := New(ctx, Config{DSN: dsn, MaxConns: 5, ConnTimeout: 5 * time.Second, AutoMigrate: true, ProjectID: projectID})
	require.NoError(t, err)
	defer repo.Close()
	seedProject(ctx, t, repo, projectID)

	now := time.Now()
	owner, err := repo.CreateUser(ctx, &service.User{Email: "owner@example.com", Status: "active", Role: "member", CreatedAt: now, UpdatedAt: now})
	require.NoError(t, err)
	recipient, err := repo.CreateUser(ctx, &service.User{Email: "recipient@example.com", Status: "active", Role: "member", CreatedAt: now, UpdatedAt: now})
	require.NoError(t, err)
	nonHumanIdentity, err := repo.CreateUser(ctx, &service.User{
		Name: "Helper", Status: "active", Role: "member", CreatedAt: now, UpdatedAt: now,
		Kind: service.UserKindNonHuman, OwnerUserID: owner, PendingOwnerUserID: recipient,
	})
	require.NoError(t, err)

	node, err := repo.GetNode(ctx, projectID, "actor", dbTypeUser, nonHumanIdentity)
	require.NoError(t, err)
	require.Equal(t, service.UserKindNonHuman, node.Payload[dbUfKind])
	require.Equal(t, owner, node.Payload[dbUfOwnerUserID])
	require.Equal(t, recipient, node.Payload[dbUfPendingOwnerUserID])
	node, err = repo.GetNode(ctx, projectID, "actor", dbTypeUser, owner)
	require.NoError(t, err)
	require.Equal(t, service.UserKindHuman, node.Payload[dbUfKind])
	require.Equal(t, "", node.Payload[dbUfOwnerUserID])
	require.Equal(t, "", node.Payload[dbUfPendingOwnerUserID])
}

// The admin surfaces read users through the graph layer: a username account's
// username travels with it.
func TestPostgres_DBUserNodeCarriesUsername(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping postgres DB coverage test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.NoError(t, truncateAll(ctx, dsn))
	projectID := fmt.Sprintf("un-project-%d", time.Now().UnixNano())
	repo, err := New(ctx, Config{DSN: dsn, MaxConns: 5, ConnTimeout: 5 * time.Second, AutoMigrate: true, ProjectID: projectID})
	require.NoError(t, err)
	defer repo.Close()
	seedProject(ctx, t, repo, projectID)

	now := time.Now()
	id, err := repo.CreateUser(ctx, &service.User{Username: "rob.smith", Name: "Robert", Status: "active", Role: "member", CreatedAt: now, UpdatedAt: now})
	require.NoError(t, err)
	node, err := repo.GetNode(ctx, projectID, "actor", dbTypeUser, id)
	require.NoError(t, err)
	require.Equal(t, "rob.smith", node.Payload[dbUfUsername])
	nodes, err := repo.QueryNodes(ctx, projectID, "actor", dbTypeUser, nil)
	require.NoError(t, err)
	require.Len(t, nodes, 1)
	require.Equal(t, "rob.smith", nodes[0].Payload[dbUfUsername])
	found, err := repo.SearchNodes(ctx, projectID, "actor", dbTypeUser, "rob.sm")
	require.NoError(t, err)
	require.Len(t, found, 1, "search matches the username")
}
