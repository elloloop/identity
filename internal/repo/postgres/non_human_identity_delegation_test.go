package postgres

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/elloloop/identity/internal/service"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

func TestNonHumanIdentityDelegationRowLevelSecurityAndControlPlaneRevocation(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	require.NoError(t, Migrate(dsn))
	projectA := fmt.Sprintf("delegation-rls-a-%d", time.Now().UnixNano())
	projectB := projectA + "-other"
	admin, err := New(ctx, Config{DSN: dsn, MaxConns: 2, ConnTimeout: 5 * time.Second, ProjectID: projectA})
	require.NoError(t, err)
	defer admin.Close()
	seedProject(ctx, t, admin, projectA)
	seedProject(ctx, t, admin, projectB)
	roleDSN := provisionRLSAppRole(ctx, t, dsn)
	repo, err := New(ctx, Config{DSN: roleDSN, MaxConns: 2, ConnTimeout: 5 * time.Second, ProjectID: projectA})
	require.NoError(t, err)
	defer repo.Close()
	client := &service.OAuthClient{ID: "native-rls", Kind: service.OAuthClientNativePublic, Revision: 1, CreatedAt: 1, UpdatedAt: 1, Registration: service.OAuthClientRegistration{Name: "Example desktop", RedirectURIs: []string{"http://127.0.0.1/callback"}, Resources: []service.OAuthResourceBounds{{Resource: "urn:example:files", Product: "files", Scopes: []string{"read"}}}, GrantTypes: []string{service.OAuthGrantAuthorizationCode}}}
	require.NoError(t, repo.CreateOAuthClient(ctx, client))
	request := &service.NonHumanIdentityAuthorization{ID: "request-rls", ClientID: client.ID, ClientRevision: 1, RedirectURI: client.Registration.RedirectURIs[0], Resource: client.Registration.Resources[0].Resource, Product: "files", Scopes: []string{"read"}, Challenge: strings.Repeat("a", 43), Decision: service.NonHumanIdentityAuthorizationPending, Revision: 1, CreatedAtMs: 1, ExpiresAtMs: 60000}
	require.NoError(t, repo.CreateNonHumanIdentityAuthorization(ctx, request))
	raw, err := pgx.Connect(ctx, roleDSN)
	require.NoError(t, err)
	defer func() { _ = raw.Close(ctx) }()
	for _, project := range []string{"", projectB, projectA} {
		_, err = raw.Exec(ctx, `SELECT set_config('app.current_project_id',$1,false)`, project)
		require.NoError(t, err)
		var count int
		require.NoError(t, raw.QueryRow(ctx, `SELECT count(*) FROM non_human_identity_authorizations`).Scan(&count))
		if project == projectA {
			require.Equal(t, 1, count)
		} else {
			require.Zero(t, count)
			tag, err := raw.Exec(ctx, `UPDATE non_human_identity_authorizations SET revoked_at_ms=1`)
			require.NoError(t, err)
			require.Zero(t, tag.RowsAffected())
			_, err = raw.Exec(ctx, `INSERT INTO non_human_identity_delegation_refresh_tokens(project_id,token_hash,authorization_id,expires_at_ms) VALUES($1,'injected','request-rls',100)`, projectA)
			require.Error(t, err)
		}
	}
	_, err = raw.Exec(ctx, `SELECT set_config('app.current_project_id','',false)`)
	require.NoError(t, err)
	// Tenant and domain changes revoke only the authority of the people they
	// govern (0046): give each grant they must revoke an owner on the domain.
	// The database records the revocation of an owned grant, never of a
	// request no owner has approved.
	now := time.Now()
	governed, err := repo.CreateUser(ctx, &service.User{Email: "human@governance.example.test", Status: "active", CreatedAt: now, UpdatedAt: now})
	require.NoError(t, err)
	createOwned := func(id string) {
		t.Helper()
		grant := request.Clone()
		grant.ID = id
		require.NoError(t, repo.CreateNonHumanIdentityAuthorization(ctx, grant))
		_, err := raw.Exec(ctx, `SELECT set_config('app.current_project_id',$1,false)`, projectA)
		require.NoError(t, err)
		// The record and the column it is found by name the same owner, as
		// the store writes them; a grant whose two disagree is refused.
		_, err = raw.Exec(ctx, `UPDATE non_human_identity_authorizations SET owner_id=$2, data_json=jsonb_set(data_json,'{OwnerID}',to_jsonb($2::TEXT)) WHERE project_id=$1 AND id=$3`, projectA, governed, id)
		require.NoError(t, err)
		_, err = raw.Exec(ctx, `SELECT set_config('app.current_project_id','',false)`)
		require.NoError(t, err)
	}
	recorded := func(cause string) string {
		return fmt.Sprintf(`{%s,"owner_id":%q}`, cause, governed)
	}
	createOwned("status-owned")
	_, err = raw.Exec(ctx, `UPDATE projects SET status='suspended' WHERE id=$1`, projectA)
	require.NoError(t, err)
	var originalScope string
	require.NoError(t, raw.QueryRow(ctx, `SELECT current_setting('app.current_project_id',true)`).Scan(&originalScope))
	require.Empty(t, originalScope, "control-plane mutation must restore connection scope")
	stored, err := repo.GetNonHumanIdentityAuthorization(ctx, request.ID)
	require.NoError(t, err)
	require.NotZero(t, stored.RevokedAtMs, "project control-plane mutation must fence grants even without data-plane GUC")
	requireRevocationRecorded(ctx, t, raw, projectA, request.ID, "")
	requireRevocationRecorded(ctx, t, raw, projectA, "status-owned", recorded(`"cause":"project_settings","changed":["status"]`))
	// A settings write through the control-plane store, under the
	// application role: branding leaves the grant, access revokes it and
	// records why.
	projects := NewProjectStore(repo, false, nil)
	for i, write := range []struct {
		config  string
		revokes bool
	}{
		{`{"access":{"mode":"open"}}`, true},
		{`{"access":{"mode":"open"},"branding":{"product_name":"Acme"}}`, false},
		{`{"access":{"mode":"closed"},"branding":{"product_name":"Acme"}}`, true},
	} {
		id := fmt.Sprintf("settings-%d", i)
		createOwned(id)
		_, version, err := projects.GetProjectConfig(ctx, projectA)
		require.NoError(t, err)
		_, _, err = projects.UpdateProjectConfig(ctx, projectA, version, write.config)
		require.NoError(t, err)
		stored, err := repo.GetNonHumanIdentityAuthorization(ctx, id)
		require.NoError(t, err)
		require.Equal(t, write.revokes, stored.RevokedAtMs != 0, write.config)
		details := ""
		if write.revokes {
			details = recorded(`"cause":"project_settings","changed":["access"]`)
		}
		requireRevocationRecorded(ctx, t, raw, projectA, id, details)
	}
	tenantID, err := NewTenantStore(repo).CreateTenant(ctx, &service.Tenant{ProjectID: projectA, Status: service.TenantStatusClaimed})
	require.NoError(t, err)
	createOwned("new-verified-domain")
	domainID, err := NewDomainStore(repo).CreateDomain(ctx, &service.Domain{ProjectID: projectA, TenantID: tenantID, Domain: "governance.example.test", VerificationMethod: "dns_txt", Status: service.DomainStatusVerified})
	require.NoError(t, err)
	stored, err = repo.GetNonHumanIdentityAuthorization(ctx, "new-verified-domain")
	require.NoError(t, err)
	require.NotZero(t, stored.RevokedAtMs)
	other := repo.WithProject(projectB)
	require.NoError(t, other.CreateOAuthClient(ctx, client.Clone()))
	otherGrant := request.Clone()
	otherGrant.ID = "other-project-request"
	require.NoError(t, other.(service.NonHumanIdentityDelegationRepository).CreateNonHumanIdentityAuthorization(ctx, otherGrant))
	// Login-policy changes revoke project-wide, so even an ownerless pending
	// request goes; tenant and domain changes revoke the governed human's
	// grant and leave the ownerless one.
	operations := []struct {
		name, query string
		args        []any
		projectWide bool
	}{
		{"policy-insert", `INSERT INTO login_policies(id,project_id,tenant_id,created_at_ms,updated_at_ms) VALUES('delegation-policy',$1,$2,1,1)`, []any{projectA, tenantID}, true},
		{"policy-update", `UPDATE login_policies SET require_2fa=true WHERE project_id=$1 AND tenant_id=$2`, []any{projectA, tenantID}, true},
		{"policy-delete", `DELETE FROM login_policies WHERE project_id=$1 AND tenant_id=$2`, []any{projectA, tenantID}, true},
		{"tenant-status", `UPDATE tenants SET status='suspended' WHERE project_id=$1 AND id=$2`, []any{projectA, tenantID}, false},
		{"domain-status", `UPDATE domains SET status='failed' WHERE project_id=$1 AND id=$2`, []any{projectA, domainID}, false},
		{"domain-reverified", `UPDATE domains SET status='verified' WHERE project_id=$1 AND id=$2`, []any{projectA, domainID}, false},
		{"domain-delete", `DELETE FROM domains WHERE project_id=$1 AND id=$2`, []any{projectA, domainID}, false},
	}
	for _, operation := range operations {
		ownerless := request.Clone()
		ownerless.ID = operation.name + "-ownerless"
		require.NoError(t, repo.CreateNonHumanIdentityAuthorization(ctx, ownerless))
		createOwned(operation.name)
		_, err = raw.Exec(ctx, operation.query, operation.args...)
		require.NoError(t, err)
		stored, err = repo.GetNonHumanIdentityAuthorization(ctx, operation.name)
		require.NoError(t, err)
		require.NotZero(t, stored.RevokedAtMs, operation.name)
		stored, err = repo.GetNonHumanIdentityAuthorization(ctx, ownerless.ID)
		require.NoError(t, err)
		require.Equal(t, operation.projectWide, stored.RevokedAtMs != 0, operation.name+": the ownerless request")
		requireRevocationRecorded(ctx, t, raw, projectA, ownerless.ID, "")
		details := ""
		if operation.projectWide {
			details = recorded(`"cause":"login_policy"`)
		}
		requireRevocationRecorded(ctx, t, raw, projectA, operation.name, details)
		require.NoError(t, raw.QueryRow(ctx, `SELECT current_setting('app.current_project_id',true)`).Scan(&originalScope))
		require.Empty(t, originalScope)
	}
	untouched, err := other.(service.NonHumanIdentityDelegationRepository).GetNonHumanIdentityAuthorization(ctx, otherGrant.ID)
	require.NoError(t, err)
	require.Zero(t, untouched.RevokedAtMs, "governance changes must not cross projects")
}

// requireRevocationRecorded asserts the one
// non_human_identity_delegation_revoked event the database recorded for the
// grant, by the system with the details given, or none when details is empty.
// raw is left with no project scope.
func requireRevocationRecorded(ctx context.Context, t *testing.T, raw *pgx.Conn, project, grant, details string) {
	t.Helper()
	_, err := raw.Exec(ctx, `SELECT set_config('app.current_project_id',$1,false)`, project)
	require.NoError(t, err)
	defer func() {
		_, err := raw.Exec(ctx, `SELECT set_config('app.current_project_id','',false)`)
		require.NoError(t, err)
	}()
	rows, err := raw.Query(ctx, `SELECT actor||' '||details::text FROM audit_events WHERE project_id=$1 AND event_type='non_human_identity_delegation_revoked' AND target=$2`, project, grant)
	require.NoError(t, err)
	events, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	if details == "" {
		require.Empty(t, events, grant)
		return
	}
	require.Len(t, events, 1, grant)
	actor, got, _ := strings.Cut(events[0], " ")
	require.Equal(t, "system:non_human_identity_delegation_authority", actor, grant)
	require.JSONEq(t, details, got, grant)
}

func TestNonHumanIdentityDelegationMigrationRoundTrip(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	scratch := createScratchDatabase(ctx, t, dsn)
	source, err := iofs.New(migrationFS, "migrations")
	require.NoError(t, err)
	defer func() { _ = source.Close() }()
	previous, err := source.Prev(41)
	require.NoError(t, err)
	migrateToVersion(t, scratch, previous)
	raw, err := pgx.Connect(ctx, scratch)
	require.NoError(t, err)
	defer func() { _ = raw.Close(ctx) }()
	for _, version := range []uint{41, previous, 41} {
		migrateToVersion(t, scratch, version)
		// The tables as 0041 named them; 0082 renames them.
		for _, table := range []string{"agent_authorizations", "agent_oauth_refresh_tokens"} {
			var exists bool
			require.NoError(t, raw.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, table).Scan(&exists))
			require.Equal(t, version == 41, exists)
		}
		var registry bool
		require.NoError(t, raw.QueryRow(ctx, `SELECT to_regclass('oauth_clients') IS NOT NULL`).Scan(&registry))
		require.True(t, registry, "delegation rollback must retain native registrations")
	}
}

// TestProjectNonHumanIdentityRevocationMigrationRoundTrip: under 0071 a
// branding write leaves the project's non-human identity grants and an access
// write revokes them, and after 0071 is rolled back any config_json write
// revokes them again.
func TestProjectNonHumanIdentityRevocationMigrationRoundTrip(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	scratch := createScratchDatabase(ctx, t, dsn)
	migrateToVersion(t, scratch, 71)
	raw, err := pgx.Connect(ctx, scratch)
	require.NoError(t, err)
	defer func() { _ = raw.Close(ctx) }()
	_, err = raw.Exec(ctx, `INSERT INTO projects(id,storage_scope_id,created_at_ms,updated_at_ms) VALUES('round-trip','round-trip',1,1)`)
	require.NoError(t, err)
	_, err = raw.Exec(ctx, `INSERT INTO oauth_clients(project_id,id,kind,registration_json,revision,created_at_ms,updated_at_ms) VALUES('round-trip','client','native_public','{}',1,1,1)`)
	require.NoError(t, err)
	grant := 0
	revokes := func(config string) bool {
		t.Helper()
		grant++
		id := fmt.Sprintf("grant-%d", grant)
		_, err := raw.Exec(ctx, `INSERT INTO agent_authorizations(project_id,id,client_id,data_json,revision,expires_at_ms) VALUES('round-trip',$1,'client','{}',1,60000)`, id)
		require.NoError(t, err)
		_, err = raw.Exec(ctx, `UPDATE projects SET config_json=$1::jsonb WHERE id='round-trip'`, config)
		require.NoError(t, err)
		var revokedAt int64
		require.NoError(t, raw.QueryRow(ctx, `SELECT revoked_at_ms FROM agent_authorizations WHERE project_id='round-trip' AND id=$1`, id).Scan(&revokedAt))
		return revokedAt != 0
	}
	require.False(t, revokes(`{"branding":{"product_name":"Acme"}}`))
	require.True(t, revokes(`{"branding":{"product_name":"Acme"},"access":{"mode":"open"}}`))
	migrateToVersion(t, scratch, 70)
	require.True(t, revokes(`{"branding":{"product_name":"Acme Two"},"access":{"mode":"open"}}`))
	for _, function := range []string{"agent_authority_settings", "agent_authority_changes"} {
		var exists bool
		require.NoError(t, raw.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_proc WHERE proname=$1)`, function).Scan(&exists))
		require.False(t, exists, function)
	}
	migrateToVersion(t, scratch, 71)
	require.False(t, revokes(`{"branding":{"product_name":"Acme Three"},"access":{"mode":"open"}}`))
}

// TestConsoleSettingsNonHumanIdentityRevocationMigrationRoundTrip: under 0076
// a write to the console section leaves the project's non-human identity
// grants, while one to access still revokes them; with 0076 rolled back,
// console revokes like any setting 0071 does not name.
func TestConsoleSettingsNonHumanIdentityRevocationMigrationRoundTrip(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	scratch := createScratchDatabase(ctx, t, dsn)
	migrateToVersion(t, scratch, 76)
	raw, err := pgx.Connect(ctx, scratch)
	require.NoError(t, err)
	defer func() { _ = raw.Close(ctx) }()
	_, err = raw.Exec(ctx, `INSERT INTO projects(id,storage_scope_id,created_at_ms,updated_at_ms) VALUES('round-trip','round-trip',1,1)`)
	require.NoError(t, err)
	_, err = raw.Exec(ctx, `INSERT INTO oauth_clients(project_id,id,kind,registration_json,revision,created_at_ms,updated_at_ms) VALUES('round-trip','client','native_public','{}',1,1,1)`)
	require.NoError(t, err)
	grant := 0
	revokes := func(config string) bool {
		t.Helper()
		grant++
		id := fmt.Sprintf("grant-%d", grant)
		_, err := raw.Exec(ctx, `INSERT INTO agent_authorizations(project_id,id,client_id,data_json,revision,expires_at_ms) VALUES('round-trip',$1,'client','{}',1,60000)`, id)
		require.NoError(t, err)
		_, err = raw.Exec(ctx, `UPDATE projects SET config_json=$1::jsonb WHERE id='round-trip'`, config)
		require.NoError(t, err)
		var revokedAt int64
		require.NoError(t, raw.QueryRow(ctx, `SELECT revoked_at_ms FROM agent_authorizations WHERE project_id='round-trip' AND id=$1`, id).Scan(&revokedAt))
		return revokedAt != 0
	}
	require.False(t, revokes(`{"console":{"self_service_projects":true}}`))
	require.False(t, revokes(`{"console":{"owner_admission":["verified_email"]},"branding":{"product_name":"Acme"}}`))
	require.True(t, revokes(`{"console":{"owner_admission":["verified_email"]},"access":{"mode":"open"}}`))
	migrateToVersion(t, scratch, 75)
	require.True(t, revokes(`{"console":{"self_service_projects":true},"access":{"mode":"open"}}`))
	require.False(t, revokes(`{"console":{"self_service_projects":true},"access":{"mode":"open"},"branding":{"product_name":"Acme"}}`), "0071 still ignores branding")
	migrateToVersion(t, scratch, 76)
	require.False(t, revokes(`{"console":{"max_projects_per_account":3},"access":{"mode":"open"},"branding":{"product_name":"Acme"}}`))
}
