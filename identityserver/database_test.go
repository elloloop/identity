package identityserver

import (
	"cmp"
	"context"
	"encoding/base64"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"google.golang.org/grpc/metadata"

	"github.com/elloloop/identity/internal/app"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/repo"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/jwt"
)

// onDatabase gives a test's server a database of its own, with the row of the default project its configuration names.
// The repository and the database are always the database's; every other store is, where the test gave none of its own.
func onDatabase(tb testing.TB, deps app.Deps) (app.Deps, *repo.Built) {
	tb.Helper()
	cfg := deps.Config
	if cfg.ProjectSecretsKey == "" {
		cfg.ProjectSecretsKey = base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	}
	built, err := repo.Build(tb.Context(), repo.Config{
		PostgresDSN: storetest.DSN(tb), PostgresMaxConns: 4, ProjectID: cfg.DefaultProjectID,
		RequireVerifiedAuthDomain: cfg.RequireVerifiedAuthDomain,
	}, zap.NewNop())
	require.NoError(tb, err)
	tb.Cleanup(built.Close)
	_, err = built.ProjectStore.EnsureDefaultProject(tb.Context(), cfg.DefaultProjectID,
		cmp.Or(cfg.DefaultTenantID, cfg.DefaultProjectID), "Default Project")
	require.NoError(tb, err)

	deps.Repo = built.Repository
	if deps.ProjectSecretsKey == nil {
		deps.ProjectSecretsKey = []byte("01234567890123456789012345678901")
	}
	keep[service.ProjectResolver](&deps.ProjectResolver, built.ProjectStore)
	keep[service.TenantStore](&deps.TenantStore, built.TenantStore)
	keep[service.ControlPlaneProjectStore](&deps.ControlPlaneStore, built.ProjectStore)
	keep[service.UpgradeStepStore](&deps.UpgradeSteps, built.ProjectStore)
	keep[service.NativeProductStore](&deps.NativeProducts, built.ProjectStore)
	keep[service.ActiveProjectStore](&deps.ActiveProjects, built.ProjectStore)
	keep[service.DirectoryCredentialStore](&deps.DirectoryCredentials, built.ProjectStore)
	keep[service.ProjectMemberStore](&deps.ProjectMemberStore, built.ProjectStore)
	keep[service.ProjectScopeReader](&deps.ProjectScopes, built.ProjectStore)
	return deps, built
}

// keep fills a store the test left empty. A store the test gave stands.
func keep[T comparable](store *T, own T) {
	var none T
	if *store == none {
		*store = own
	}
}

// databaseOf is the database behind a repository, and a context that reads and writes the project of it.
func databaseOf(tb testing.TB, kept service.Repository, projectID string) (*store.DB, context.Context) {
	tb.Helper()
	behind, is := kept.(interface{ Store() *store.DB })
	require.True(tb, is, "the repository has no database")
	return behind.Store(), identity.WithProject(tb.Context(), identity.Project{ID: projectID})
}

// humanIn gives the project an active account, born when said, and returns its id. An address, where one is given, is
// what it signs in with, proved.
func humanIn(tb testing.TB, kept service.Repository, projectID, id, address string, bornMs int64) string {
	tb.Helper()
	db, ctx := databaseOf(tb, kept, projectID)
	_, err := db.Exec(ctx, `
		INSERT INTO users (id, project_id, name, status, date_of_birth_ms, date_of_birth_present, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $1, 'active', $3::bigint, $3::bigint <> 0, 1, 1)`, id, projectID, bornMs)
	require.NoError(tb, err)
	if address != "" {
		storetest.Address(ctx, tb, db, id, address, 1)
	}
	return id
}

// sessionOf opens a session of an account two hours ago, and returns the token its app holds now. Every address of the
// account was proved then, and nothing since.
func sessionOf(tb testing.TB, deps app.Deps, projectID, userID, kind string) string {
	tb.Helper()
	db, ctx := databaseOf(tb, deps.Repo, projectID)
	sid, began := identity.NewID(), time.Now().Add(-2*time.Hour).UnixMilli()
	_, err := db.Exec(ctx, `
		INSERT INTO sessions (id, project_id, sid, user_id, created_at_ms, revoked_at_ms, ended_why)
		VALUES ($1::text, $2, $1::text, $3, $4, 0, '')`, sid, projectID, userID, began)
	require.NoError(tb, err)
	_, err = db.Exec(ctx, `
		INSERT INTO session_proofs (project_id, sid, attempt_id, identifier_id, way, proved_at_ms)
		SELECT $2, $1::text, $1::text, id, 'email_code', $4 FROM identifiers WHERE project_id = $2 AND user_id = $3`,
		sid, projectID, userID, began)
	require.NoError(tb, err)
	token, err := deps.Signer.SignAccessToken(ctx, jwt.Claims{
		Sub: userID, SID: sid, Project: projectID, Tenant: deps.Config.DefaultTenantID,
		Role: identity.RoleMember, Kind: kind, Opens: jwt.OpensAccount,
	}, time.Hour)
	require.NoError(tb, err)
	return token
}

// signedIn is a native call with a token, and with what else its client sends.
func signedIn(token string, extra ...string) context.Context {
	return metadata.NewOutgoingContext(context.Background(),
		metadata.Pairs(append([]string{"authorization", "Bearer " + token}, extra...)...))
}
