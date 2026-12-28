package app

import (
	"cmp"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/repo"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store/storetest"
)

// onDatabase gives a test's server a database of its own, with the rows of the projects its configuration names. The
// repository is always the database's; every other store is, where the test gave none of its own.
func onDatabase(tb testing.TB, deps Deps) (Deps, *repo.Built) {
	tb.Helper()
	return onDatabaseAt(tb, storetest.DSN(tb), deps)
}

// onDatabaseAt does what onDatabase does, with the database at dsn.
func onDatabaseAt(tb testing.TB, dsn string, deps Deps) (Deps, *repo.Built) {
	tb.Helper()
	cfg := deps.Config
	cfg.ProjectSecretsKey = cmp.Or(cfg.ProjectSecretsKey, base64.StdEncoding.EncodeToString([]byte(hostSecretKey)))
	cfg.DefaultProjectID = cmp.Or(cfg.DefaultProjectID, config.DefaultProjectIDFallback)
	built, err := repo.Build(tb.Context(), repo.Config{
		PostgresDSN: dsn, PostgresMaxConns: 4, ProjectID: cfg.DefaultProjectID,
		RequireVerifiedAuthDomain: cfg.RequireVerifiedAuthDomain,
	}, zap.NewNop())
	require.NoError(tb, err)
	tb.Cleanup(built.Close)
	_, err = built.ProjectStore.EnsureDefaultProject(tb.Context(), cfg.DefaultProjectID,
		cmp.Or(cfg.DefaultTenantID, cfg.DefaultProjectID), "Default Project")
	require.NoError(tb, err)

	deps.Repo = built.Repository
	if deps.ProjectSecretsKey == nil {
		deps.ProjectSecretsKey = []byte(hostSecretKey)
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
