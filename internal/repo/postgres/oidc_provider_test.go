package postgres

import (
	"context"
	"crypto/rand"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

func TestOIDCProviderRowLevelSecurity(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	require.NoError(t, truncateAll(ctx, dsn))
	admin, err := New(ctx, Config{DSN: dsn, MaxConns: 2, ConnTimeout: 5 * time.Second, ProjectID: "oidc-rls-a"})
	require.NoError(t, err)
	defer admin.Close()
	seedProject(ctx, t, admin, "oidc-rls-a")
	seedProject(ctx, t, admin, "oidc-rls-b")
	appDSN := provisionRLSAppRole(ctx, t, dsn)
	repo, err := New(ctx, Config{DSN: appDSN, MaxConns: 2, ConnTimeout: 5 * time.Second, ProjectID: "oidc-rls-a"})
	require.NoError(t, err)
	defer repo.Close()

	client := &service.OIDCClient{
		ID: "oidc_rls", Name: "Acme dashboards", Type: service.OIDCClientPublic,
		RedirectURIs: []string{"https://dashboards.example.test/cb"}, Scopes: []string{"openid"},
		RequirePKCE: true, AccessTokenSeconds: 3600, IDTokenSeconds: 300, Revision: 1, CreatedAtMs: 100, UpdatedAtMs: 100,
	}
	require.NoError(t, repo.CreateOIDCClient(ctx, client))
	require.NoError(t, repo.CreateOIDCAuthorization(ctx, &service.OIDCAuthorization{
		ID: rand.Text(), ClientID: client.ID, ClientRevision: 1, RedirectURI: client.RedirectURIs[0], Scopes: []string{"openid"},
		MaxAgeSec: -1, RequesterDigest: strings.Repeat("a", 64), CreatedAtMs: 100, ExpiresAtMs: 700, RetainUntilMs: 700, Status: service.OIDCAuthorizationPending, Revision: 1,
	}, service.DefaultOIDCPendingCaps()))
	require.NoError(t, repo.PutOIDCConsent(ctx, &service.OIDCConsent{UserID: "user-1", ClientID: client.ID, ClientRevision: 1, Scopes: []string{"openid"}, GrantedAtMs: 100}))

	raw, err := pgx.Connect(ctx, appDSN)
	require.NoError(t, err)
	defer func() { _ = raw.Close(ctx) }()
	tables := []string{"oidc_clients", "oidc_authorizations", "oidc_consents"}
	var secured int
	require.NoError(t, raw.QueryRow(ctx, `SELECT count(*) FROM pg_class WHERE relnamespace='public'::regnamespace AND relname = ANY($1) AND relrowsecurity AND relforcerowsecurity`, tables).Scan(&secured))
	require.Equal(t, len(tables), secured, "row security is enabled and forced on every OIDC table")
	for _, project := range []string{"", "oidc-rls-b", "oidc-rls-a"} {
		_, err := raw.Exec(ctx, `SELECT set_config('app.current_project_id',$1,false)`, project)
		require.NoError(t, err)
		for _, table := range tables {
			var count int
			require.NoError(t, raw.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&count))
			if project == "oidc-rls-a" {
				require.Equal(t, 1, count, table)
				continue
			}
			require.Zero(t, count, table)
			tag, err := raw.Exec(ctx, `UPDATE `+table+` SET project_id=project_id`)
			require.NoError(t, err)
			require.Zero(t, tag.RowsAffected(), table)
		}
		if project != "oidc-rls-a" {
			_, err = raw.Exec(ctx, `INSERT INTO oidc_consents(project_id,user_id,client_id,client_revision,scopes,granted_at_ms) VALUES('oidc-rls-a','injected','oidc_rls',1,'["openid"]',1)`)
			require.Error(t, err, "RLS must reject writes into another project")
		}
	}
}
