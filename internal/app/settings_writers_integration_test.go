package app

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/repo"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/audit"
)

const (
	waysWritersProject = "acme-project"
	waysWritersKey     = "0123456789abcdef0123456789abcdef"
)

// waysWritersEvents stands for the area that keeps the audit list, of which nothing is asked: a write that is refused
// has no line.
type waysWritersEvents struct{ identity.Events }

func (waysWritersEvents) Audit(context.Context, ...identity.AuditEvent) error {
	return errors.New("no line was expected")
}

// waysWritersMembers says that everybody owns every project.
type waysWritersMembers struct{ service.ProjectMemberStore }

func (waysWritersMembers) GetMemberProject(_ context.Context, projectID, _ string) (*service.MemberProject, error) {
	return &service.MemberProject{ID: projectID, Name: "Acme", Role: service.ProjectRoleOwner}, nil
}

// waysWritersPeople knows everybody, as a person who may use the console.
type waysWritersPeople struct{}

func (waysWritersPeople) GetUserInProject(_ context.Context, _, userID string) (*service.User, error) {
	return &service.User{ID: userID, Kind: identity.UserKindHuman, Status: identity.StatusActive, EmailVerified: true}, nil
}

// waysWritersCarried is a store that gives the project a configuration with a bad section ways in it. Most writers send
// back whatever they read of a section they do not change, so they send that one.
type waysWritersCarried struct {
	*checkedProjects
	configJSON string
}

func (c waysWritersCarried) GetProjectConfig(ctx context.Context, projectID string) (string, int64, error) {
	stored, version, err := c.checkedProjects.GetProjectConfig(ctx, projectID)
	if err != nil || projectID != waysWritersProject {
		return stored, version, err
	}
	return c.configJSON, version, nil
}

// waysWritersWorld returns a server's own database, and the store its services write projects through. It has the
// project of the console's accounts, and one with a company that asks for a passkey, both from before this server.
func waysWritersWorld(t *testing.T) (*store.DB, *checkedProjects) {
	t.Helper()
	dsn := storetest.DSN(t)
	built, err := repo.Build(t.Context(), repo.Config{
		PostgresDSN: dsn, PostgresMaxConns: 4, ProjectID: wiringDefaultProject,
		RequireVerifiedAuthDomain: true,
	}, zap.NewNop())
	require.NoError(t, err)
	t.Cleanup(built.Close)

	pooled, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	pooled.PrepareConn = store.PrepareConn
	pool, err := pgxpool.NewWithConfig(t.Context(), pooled)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	db := store.New(pool)

	for id, config := range map[string]string{wiringDeveloperProject: `{}`, waysWritersProject: `{"later":{"b":1,"a":2}}`} {
		_, err := db.Exec(identity.WithProject(t.Context(), identity.Project{ID: id}), `
			INSERT INTO projects (id, storage_scope_id, name, config_json, config_version, created_at_ms, updated_at_ms)
			VALUES ($1, $1, 'Acme', $2::jsonb, 1, 1, 1)`, id, config)
		require.NoError(t, err)
	}
	ctx := identity.WithProject(t.Context(), identity.Project{ID: waysWritersProject})
	_, err = db.Exec(ctx, `
		INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ('acme', $1, 'Acme', 'claimed', 1, 1)`,
		waysWritersProject)
	require.NoError(t, err)
	_, err = db.Exec(ctx, `
		INSERT INTO tenant_rules (project_id, tenant_id, members, guests, version, updated_by, updated_at_ms)
		VALUES ($1, 'acme', '{"ways":["passkey"]}', '{}', 1, 'alice', 1)`, waysWritersProject)
	require.NoError(t, err)

	return db, &checkedProjects{ControlPlaneProjectStore: built.ProjectStore, settings: settings.New(settings.Deps{
		DB: db, Projects: store.NewProjects(db), Names: store.NewIdentifiers(db), Events: waysWritersEvents{},
		Seals: service.NewProjectSecretVault([]byte(waysWritersKey)), Host: settings.Defaults(),
		LookFits: func(identity.ProjectLook) error { return nil },
		Record:   func(string, string) string { return "" },
	})}
}

// waysWritersOperator is ctx once the gate let a call of the operator in.
func waysWritersOperator(ctx context.Context) context.Context {
	return identity.WithCaller(ctx, identity.Caller{Procedure: "UpsertProjectConfig", UserID: "the-operator", SID: "a-session", Operator: true})
}

func TestEveryOldWriterIsHeldToTheRules(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		ways   string
		reason refusal.Reason
	}{
		"a way there is none of":       {`{"allowed":["email_code","passkey","magic"],"company_sign_in":false}`, refusal.SettingInvalid},
		"one that shuts a company out": {`{"allowed":["email_code","password"],"company_sign_in":false}`, refusal.SettingShutsOut},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db, projects := waysWritersWorld(t)
			bad := `{"later":{"b":1,"a":2},"ways":` + tc.ways + `}`
			carried := waysWritersCarried{checkedProjects: projects, configJSON: bad}
			adminOver := func(projects service.ControlPlaneProjectStore) *service.ControlPlaneAdminService {
				return service.NewControlPlaneAdminService([]byte(waysWritersKey), projects, nil, nil, zap.NewNop())
			}
			type row struct {
				config             string
				version, updatedAt int64
			}
			stored := func(t *testing.T) (r row) {
				t.Helper()
				ctx := identity.WithProject(t.Context(), identity.Project{ID: waysWritersProject})
				require.NoError(t, db.QueryRow(ctx, `SELECT config_json::text, config_version, updated_at_ms FROM projects WHERE id = $1`,
					waysWritersProject).Scan(&r.config, &r.version, &r.updatedAt))
				return r
			}
			before := stored(t)

			for _, writer := range []struct {
				name  string
				write func(ctx context.Context) error
			}{
				{"the console", func(ctx context.Context) error {
					console := service.NewProjectConsoleService(service.ProjectConsoleDeps{
						DeveloperProjectID: wiringDeveloperProject, Members: waysWritersMembers{}, Users: waysWritersPeople{},
						Settings: carried, AuthDomains: carried,
					})
					ctx = service.WithProjectScope(ctx, &service.ProjectScope{ProjectID: wiringDeveloperProject})
					_, _, _, err := console.UpdateProjectSettings(ctx, "alice", waysWritersProject,
						`{"access":{"mode":"open"}}`, before.version, false, "", "")
					return err
				}},
				{"the operator", func(ctx context.Context) error {
					_, _, err := adminOver(projects).UpsertProjectConfig(waysWritersOperator(ctx), waysWritersProject, bad, nil)
					return err
				}},
				{"a change of a provider's client", func(ctx context.Context) error {
					_, err := adminOver(carried).AdminSetProjectOAuthProvider(waysWritersOperator(ctx), waysWritersProject,
						&service.ProjectOAuthProviderInput{Provider: "google", ClientID: "client", ClientSecret: "client-secret"})
					return err
				}},
				{"the start that takes over the host's defaults", func(ctx context.Context) error {
					_, err := service.NewHostDefaultAdoption(carried, &upgradeSteps{done: map[string]int64{}},
						service.HostDefaults{IDVRequired: true}, audit.NewLogger(nil, "test", nil)).Run(ctx)
					return err
				}},
			} {
				t.Run(writer.name, func(t *testing.T) {
					var refused *identity.Refusal
					require.ErrorAs(t, writer.write(t.Context()), &refused)
					assert.Equal(t, tc.reason, refused.Reason)
					assert.Equal(t, before, stored(t))
				})
			}
		})
	}
}
