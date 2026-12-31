package app

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/repo"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/events"
	"github.com/elloloop/identity/pkg/oauth"
	"github.com/elloloop/identity/pkg/passkeys"
	"github.com/elloloop/identity/pkg/secretcrypto"
)

// keptWorld makes a database of a server's own, with the projects whose configurations it is given, and returns what
// that server brings to its host: its stores, a clock of its own, and the ways a project starts with.
func keptWorld(t *testing.T, projects map[string]string) (Deps, *store.DB) {
	t.Helper()
	built, err := repo.Build(t.Context(), repo.Config{
		PostgresDSN: storetest.DSN(t), PostgresMaxConns: 4, ProjectID: wiringDefaultProject,
		RequireVerifiedAuthDomain: true,
	}, zap.NewNop())
	require.NoError(t, err)
	t.Cleanup(built.Close)
	db := built.Store()
	require.NotNil(t, db)

	for id, stored := range projects {
		_, err := db.Exec(keptIn(t, id), `
			INSERT INTO projects (id, storage_scope_id, name, config_json, config_version, created_at_ms, updated_at_ms)
			VALUES ($1, $1, 'Acme', $2::jsonb, 1, 1, 1)`, id, stored)
		require.NoError(t, err)
	}

	deps := hostGiven(t)
	deps.Repo = built.Repository
	deps.Clock = func() time.Time { return hostTime }
	deps.Passkeys, err = passkeys.NewWebAuthnService(passkeys.Config{
		RPID: "localhost", RPName: "Identity Test", Origin: "http://localhost:9002",
	})
	require.NoError(t, err)
	deps.ProjectResolver = built.ProjectStore
	deps.TenantStore = built.TenantStore
	deps.ControlPlaneStore, deps.UpgradeSteps = built.ProjectStore, built.ProjectStore
	deps.NativeProducts, deps.ActiveProjects = built.ProjectStore, built.ProjectStore
	deps.DirectoryCredentials = built.ProjectStore
	deps.ProjectMemberStore, deps.ProjectScopes = built.ProjectStore, built.ProjectStore
	deps.Config.DefaultProjectID, deps.Config.DeveloperProjectID = wiringDefaultProject, wiringDeveloperProject
	deps.Config.ProjectWaysJSON = `{"max_emails":2}`
	return deps, db
}

// keptIn returns a context for one project, to read and write its rows with.
func keptIn(t *testing.T, projectID string) context.Context {
	t.Helper()
	return identity.WithProject(t.Context(), identity.Project{ID: projectID})
}

// keptMade makes a server's host and every area over the same database. The accounts that the console asks about end
// sessions, proofs, apps and programs, so none of them can be left out.
func keptMade(t *testing.T, deps Deps, db *store.DB) (*host, *areas) {
	t.Helper()
	h, err := hostOf(deps, db)
	require.NoError(t, err)
	a := &areas{}
	require.NoError(t, a.fill(h, makersOf(t.Context(), deps)))
	return h, a
}

// keptRow is what is stored of a project's configuration.
type keptRow struct {
	config             string
	version, updatedAt int64
}

func keptStored(t *testing.T, db *store.DB, projectID string) (row keptRow) {
	t.Helper()
	require.NoError(t, db.QueryRow(keptIn(t, projectID),
		`SELECT config_json::text, config_version, updated_at_ms FROM projects WHERE id = $1`, projectID).
		Scan(&row.config, &row.version, &row.updatedAt))
	return row
}

func TestMakeKept(t *testing.T) {
	t.Parallel()
	deps, db := keptWorld(t, map[string]string{
		wiringDefaultProject:   `{}`,
		wiringDeveloperProject: `{"console":{"self_service_projects":true},"ways":{},"look":{}}`,
	})
	cfg := deps.Config
	cfg.ConsoleEnabled, cfg.WebhooksEnabled = true, true
	// A non-human identity's session can be ended at once here, and the server has an address.
	cfg.NonHumanIdentitiesEnabled = true
	cfg.RevocationMode, cfg.SessionCacheTTLSeconds = config.RevocationModeSession, 60
	cfg.JWTIssuer = "https://auth.example.com"
	deps.Outside.Providers.GitHub.Authorization = "https://mirror.example.com/authorize"
	h, a := keptMade(t, deps, db)

	t.Run("every service is there", func(t *testing.T) {
		services := reflect.ValueOf(h.kept)
		for i := range services.NumField() {
			assert.True(t, served(services.Field(i)), services.Type().Field(i).Name)
		}
		assert.NotNil(t, h.own)
	})

	t.Run("once is enough", func(t *testing.T) {
		before := h.kept.auth
		assert.ErrorContains(t, makeKept(t.Context(), deps, h, a), "made already")
		assert.Same(t, before, h.kept.auth)
	})

	t.Run("a project's own client goes to a provider where the host says it is", func(t *testing.T) {
		sealed, err := secretcrypto.Encrypt(testCredential("github"), []byte(hostSecretKey))
		require.NoError(t, err)
		ctx := service.WithProjectScope(t.Context(), &service.ProjectScope{ProjectID: "acme", OAuth: service.ProjectOAuthConfig{
			GitHub: &service.ProjectOAuthGitHub{ClientID: "client", ClientSecretEnc: sealed},
		}})
		own, there := h.kept.oauth.ExchangerFor(ctx, "github", "")
		require.True(t, there)
		begins, can := own.(oauth.Authorizer)
		require.True(t, can)
		address, err := begins.AuthorizationURL(ctx, "https://app.example.com/callback", "state", strings.Repeat("c", 43))
		require.NoError(t, err)
		assert.True(t, strings.HasPrefix(address, "https://mirror.example.com/authorize?"), address)
	})

	// Alice has an account of the console's own project, and comes in with it as the edge lets them in.
	_, err := db.Exec(keptIn(t, wiringDeveloperProject), `
		INSERT INTO users (id, project_id, name, status, created_at_ms, updated_at_ms)
		VALUES ('alice', $1, 'Alice', 'active', 1, 1)`, wiringDeveloperProject)
	require.NoError(t, err)
	storetest.Address(keptIn(t, wiringDeveloperProject), t, db, "alice", "alice@acme.example", 1)
	ctx, err := a.settings.With(t.Context(), wiringDeveloperProject)
	require.NoError(t, err)
	ctx = identity.WithCaller(ctx, identity.Caller{UserID: "alice", ProjectID: wiringDeveloperProject})
	made, err := h.kept.console.CreateProject(ctx, "alice", "Acme", "", "")
	require.NoError(t, err)

	t.Run("a project made in the console starts as the host says, at the time the host says", func(t *testing.T) {
		assert.Equal(t, hostTime.UnixMilli(), made.CreatedAtMs)
		in, err := a.settings.With(t.Context(), made.ID)
		require.NoError(t, err)
		assert.Equal(t, 2, identity.ProjectOf(in).Ways.MaxEmails)
	})

	t.Run("what the console saves is judged by the settings", func(t *testing.T) {
		before := keptStored(t, db, made.ID)
		_, _, _, err := h.kept.console.UpdateProjectSettings(ctx, "alice", made.ID,
			`{"ways":{"allowed":["email_code","magic"],"company_sign_in":false}}`, before.version, false, "", "")
		var refused *identity.Refusal
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, refusal.SettingInvalid, refused.Reason)
		assert.Equal(t, before, keptStored(t, db, made.ID))

		_, version, _, err := h.kept.console.UpdateProjectSettings(ctx, "alice", made.ID,
			`{"access":{"mode":"open"}}`, before.version, false, "", "")
		require.NoError(t, err)
		after := keptStored(t, db, made.ID)
		assert.Equal(t, version, after.version)
		assert.Equal(t, hostTime.UnixMilli(), after.updatedAt)
	})

	t.Run("what the console does with an account is an event of that account's project", func(t *testing.T) {
		in := keptIn(t, made.ID)
		_, err := db.Exec(in, `
			INSERT INTO users (id, project_id, name, status, created_at_ms, updated_at_ms)
			VALUES ('bob', $1, 'Bob', 'active', 1, 1)`, made.ID)
		require.NoError(t, err)
		storetest.Address(in, t, db, "bob", "bob@acme.example", 1)
		_, err = db.Exec(in, `
			INSERT INTO project_webhook_subscriptions
				(project_id, id, url, event_types, secret_enc, created_at_ms, secret_set_at_ms)
			VALUES ($1, 'listener', 'https://example.com/listener', '{}', 'sealed', 1, 1)`, made.ID)
		require.NoError(t, err)

		there, err := a.settings.With(t.Context(), made.ID)
		require.NoError(t, err)
		there = identity.WithCaller(there, identity.Caller{UserID: "alice", ProjectID: wiringDeveloperProject})
		require.NoError(t, a.account.DeactivateProjectUser(there, "bob", "left"))

		var (
			rows, at             int64
			project, kind, about string
		)
		require.NoError(t, db.QueryRow(in, `
			SELECT count(*) OVER (), project_id, payload->>'type', payload->>'user_id', created_at_ms
			FROM event_deliveries WHERE subscription_id = 'listener'`).Scan(&rows, &project, &kind, &about, &at))
		assert.Equal(t, int64(1), rows)
		assert.Equal(t, made.ID, project)
		assert.Equal(t, string(events.EventUserDeactivated), kind)
		assert.Equal(t, "bob", about)
		assert.Equal(t, hostTime.UnixMilli(), at)
	})

	t.Run("a project that is not there is nobody's work", func(t *testing.T) {
		other := otherProject{h, a}
		nowhere := other.Do(ctx, "beta", func(context.Context) error {
			t.Error("the work was done")
			return nil
		})
		lost := other.Emit(ctx, events.Event{ID: "event", Type: events.EventUserDeactivated, ProjectID: "beta"})
		for _, err := range []error{nowhere, lost} {
			var refused *identity.Refusal
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, refusal.ProjectUnknown, refused.Reason)
		}
	})

	t.Run("work in another project sees that one", func(t *testing.T) {
		require.NoError(t, otherProject{h, a}.Do(ctx, made.ID, func(ctx context.Context) error {
			assert.True(t, store.Inside(ctx))
			assert.Equal(t, made.ID, identity.ProjectOf(ctx).ID)
			assert.Equal(t, 2, identity.ProjectOf(ctx).Ways.MaxEmails)
			assert.Equal(t, made.ID, service.ProjectScopeFromContext(ctx).ProjectID)
			assert.Equal(t, "alice", identity.CallerOf(ctx).UserID)
			return nil
		}))
	})

	t.Run("a host without a console", func(t *testing.T) {
		less, given := *cfg, deps
		less.ConsoleEnabled = false
		less.RevocationMode = config.RevocationModeTTL
		given.Config = &less
		h, _ := keptMade(t, given, db)
		assert.Nil(t, h.kept.console)
		assert.NotNil(t, h.kept.admin)
		assert.NotNil(t, h.own)
	})
}

// TestAdoptDefaultsNamesTheStaffProject: the staff's own project shows a name from the first start on.
func TestAdoptDefaultsNamesTheStaffProject(t *testing.T) {
	t.Parallel()
	const staffs = "staff"
	for _, c := range []struct{ name, staff, config, want, says string }{
		{"one the server has just made", staffs, `{"access":{"mode":"invite"}}`, StaffProjectName, "staff_project_named"},
		{"one from before without a name", staffs, `{"ways":{"max_emails":3},"look":{"source":"host_default"}}`, StaffProjectName, "staff_project_named"},
		{"one from before with a color that is none", staffs, `{"ways":{"max_emails":3},"look":{"color":"bright"}}`, "", "staff_project_not_named"},
		{"one with a name", staffs, `{"look":{"name":"Acme Operations"}}`, "Acme Operations", ""},
		{"the project everybody uses", wiringDefaultProject, `{}`, "", ""},
		{"the project of the console", wiringDeveloperProject, `{}`, "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			projects := map[string]string{wiringDefaultProject: `{}`, wiringDeveloperProject: `{}`}
			projects[c.staff] = c.config
			deps, db := keptWorld(t, projects)
			deps.Config.StaffProjectID = c.staff
			core, logs := observer.New(zapcore.InfoLevel)
			deps.Logger = zap.New(core)

			h, a := keptMade(t, deps, db)
			require.NoError(t, adoptDefaults(t.Context(), deps, h, a))
			in, err := a.settings.With(t.Context(), c.staff)
			require.NoError(t, err)
			assert.Equal(t, c.want, identity.ProjectOf(in).Look.Name)
			var said []string
			for _, line := range logs.All() {
				if strings.HasPrefix(line.Message, "staff_project_") {
					said = append(said, line.Message)
				}
			}
			assert.Equal(t, c.says, strings.Join(said, ", "))
		})
	}
}

func TestAdoptDefaults(t *testing.T) {
	t.Parallel()
	const customer = "acme"
	deps, db := keptWorld(t, map[string]string{
		wiringDefaultProject:   `{"later":{"b":1}}`,
		wiringDeveloperProject: `{"ways":{"max_emails":3},"look":{"name":"Beta"}}`,
		customer:               `{}`,
	})
	// The staff have their accounts in the default project here, which is then named twice.
	deps.Config.StaffProjectID = wiringDefaultProject
	core, logs := observer.New(zapcore.InfoLevel)
	deps.Logger = zap.New(core)
	all := []string{wiringDefaultProject, wiringDeveloperProject, customer}

	h, a := keptMade(t, deps, db)
	require.NoError(t, adoptDefaults(t.Context(), deps, h, a))

	first := map[string]keptRow{}
	projects := map[string]identity.Project{}
	for _, id := range all {
		first[id] = keptStored(t, db, id)
		in, err := a.settings.With(t.Context(), id)
		require.NoError(t, err)
		projects[id] = identity.ProjectOf(in)
	}
	assert.Equal(t, 2, projects[wiringDefaultProject].Ways.MaxEmails, "one without ways gets the host's")
	assert.Equal(t, settings.SourceHost, projects[wiringDefaultProject].Look.Source)
	assert.Contains(t, first[wiringDefaultProject].config, `"later": {"b": 1}`, "and keeps every other section")
	assert.Equal(t, 3, projects[wiringDeveloperProject].Ways.MaxEmails, "one with its own keeps them")
	assert.Equal(t, "Beta", projects[wiringDeveloperProject].Look.Name)
	assert.Equal(t, settings.DefaultWays().MaxEmails, projects[customer].Ways.MaxEmails, "nobody else's project is the host's")

	var lines int
	require.NoError(t, db.QueryRow(keptIn(t, wiringDefaultProject), `
		SELECT count(*) FROM audit_events WHERE project_id = $1 AND event_type = 'project_settings_updated'`,
		wiringDefaultProject).Scan(&lines))
	assert.Equal(t, 1, lines, "one that is named twice is written once")
	assert.NotZero(t, logs.FilterMessage("host_defaults_adopted").Len())
	logs.TakeAll()

	// The same server starts again.
	deps.MetricsRegistry = hostGiven(t).MetricsRegistry
	h, a = keptMade(t, deps, db)
	require.NoError(t, adoptDefaults(t.Context(), deps, h, a))
	for _, id := range all {
		assert.Equal(t, first[id], keptStored(t, db, id), id)
	}
	assert.Zero(t, logs.FilterMessage("host_defaults_adopted").Len())
}
