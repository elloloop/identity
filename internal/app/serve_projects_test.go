package app

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/member"
	"github.com/elloloop/identity/internal/message"
	"github.com/elloloop/identity/internal/nonhuman"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/internal/tenant"
)

const (
	projectsMinuteMs = 60_000
	projectsHourMs   = 60 * projectsMinuteMs
)

// projectsSettings are the settings the console reads, by the project. One that is not among them is an error.
type projectsSettings struct {
	service.ProjectSettingsStore
	byProject map[string]string
}

func (s projectsSettings) GetProjectConfig(_ context.Context, projectID string) (string, int64, error) {
	configJSON, ok := s.byProject[projectID]
	if !ok {
		return "", 0, errors.New("the database is away")
	}
	return configJSON, 1, nil
}

// projectsConsole is a console whose own project has this configuration.
func projectsConsole(projectID, configJSON string) *service.ProjectConsoleService {
	return service.NewProjectConsoleService(service.ProjectConsoleDeps{
		DeveloperProjectID: projectID,
		Settings:           projectsSettings{byProject: map[string]string{projectID: configJSON}},
	})
}

// projectsScopes adds nothing to a context: what is asked of it here is in the project itself.
type projectsScopes struct{}

func (projectsScopes) Forget(string) {}

func (projectsScopes) Into(ctx context.Context, _ string) (context.Context, error) { return ctx, nil }

// projectsHost is a host with numbers of its own for everything a project may be stricter in, and without a console.
func projectsHost() *host {
	cfg := newTestConfig()
	cfg.DefaultProjectID, cfg.DeveloperProjectID = wiringDefaultProject, wiringDeveloperProject
	cfg.PasswordMinLength = 10
	cfg.LoginMaxFailedAttempts = 6
	cfg.LoginLockoutSeconds = 1200
	cfg.PasswordResetExpirySeconds = 3600
	cfg.EmailSendCooldownSeconds = 30
	cfg.AccountDeletionGraceDays = 20
	cfg.ExportMaxAuditEvents = 400
	cfg.TenantInvitationExpirySeconds = 86_400
	cfg.TenantInvitationMaxPerTenant = 50
	cfg.TenantInvitationMaxPerInviter = 40
	cfg.TenantInvitationMaxPerRecipient = 5
	cfg.TenantInvitationWindowSeconds = 3600
	cfg.TenantInvitationResendCooldownSeconds = 120
	cfg.SelfServiceTenantsMaxPerUser = 4
	cfg.SelfServiceTenantsWindowSeconds = 7200
	cfg.TenantDomainAttemptsMaxPerTenant = 30
	cfg.TenantDomainAttemptsWindowSeconds = 1800
	cfg.ManagedHelpMaxPerTenant = 12
	cfg.ManagedHelpMaxPerSource = 3
	cfg.NonHumanIdentitiesEnabled = true
	return &host{cfg: cfg, now: hostTime.UnixMilli}
}

func TestAccountPolicy(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		console *service.ProjectConsoleService
		scope   service.ProjectScope
		ways    identity.ProjectWays
		want    account.Policy
	}{
		"each value from the project": {
			console: projectsConsole(wiringDeveloperProject, `{"console":{"owner_user_actions":["deactivate","invite"]}}`),
			ways:    identity.ProjectWays{Allowed: []string{identity.WayEmailCode}, MaxEmails: 2},
			scope: service.ProjectScope{
				ProjectID: "acme",
				LoginDefaults: service.ProjectLoginConfig{
					PasswordMinLength: 14, LockoutMaxFailedAttempts: 4, LockoutSeconds: 600,
				},
				Lifetimes: service.ProjectLifetimesConfig{PasswordResetSeconds: 1800},
				Cooldowns: service.ProjectCooldownsConfig{EmailSendSeconds: 90},
				Accounts:  service.ProjectAccountsConfig{Domain: "acme.example", EmailSignup: "off", UsernameSignup: "admin"},
				Retention: service.ProjectRetentionConfig{AccountDeletionGraceDays: 14, ExportMaxAuditEvents: 50},
			},
			want: account.Policy{
				PasswordMinLength: 14, WrongMost: 4, LockMs: 10 * projectsMinuteMs, ByUsername: true, AddressDomain: "acme.example",
				DeletionWaitMs: 14 * dayMs, ResetMs: 30 * projectsMinuteMs, ResetMost: 1, ResetWindowMs: 90_000,
				OwnersMay: []string{"invite", "deactivate"}, ExportLinesMost: 50, RecoveryAddresses: true,
			},
		},
		"from the host where the project sets none": {
			console: projectsConsole(wiringDeveloperProject, `{}`),
			scope:   service.ProjectScope{ProjectID: wiringDefaultProject},
			want: account.Policy{
				PasswordMinLength: 10, WrongMost: 6, LockMs: 20 * projectsMinuteMs, ByEmail: true,
				DeletionWaitMs: 20 * dayMs, ResetMs: projectsHourMs, ResetMost: 1, ResetWindowMs: 30_000,
				OwnersMay:       []string{"invite", "deactivate", "reactivate", "send_password_reset", "set_role"},
				ExportLinesMost: 400,
			},
		},
		"a project that is not the host's own and sets none": {
			scope: service.ProjectScope{ProjectID: "acme"},
			want: account.Policy{
				PasswordMinLength: config.DefaultPasswordMinLength, WrongMost: config.DefaultLoginMaxFailedAttempts,
				LockMs: config.DefaultLoginLockoutSeconds * 1000, ByEmail: true, DeletionWaitMs: 20 * dayMs,
				ResetMs: config.DefaultPasswordResetExpirySeconds * 1000, ResetMost: 1,
				ResetWindowMs: config.DefaultEmailSendCooldownSeconds * 1000, ExportLinesMost: 400,
			},
		},
		"people who choose a username themselves": {
			scope: service.ProjectScope{ProjectID: wiringDefaultProject, Accounts: service.ProjectAccountsConfig{UsernameSignup: "self"}},
			want: account.Policy{
				PasswordMinLength: 10, WrongMost: 6, LockMs: 20 * projectsMinuteMs, ByEmail: true, ByUsername: true,
				DeletionWaitMs: 20 * dayMs, ResetMs: projectsHourMs, ResetMost: 1, ResetWindowMs: 30_000, ExportLinesMost: 400,
			},
		},
		"a project that sends no links, on a host without a console": {
			scope: service.ProjectScope{ProjectID: wiringDefaultProject, LoginDefaults: service.ProjectLoginConfig{PasswordReset: "off"}},
			want: account.Policy{
				PasswordMinLength: 10, WrongMost: 6, LockMs: 20 * projectsMinuteMs, ByEmail: true,
				DeletionWaitMs: 20 * dayMs, ResetMost: 1, ResetWindowMs: 30_000, ExportLinesMost: 400,
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := projectsHost()
			h.kept.console = tc.console
			ctx := identity.WithProject(t.Context(), identity.Project{ID: tc.scope.ProjectID, Ways: tc.ways})
			got, err := accountPolicy(h)(service.WithProjectScope(ctx, &tc.scope))
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("no project", func(t *testing.T) {
		t.Parallel()
		got, err := accountPolicy(projectsHost())(t.Context())
		require.Error(t, err)
		assert.Zero(t, got)
	})

	t.Run("the console's settings cannot be read", func(t *testing.T) {
		t.Parallel()
		h := projectsHost()
		h.kept.console = service.NewProjectConsoleService(service.ProjectConsoleDeps{
			DeveloperProjectID: wiringDeveloperProject, Settings: projectsSettings{},
		})
		got, err := accountPolicy(h)(service.WithProjectScope(t.Context(), &service.ProjectScope{ProjectID: "acme"}))
		require.ErrorContains(t, err, "reading what the owners of projects may do")
		assert.Zero(t, got)
	})
}

func TestMemberLimits(t *testing.T) {
	t.Parallel()

	ofHost := member.Limits{
		LastsMs: dayMs, WindowMs: projectsHourMs, PerTenant: 50, PerInviter: 40, PerRecipient: 5, AgainMs: 2 * projectsMinuteMs,
	}
	looser := ofHost
	looser.LastsMs = 30 * dayMs

	for name, tc := range map[string]struct {
		scope service.ProjectScope
		want  member.Limits
	}{
		"the host's numbers": {service.ProjectScope{ProjectID: wiringDefaultProject}, ofHost},
		"a project's stricter ones": {
			service.ProjectScope{
				ProjectID: "acme",
				Lifetimes: service.ProjectLifetimesConfig{TenantInvitationSeconds: 7200},
				Invitations: service.ProjectInvitationsConfig{
					MaxPerTenant: 10, WindowSeconds: 10_800, ResendCooldownSeconds: 600, MaxPerInviter: 8, MaxPerRecipient: 2,
				},
			},
			member.Limits{
				LastsMs: 2 * projectsHourMs, WindowMs: 3 * projectsHourMs,
				PerTenant: 10, PerInviter: 8, PerRecipient: 2, AgainMs: 10 * projectsMinuteMs,
			},
		},
		"a project's looser ones are held to the host's": {
			service.ProjectScope{
				ProjectID: "acme",
				Lifetimes: service.ProjectLifetimesConfig{TenantInvitationSeconds: 90 * 86_400},
				Invitations: service.ProjectInvitationsConfig{
					MaxPerTenant: 500, WindowSeconds: 60, ResendCooldownSeconds: 1, MaxPerInviter: 500, MaxPerRecipient: 500,
				},
			},
			looser,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := memberLimits(projectsHost())(service.WithProjectScope(t.Context(), &tc.scope))
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("no project", func(t *testing.T) {
		t.Parallel()
		got, err := memberLimits(projectsHost())(t.Context())
		require.Error(t, err)
		assert.Zero(t, got)
	})
}

func TestTenantLimits(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		section    service.ProjectTenantsConfig
		most       int
		windowMs   int64
		attempts   int
		attemptsMs int64
	}{
		"the host's": {service.ProjectTenantsConfig{}, 4, 2 * projectsHourMs, 30, 30 * projectsMinuteMs},
		"a project's stricter number": {
			service.ProjectTenantsConfig{MaxPerUser: 1, WindowSeconds: 86_400}, 1, dayMs, 30, 30 * projectsMinuteMs,
		},
		"a project's looser one is held to the host's": {
			service.ProjectTenantsConfig{MaxPerUser: 9, WindowSeconds: 60}, 4, 2 * projectsHourMs, 30, 30 * projectsMinuteMs,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := service.WithProjectScope(t.Context(), &service.ProjectScope{ProjectID: "acme", Tenants: tc.section})
			got, err := tenantLimits(projectsHost())(ctx)
			require.NoError(t, err)
			assert.Equal(t, tenant.Limits{
				MadeMost: tc.most, MadeWindowMs: tc.windowMs, AttemptsMost: tc.attempts, AttemptsWindowMs: tc.attemptsMs, LookupMs: 5000,
			}, got)
		})
	}

	t.Run("no project", func(t *testing.T) {
		t.Parallel()
		got, err := tenantLimits(projectsHost())(t.Context())
		require.Error(t, err)
		assert.Zero(t, got)
	})
}

func TestHelpLimits(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		section service.ProjectManagedHelpConfig
		want    message.HelpLimits
	}{
		"the host's": {service.ProjectManagedHelpConfig{}, message.HelpLimits{PerTenant: 12, PerSource: 3}},
		"a project's stricter numbers": {
			service.ProjectManagedHelpConfig{MaxPerTenant: 5, MaxPerSource: 1}, message.HelpLimits{PerTenant: 5, PerSource: 1},
		},
		"a project's looser ones are held to the host's": {
			service.ProjectManagedHelpConfig{MaxPerTenant: 50, MaxPerSource: 9}, message.HelpLimits{PerTenant: 12, PerSource: 3},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := service.WithProjectScope(t.Context(), &service.ProjectScope{ProjectID: "acme", ManagedHelp: tc.section})
			got, err := helpLimits(projectsHost())(ctx)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("no project", func(t *testing.T) {
		t.Parallel()
		got, err := helpLimits(projectsHost())(t.Context())
		require.Error(t, err)
		assert.Zero(t, got)
	})
}

func TestNonHumanPolicies(t *testing.T) {
	t.Parallel()

	usual := nonhuman.Policy{
		On: true, WhoMayCreate: "members", MaxPerOwner: 25, KeyLongestMs: 90 * dayMs, RotationOverlapMs: dayMs, SelfRotation: true,
		EnrolWithinMs: 5 * projectsMinuteMs, TokenLastsSeconds: 300, DormantMs: 90 * dayMs, OrphanGraceMs: 7 * dayMs,
	}
	off, neverSuspended, shortKeys := usual, usual, usual
	off.On = false
	shortKeys.KeyLongestMs = 30 * dayMs
	neverSuspended.DormantMs, neverSuspended.OrphanGraceMs = 0, 0

	for name, tc := range map[string]struct {
		offForHost bool
		section    service.ProjectNonHumanIdentitiesConfig
		keyDays    int64
		want       nonhuman.Policy
	}{
		"a project that sets nothing, on a host without a console": {want: usual},
		"how long a key lives is one of the ways":                  {keyDays: 30, want: shortKeys},
		"every field set": {
			section: service.ProjectNonHumanIdentitiesConfig{
				WhoMayCreate: "admins", MaxPerOwner: 3, SelfRotation: new(false), RotationOverlapHours: 2,
				EnrollmentReauthMaxAgeSeconds: 120, AccessTokenSeconds: 60,
				DormantSuspendDays: new(10), OrphanGraceDays: new(1), AllowAdminRoles: true,
			},
			want: nonhuman.Policy{
				On: true, WhoMayCreate: "admins", MaxPerOwner: 3, KeyLongestMs: 90 * dayMs, RotationOverlapMs: 2 * projectsHourMs,
				EnrolWithinMs: 2 * projectsMinuteMs, TokenLastsSeconds: 60, DormantMs: 10 * dayMs, OrphanGraceMs: dayMs, AdminRoles: true,
			},
		},
		"off for the host": {offForHost: true, want: off},
		"never is 0": {
			section: service.ProjectNonHumanIdentitiesConfig{DormantSuspendDays: new(0), OrphanGraceDays: new(0)},
			want:    neverSuspended,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := projectsHost()
			h.cfg.NonHumanIdentitiesEnabled = !tc.offForHost
			ways := settings.DefaultWays()
			if tc.keyDays > 0 {
				ways.NonHumanKeyMaxAgeSeconds = tc.keyDays * dayMs / 1000
			}
			ctx := identity.WithProject(t.Context(), identity.Project{ID: "acme", Ways: ways})
			ctx = service.WithProjectScope(ctx, &service.ProjectScope{ProjectID: "acme", NonHumanIdentities: tc.section})
			got, err := nonHumanPolicies{h, &areas{}}.NonHuman(ctx)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("the console's list and its time", func(t *testing.T) {
		t.Parallel()
		db, console := storetest.New(t)
		consoleID := identity.ProjectOf(console).ID
		_, err := db.Exec(console, `UPDATE projects SET config_json = '{"ways":{"times":{"recent_seconds":120}}}' WHERE id = $1`, consoleID)
		require.NoError(t, err)

		h, a := projectsHost(), &areas{}
		h.cfg.DeveloperProjectID = consoleID
		h.kept.console = projectsConsole(consoleID, `{"console":{"owner_non_human_identity_actions":["delete","create"]}}`)
		a.settings.Service = settings.New(settings.Deps{
			DB: db, Projects: store.NewProjects(db), Scopes: projectsScopes{}, Host: settings.Defaults(), Now: h.now,
		})
		ctx := storetest.Project(t, db)
		ctx = identity.WithProject(ctx, identity.Project{ID: identity.ProjectOf(ctx).ID, Ways: settings.DefaultWays()})
		ctx = service.WithProjectScope(ctx, &service.ProjectScope{ProjectID: "acme"})

		want := usual
		want.ConsoleEnrolWithinMs, want.OwnerActions = 2*projectsMinuteMs, []string{"create", "delete"}
		got, err := nonHumanPolicies{h, a}.NonHuman(ctx)
		require.NoError(t, err)
		assert.Equal(t, want, got)

		h.cfg.DeveloperProjectID = "nobody"
		_, err = nonHumanPolicies{h, a}.NonHuman(ctx)
		require.ErrorContains(t, err, "reading the settings of the console's project")
	})

	t.Run("no project", func(t *testing.T) {
		t.Parallel()
		got, err := nonHumanPolicies{projectsHost(), &areas{}}.NonHuman(t.Context())
		require.Error(t, err)
		assert.Zero(t, got)
	})
}
