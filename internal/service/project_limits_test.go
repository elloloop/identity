package service

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
)

// hostWithCeilings is a host whose operator has set ceilings tighter than the
// compiled ones, so a refusal is the host's and not just the server's.
func hostWithCeilings() HostBounds { return NewHostBounds(ceilingsConfig()) }

func ceilingsConfig() *config.Config {
	return &config.Config{
		RateLimitLoginPerIP:                   30,
		RateLimitSignupPerIP:                  10,
		RateLimitUsernameTakenPerIP:           5,
		SelfServiceTenantsMaxPerUser:          5,
		SelfServiceTenantsWindowSeconds:       3600,
		TenantInvitationMaxPerTenant:          50,
		TenantInvitationResendCooldownSeconds: 300,
		ManagedHelpMaxPerTenant:               20,
		AccountDeletionGraceDays:              30,
		AccountDeletionGraceDaysMin:           7,
		AccountDeletionGraceDaysMax:           90,
		AnonymousRetentionDays:                40,
		AnonymousRetentionDaysMin:             10,
		AnonymousRetentionDaysMax:             100,
		ExportMaxAuditEvents:                  500,
		ExportMaxAuditEventsMax:               2000,
	}
}

func scopeOf(project, configJSON string) *ProjectScope {
	cfg, err := ParseProjectConfig(configJSON)
	if err != nil {
		panic(err)
	}
	return &ProjectScope{
		ProjectID: project, RateLimits: cfg.RateLimits, Tenants: cfg.Tenants, Invitations: cfg.Invitations,
		ManagedHelp: cfg.ManagedHelp, Retention: cfg.Retention,
	}
}

// A write outside what the host allows is refused, whoever makes it; a write
// inside is stored.
func TestProjectLimits_WriteOutsideTheHostBoundsIsRefused(t *testing.T) {
	t.Parallel()
	bounds := hostWithCeilings()
	refused := map[string]string{
		"a rate limit above the host's":            `{"rate_limits":{"login_per_ip":31}}`,
		"a rate limit on a surface the host sets":  `{"rate_limits":{"signup_per_ip":11}}`,
		"a negative rate limit":                    `{"rate_limits":{"login_per_ip":-1}}`,
		"more tenants per user than the host":      `{"tenants":{"max_per_user":6}}`,
		"a shorter tenant window than the host":    `{"tenants":{"window_seconds":60}}`,
		"more invitations than the host":           `{"invitations":{"max_per_tenant":51}}`,
		"a shorter resend cooldown than the host":  `{"invitations":{"resend_cooldown_seconds":60}}`,
		"more help notices than the host":          `{"managed_help":{"max_per_tenant":21}}`,
		"a grace window below the host's range":    `{"retention":{"account_deletion_grace_days":6}}`,
		"a grace window above the host's range":    `{"retention":{"account_deletion_grace_days":91}}`,
		"anonymous retention below the host range": `{"retention":{"anonymous_days":9}}`,
		"anonymous retention above the host range": `{"retention":{"anonymous_days":101}}`,
		"anonymous retention under a refresh life": `{"retention":{"anonymous_days":1}}`,
		"an export cap above the host's range":     `{"retention":{"export_max_audit_events":2001}}`,
	}
	for name, blob := range refused {
		require.ErrorIs(t, validateProjectConfigWithin("{}", blob, bounds), ErrInvalidArgument, name)
	}
	accepted := map[string]string{
		"the host's own limit":          `{"rate_limits":{"login_per_ip":30}}`,
		"a tighter limit":               `{"rate_limits":{"login_per_ip":3,"signup_per_ip":1,"username_taken_per_ip":2}}`,
		"none chosen":                   `{"rate_limits":{"login_per_ip":0}}`,
		"fewer tenants, a longer span":  `{"tenants":{"max_per_user":1,"window_seconds":86400}}`,
		"fewer invitations, longer gap": `{"invitations":{"max_per_tenant":1,"resend_cooldown_seconds":3600}}`,
		"retention at each end":         `{"retention":{"account_deletion_grace_days":7,"anonymous_days":100,"export_max_audit_events":2000}}`,
	}
	for name, blob := range accepted {
		require.NoError(t, validateProjectConfigWithin("{}", blob, bounds), name)
	}
}

// A host that has switched a limit off sets no ceiling for it, but a project
// may still choose a limit for itself.
func TestProjectLimits_AHostWithTheLimitOffStillLetsAProjectChooseOne(t *testing.T) {
	t.Parallel()
	bounds := NewHostBounds(&config.Config{RateLimitLoginPerIP: 0})
	require.NoError(t, validateProjectConfigWithin("{}", `{"rate_limits":{"login_per_ip":7}}`, bounds))
	require.Zero(t, bounds.RateLimitPerIP(RateLimitSurfaceLogin).Resolve(0), "a project that chooses none is not limited either")
}

// The operator's own writes are held to the ceilings too.
func TestUpsertProjectConfig_RefusesWhatTheHostDoesNotAllow(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	f.svc.WithServerConfig(ceilingsConfig())
	ctx := context.Background()
	projectID, err := f.svc.AdminCreateProject(asOperator(ctx), "Acme", "scope-acme")
	require.NoError(t, err)

	_, _, err = f.svc.UpsertProjectConfig(asOperator(ctx), projectID, `{"rate_limits":{"login_per_ip":31}}`, nil)
	require.ErrorIs(t, err, ErrInvalidArgument)
	_, _, err = f.svc.UpsertProjectConfig(asOperator(ctx), projectID, `{"retention":{"account_deletion_grace_days":1}}`, nil)
	require.ErrorIs(t, err, ErrInvalidArgument)

	stored, _, err := f.svc.UpsertProjectConfig(asOperator(ctx), projectID, `{"rate_limits":{"login_per_ip":3}}`, nil)
	require.NoError(t, err)
	require.JSONEq(t, `{"rate_limits":{"login_per_ip":3}}`, stored)
}

// A value stored before the host narrowed its range is read held to the new
// range, and a project that chose none gets the host's value.
func TestProjectLimits_ValuesAreHeldToTheRangeWhereTheyAreRead(t *testing.T) {
	t.Parallel()
	bounds := hostWithCeilings()
	stored := scopeOf("acme", `{"tenants":{"max_per_user":100},"retention":{"account_deletion_grace_days":1}}`)
	perUser, _ := bounds.TenantCreationLimitFor(stored)
	require.Equal(t, 5, perUser, "a stored value above the ceiling reads as the ceiling")
	require.Equal(t, 7, bounds.AccountDeletionGraceDaysFor(stored), "a stored value below the floor reads as the floor")

	none := scopeOf("acme", `{}`)
	perUser, window := bounds.TenantCreationLimitFor(none)
	require.Equal(t, 5, perUser)
	require.Equal(t, time.Hour, window)
	require.Equal(t, 30, bounds.AccountDeletionGraceDaysFor(none))
	require.Equal(t, 40, bounds.AnonymousRetentionDaysFor(none))
	require.Equal(t, 500, bounds.ExportMaxAuditEventsFor(none))
	require.Equal(t, 30, bounds.AccountDeletionGraceDaysFor(nil), "no project is the host's value")
}

// One project's choices never reach another's: each project resolves its own.
func TestProjectLimits_AProjectsChoicesNeverReachAnother(t *testing.T) {
	t.Parallel()
	bounds := hostWithCeilings()
	a := scopeOf("acme", `{
		"tenants":{"max_per_user":1,"window_seconds":7200},
		"invitations":{"max_per_tenant":2,"max_per_inviter":3,"max_per_recipient":1,"window_seconds":172800,"resend_cooldown_seconds":600},
		"managed_help":{"max_per_tenant":4,"max_per_source":1},
		"retention":{"account_deletion_grace_days":14,"anonymous_days":20,"export_max_audit_events":100}}`)
	b := scopeOf("globex", `{}`)
	now := time.UnixMilli(1_800_000_000_000)

	perUser, window := bounds.TenantCreationLimitFor(a)
	require.Equal(t, 1, perUser)
	require.Equal(t, 2*time.Hour, window)
	perUser, window = bounds.TenantCreationLimitFor(b)
	require.Equal(t, 5, perUser)
	require.Equal(t, time.Hour, window)

	limitsA, limitsB := bounds.InvitationLimitsFor(a, now), bounds.InvitationLimitsFor(b, now)
	require.Equal(t, 2, limitsA.MaxPerTenant)
	require.Equal(t, 3, limitsA.MaxPerInviter)
	require.Equal(t, 1, limitsA.MaxPerRecipient)
	require.Equal(t, now.Add(-48*time.Hour).UnixMilli(), limitsA.WindowStartMs)
	require.Equal(t, now.Add(-10*time.Minute).UnixMilli(), limitsA.ResendCooldownStartMs)
	require.Equal(t, 50, limitsB.MaxPerTenant, "the other project keeps the host's cap")
	require.Equal(t, now.Add(-5*time.Minute).UnixMilli(), limitsB.ResendCooldownStartMs)

	tenantCap, sourceCap := bounds.ManagedHelpLimitsFor(a)
	require.Equal(t, 4, tenantCap)
	require.Equal(t, 1, sourceCap)
	tenantCap, _ = bounds.ManagedHelpLimitsFor(b)
	require.Equal(t, 20, tenantCap)

	require.Equal(t, 14, bounds.AccountDeletionGraceDaysFor(a))
	require.Equal(t, 30, bounds.AccountDeletionGraceDaysFor(b))
	require.Equal(t, 20, bounds.AnonymousRetentionDaysFor(a))
	require.Equal(t, 40, bounds.AnonymousRetentionDaysFor(b))
	require.Equal(t, 100, bounds.ExportMaxAuditEventsFor(a))
	require.Equal(t, 500, bounds.ExportMaxAuditEventsFor(b))
}

// A project owner may tighten their own limits and shorten or lengthen their
// own retention within the host's bounds, and a write outside them is refused
// and leaves the stored config as it was.
func TestProjectConsole_OwnersWritesAreHeldToTheHostBounds(t *testing.T) {
	f := newConsoleFixture(t, true)
	f.svc.hostBounds = hostWithCeilings()
	const projectID = "project-a"
	f.members.add(projectID, testConsoleOwner, ProjectRoleOwner)
	f.settings.config[projectID] = "{}"
	write := func(blob string) error {
		_, _, err := f.updateSettings(consoleCtx(), testConsoleOwner, projectID, blob, 0, "", "")
		return err
	}

	for name, blob := range map[string]string{
		"a limit above the host's":         `{"rate_limits":{"login_per_ip":31}}`,
		"a grace window below the range":   `{"retention":{"account_deletion_grace_days":1}}`,
		"an invitation cap above the host": `{"invitations":{"max_per_tenant":51}}`,
	} {
		require.ErrorIs(t, write(blob), ErrInvalidArgument, name)
		require.Equal(t, "{}", f.settings.config[projectID], "%s must not change the stored config", name)
	}

	require.NoError(t, write(`{"rate_limits":{"login_per_ip":3},"retention":{"account_deletion_grace_days":14}}`))
	stored, err := ParseProjectConfig(f.settings.config[projectID])
	require.NoError(t, err)
	require.Equal(t, 3, stored.RateLimits.LoginPerIP)
	require.Equal(t, 14, stored.Retention.AccountDeletionGraceDays)
}

// The env-configured default project has no stored config at all, and still
// gets exactly the host's limits, caps and retention: nothing it lacks is
// read as "unlimited" or "zero".
func TestProjectLimits_TheDefaultProjectWithAnEmptyConfigGetsTheHostsValues(t *testing.T) {
	t.Parallel()
	cfg := ceilingsConfig()
	cfg.TenantInvitationMaxPerInviter = 40
	cfg.TenantInvitationMaxPerRecipient = 3
	cfg.TenantInvitationWindowSeconds = 86400
	cfg.ManagedHelpMaxPerSource = 4
	bounds := NewHostBounds(cfg)
	def := &ProjectScope{ProjectID: "default"}
	now := time.UnixMilli(1_800_000_000_000)

	for _, surface := range []RateLimitSurface{RateLimitSurfaceLogin, RateLimitSurfaceSignup, RateLimitSurfaceUsernameTaken} {
		require.Zero(t, def.RateLimitPerIP(surface), "%s: the project chose none, so the host's limiter applies unchanged", surface)
	}
	perUser, window := bounds.TenantCreationLimitFor(def)
	require.Equal(t, cfg.SelfServiceTenantsMaxPerUser, perUser)
	require.Equal(t, time.Duration(cfg.SelfServiceTenantsWindowSeconds)*time.Second, window)

	limits := bounds.InvitationLimitsFor(def, now)
	require.Equal(t, cfg.TenantInvitationMaxPerTenant, limits.MaxPerTenant)
	require.Equal(t, cfg.TenantInvitationMaxPerInviter, limits.MaxPerInviter)
	require.Equal(t, cfg.TenantInvitationMaxPerRecipient, limits.MaxPerRecipient)
	require.Equal(t, now.Add(-24*time.Hour).UnixMilli(), limits.WindowStartMs)
	require.Equal(t, now.Add(-time.Duration(cfg.TenantInvitationResendCooldownSeconds)*time.Second).UnixMilli(), limits.ResendCooldownStartMs)

	perTenant, perSource := bounds.ManagedHelpLimitsFor(def)
	require.Equal(t, cfg.ManagedHelpMaxPerTenant, perTenant)
	require.Equal(t, cfg.ManagedHelpMaxPerSource, perSource)

	require.Equal(t, cfg.AccountDeletionGraceDays, bounds.AccountDeletionGraceDaysFor(def))
	require.Equal(t, cfg.AnonymousRetentionDays, bounds.AnonymousRetentionDaysFor(def))
	require.Equal(t, cfg.ExportMaxAuditEvents, bounds.ExportMaxAuditEventsFor(def))
}

// An owner can cut the deletion grace period to a single day on a host that set
// no floor: the floor defaults to the least the purge can honour, not to the
// host's own grace value.
func TestProjectLimits_TheGraceFloorDefaultsToOneDay(t *testing.T) {
	t.Parallel()
	bounds := NewHostBounds(&config.Config{AccountDeletionGraceDays: 30})
	require.NoError(t, validateProjectConfigWithin("{}", `{"retention":{"account_deletion_grace_days":1}}`, bounds))
	require.Equal(t, 1, bounds.AccountDeletionGraceDaysFor(scopeOf("acme", `{"retention":{"account_deletion_grace_days":1}}`)))
	require.Equal(t, 30, bounds.AccountDeletionGraceDaysFor(scopeOf("acme", `{}`)), "none chosen is still the host's value")

	f := newConsoleFixture(t, true)
	f.svc.hostBounds = bounds
	const projectID = "project-a"
	f.members.add(projectID, testConsoleOwner, ProjectRoleOwner)
	f.settings.config[projectID] = "{}"
	_, _, err := f.updateSettings(consoleCtx(), testConsoleOwner, projectID, `{"retention":{"account_deletion_grace_days":1}}`, 0, "", "")
	require.NoError(t, err, "a member may cut the grace period to one day")
}

// A host that narrows a range after a project chose within it does not make
// the project's other settings unwritable: only the values a write changes are
// held to the range. The stored value is read as the nearest end of the range
// meanwhile.
func TestProjectLimits_NarrowedBoundsRefuseOnlyTheValuesAWriteChanges(t *testing.T) {
	t.Parallel()
	const stored = `{"retention":{"account_deletion_grace_days":2},"rate_limits":{"login_per_ip":20}}`
	narrowed := NewHostBounds(&config.Config{
		AccountDeletionGraceDays: 30, AccountDeletionGraceDaysMin: 7, AccountDeletionGraceDaysMax: 90,
		RateLimitLoginPerIP: 10,
	})

	require.Equal(t, 7, narrowed.AccountDeletionGraceDaysFor(scopeOf("acme", stored)), "read as the nearest end of the range")

	// Unrelated settings, and the out-of-range values left as they are, are accepted.
	require.NoError(t, validateProjectConfigWithin(stored, `{"retention":{"account_deletion_grace_days":2},"rate_limits":{"login_per_ip":20},"look":{"name":"Acme"}}`, narrowed))
	// A value that is changed, even to another one outside the range, is refused.
	require.ErrorIs(t, validateProjectConfigWithin(stored, `{"retention":{"account_deletion_grace_days":3},"rate_limits":{"login_per_ip":20}}`, narrowed), ErrInvalidArgument)
	require.ErrorIs(t, validateProjectConfigWithin(stored, `{"retention":{"account_deletion_grace_days":2},"rate_limits":{"login_per_ip":15}}`, narrowed), ErrInvalidArgument)
	// Moving into the range, or choosing none, is accepted.
	require.NoError(t, validateProjectConfigWithin(stored, `{"retention":{"account_deletion_grace_days":7},"rate_limits":{"login_per_ip":10}}`, narrowed))
	require.NoError(t, validateProjectConfigWithin(stored, `{}`, narrowed))
	// A stored config that does not parse holds no values to keep.
	require.ErrorIs(t, validateProjectConfigWithin(`not json`, `{"retention":{"account_deletion_grace_days":2}}`, narrowed), ErrInvalidArgument)

	f := newConsoleFixture(t, true)
	f.svc.hostBounds = narrowed
	const projectID = "project-a"
	f.members.add(projectID, testConsoleOwner, ProjectRoleOwner)
	f.settings.config[projectID] = stored
	version := int64(0)
	write := func(blob string) error {
		_, next, err := f.updateSettings(consoleCtx(), testConsoleOwner, projectID, blob, version, "", "")
		if err == nil {
			version = next
		}
		return err
	}
	require.NoError(t, write(`{"retention":{"account_deletion_grace_days":2},"rate_limits":{"login_per_ip":20},"tenants":{"max_per_user":3}}`), "an unrelated setting is writable")
	require.ErrorIs(t, write(`{"retention":{"account_deletion_grace_days":3}}`), ErrInvalidArgument)
}
