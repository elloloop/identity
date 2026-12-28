package connect

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/family"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/proof"
	"github.com/elloloop/identity/internal/service"
)

var _ family.Settings = projectSettings{}

func TestProjectSettingsAges(t *testing.T) {
	t.Parallel()
	const shared = service.IntegrationSourceHostDefault
	compiled := family.Thresholds{ChildMaxAge: config.DefaultAgeGateChildMaxAge, AdultAge: config.DefaultAgeGateAdultAge}
	servers := family.Thresholds{ChildMaxAge: 13, AdultAge: 20}
	lines := map[string]service.JurisdictionThresholds{"DE": {ChildMaxAge: 15, AdultAge: 18}, "US": {ChildMaxAge: 12, AdultAge: 21}}
	markets := map[string]family.Thresholds{"DE": {ChildMaxAge: 15, AdultAge: 18}, "US": {ChildMaxAge: 12, AdultAge: 21}}
	// Every rule of this server is the strange one, so a project that took one unasked would show it.
	server := func() *config.Config {
		cfg := asksConfig()
		cfg.AgeGateEnabled, cfg.AgeGateRequireDOB, cfg.MinorDataMinimization = true, true, true
		cfg.AgeGateChildMaxAge, cfg.AgeGateAdultAge = servers.ChildMaxAge, servers.AdultAge
		cfg.GuardianStepUpAllowNoPassword, cfg.IDVRequired = true, true
		return cfg
	}
	quiet := func() *config.Config {
		cfg := asksConfig()
		cfg.AgeGateEnabled, cfg.AgeGateChildMaxAge, cfg.AgeGateAdultAge = true, compiled.ChildMaxAge, compiled.AdultAge
		return cfg
	}
	for name, tc := range map[string]struct {
		cfg   *config.Config
		scope service.ProjectScope
		want  family.AgeRules
	}{
		"from neither": {server(), service.ProjectScope{}, family.AgeRules{Bands: true, Otherwise: compiled}},
		"the project's own": {
			quiet(),
			service.ProjectScope{
				AgeGate:       service.ProjectAgeGateConfig{RequireDOB: true, MinorDataMinimization: true},
				Guardian:      service.ProjectGuardianConfig{RequireStepUp: true, RequireAdultProfile: true},
				Jurisdictions: service.ProjectJurisdictionsConfig{Default: "DE", Thresholds: lines},
				IDV:           service.ProjectIDVConfig{Required: true},
			},
			family.AgeRules{
				Bands: true, DateOfBirthRequired: true, KeepLess: true, Markets: markets, DefaultMarket: "DE",
				Otherwise: compiled, GuardianKnownAdult: true, CheckRequired: true,
			},
		},
		"the server's": {
			server(),
			service.ProjectScope{
				AgeGate:       service.ProjectAgeGateConfig{Source: shared},
				Guardian:      service.ProjectGuardianConfig{Source: shared},
				Jurisdictions: service.ProjectJurisdictionsConfig{Source: shared},
				IDV:           service.ProjectIDVConfig{RequiredSource: shared},
			},
			family.AgeRules{
				Bands: true, DateOfBirthRequired: true, KeepLess: true, Otherwise: servers,
				GuardianUnproved: true, CheckRequired: true,
			},
		},
		"the server's own project": {
			server(),
			service.ProjectScope{ProjectID: asksMain},
			family.AgeRules{
				Bands: true, DateOfBirthRequired: true, KeepLess: true, Otherwise: servers,
				GuardianUnproved: true, CheckRequired: true,
			},
		},
		"a server that asks for nothing, shared": {
			quiet(),
			service.ProjectScope{
				AgeGate: service.ProjectAgeGateConfig{Source: shared}, Guardian: service.ProjectGuardianConfig{Source: shared},
				IDV: service.ProjectIDVConfig{RequiredSource: shared},
			},
			family.AgeRules{Bands: true, Otherwise: compiled},
		},
		"its own lines, whatever the server's pair": {
			server(),
			service.ProjectScope{Jurisdictions: service.ProjectJurisdictionsConfig{Thresholds: lines}},
			family.AgeRules{Bands: true, Markets: markets, Otherwise: compiled},
		},
		"a step-up asked for beside the server's rule": {
			server(),
			service.ProjectScope{Guardian: service.ProjectGuardianConfig{Source: shared, RequireStepUp: true}},
			family.AgeRules{Bands: true, Otherwise: compiled},
		},
		"ages are not told apart": {
			asksConfig(),
			service.ProjectScope{AgeGate: service.ProjectAgeGateConfig{RequireDOB: true, MinorDataMinimization: true}},
			family.AgeRules{DateOfBirthRequired: true, Otherwise: compiled},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := projectSettings{cfg: tc.cfg}.Ages(asksIn(t, tc.cfg, tc.scope))
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	products := service.ProjectProductsConfig{
		"arcade": {MinimumAgeBand: service.MinimumAgeBandTeen}, "reader": {},
	}
	for product, want := range map[string]string{
		"arcade": service.MinimumAgeBandTeen, "reader": "", "": "", "unknown": "",
	} {
		t.Run("product "+product, func(t *testing.T) {
			t.Parallel()
			ctx := service.WithProduct(asksIn(t, quiet(), service.ProjectScope{Products: products}), product)
			got, err := projectSettings{cfg: quiet()}.Ages(ctx)
			require.NoError(t, err)
			assert.Equal(t, want, got.ProductMinimum)
		})
	}
	t.Run("no project", func(t *testing.T) {
		t.Parallel()
		_, err := projectSettings{cfg: quiet()}.Ages(t.Context())
		requireAsksFault(t, err)
	})
}

func TestProjectSettingsLimits(t *testing.T) {
	t.Parallel()
	const shared, hourMs = service.IntegrationSourceHostDefault, int64(60 * 60 * 1000)
	cfg := asksConfig()
	cfg.PasswordlessCodeMaxAttempts, cfg.PhoneCodeMaxAttempts, cfg.CodeGuessBudget = 4, 6, 30
	cfg.EmailSendCooldownSeconds, cfg.PhoneCodeCooldownSeconds = 0, 45
	cfg.AuthRequireVerifiedEmail, cfg.PasswordSignupEnabled, cfg.PasskeySignupEnabled = false, false, true
	cfg.PasswordlessSignupEnabled = false
	cfg.AnonymousRetentionDays = 0

	own := service.ProjectScope{
		LoginDefaults: service.ProjectLoginConfig{
			RequireVerifiedEmail: service.PolicySwitchOn, PasswordSignup: service.PolicySwitchOn, PasskeySignup: service.PolicySwitchOff,
			PasswordlessSignup: service.PolicySwitchOn,
		},
		Lifetimes: service.ProjectLifetimesConfig{EmailCodeMaxAttempts: 3, PhoneCodeMaxAttempts: 7, CodeGuessBudget: 12},
		Cooldowns: service.ProjectCooldownsConfig{EmailSendSeconds: 90, PhoneCodeSeconds: 120},
		Accounts:  service.ProjectAccountsConfig{UsernameSignup: service.SignupSelf},
		Anonymous: service.ProjectAnonymousConfig{Enabled: true},
		Retention: service.ProjectRetentionConfig{AnonymousDays: 90},
	}
	ownLimits := proof.Limits{
		CodeTries: 3, PhoneCodeTries: 7, NameTries: 12, WindowMs: hourMs, EmailAgainMs: 90_000, PhoneAgainMs: 120_000,
		ProvedAddress: true, PasswordSignUp: true, UsernameSignUp: true, CodeSignUp: true, Anonymous: true, AnonymousKeptMs: 90 * 24 * hourMs,
	}
	servers := service.ProjectScope{
		LoginDefaults: service.ProjectLoginConfig{Source: shared},
		Lifetimes:     service.ProjectLifetimesConfig{Source: shared},
		Cooldowns:     service.ProjectCooldownsConfig{Source: shared},
	}
	serverLimits := proof.Limits{
		CodeTries: 4, PhoneCodeTries: 6, NameTries: 30, WindowMs: hourMs, EmailAgainMs: 0, PhoneAgainMs: 45_000, PasskeySignUp: true,
	}
	for name, tc := range map[string]struct {
		scope service.ProjectScope
		want  proof.Limits
	}{
		"the project's own": {own, ownLimits},
		"the server's":      {servers, serverLimits},
		"from neither": {service.ProjectScope{}, proof.Limits{
			CodeTries: config.DefaultCodeMaxAttempts, PhoneCodeTries: config.DefaultCodeMaxAttempts, NameTries: config.DefaultCodeGuessBudget,
			WindowMs: hourMs, EmailAgainMs: config.DefaultEmailSendCooldownSeconds * 1000, PhoneAgainMs: config.DefaultPhoneCodeCooldownSeconds * 1000,
			ProvedAddress: true, PasswordSignUp: true, PasskeySignUp: true, CodeSignUp: true,
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := projectSettings{cfg: cfg}.Limits(asksIn(t, cfg, tc.scope))
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
	t.Run("two projects in turn", func(t *testing.T) {
		t.Parallel()
		p := projectSettings{cfg: cfg}
		first, second := asksIn(t, cfg, own), asksIn(t, cfg, servers)
		for range 2 {
			got, err := p.Limits(first)
			require.NoError(t, err)
			assert.Equal(t, ownLimits, got)
			got, err = p.Limits(second)
			require.NoError(t, err)
			assert.Equal(t, serverLimits, got)
		}
	})
	for mode, want := range map[string]bool{service.SignupSelf: true, service.SignupAdmin: false, service.SignupOff: false, "": false} {
		t.Run("usernames by "+mode, func(t *testing.T) {
			t.Parallel()
			got, err := projectSettings{cfg: cfg}.Limits(asksIn(t, cfg, service.ProjectScope{Accounts: service.ProjectAccountsConfig{UsernameSignup: mode}}))
			require.NoError(t, err)
			assert.Equal(t, want, got.UsernameSignUp)
		})
	}
	for name, tc := range map[string]struct {
		ways identity.ProjectWays
		want bool
	}{
		"a second address, and codes by mail": {identity.ProjectWays{Allowed: []string{identity.WayEmailCode}, MaxEmails: 2}, true},
		"one address alone":                   {identity.ProjectWays{Allowed: []string{identity.WayEmailCode}, MaxEmails: 1}, false},
		"no codes by mail":                    {identity.ProjectWays{Allowed: []string{identity.WayPasskey}, MaxEmails: 5}, false},
	} {
		t.Run("addresses for recovery, with "+name, func(t *testing.T) {
			t.Parallel()
			ctx := identity.WithProject(asksIn(t, cfg, own), identity.Project{ID: "project", Ways: tc.ways})
			got, err := projectSettings{cfg: cfg}.Limits(ctx)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got.RecoveryAddresses)
		})
	}
	t.Run("the server's days without a name", func(t *testing.T) {
		t.Parallel()
		days := asksConfig()
		days.AnonymousRetentionDays = 30
		got, err := projectSettings{cfg: days}.Limits(asksIn(t, days, service.ProjectScope{}))
		require.NoError(t, err)
		assert.Equal(t, 30*24*hourMs, got.AnonymousKeptMs)
	})
	t.Run("no project", func(t *testing.T) {
		t.Parallel()
		_, err := projectSettings{cfg: cfg}.Limits(t.Context())
		requireAsksFault(t, err)
	})
}
