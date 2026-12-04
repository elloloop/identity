package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
)

// policyProject is a project that has not opted in to the host's defaults,
// built with the sections edit changes: what an ordinary project is.
func policyProject(id string, edit func(*ProjectScope)) context.Context {
	scope := &ProjectScope{ProjectID: id, EmailDelivery: testHostMail, Links: hostLinksChoice, Access: ProjectAccessConfig{Mode: AccessModeOpen}}
	if edit != nil {
		edit(scope)
	}
	return WithProjectScope(context.Background(), scope)
}

// policyHost is a server whose own value differs from the compiled default
// wherever a project could notice: it is the host the leaks would come from.
func policyHost() *config.Config {
	cfg := testConfig()
	cfg.AuthRequireVerifiedEmail = false
	cfg.PasswordSignupEnabled = false
	cfg.PasswordResetEnabled = false
	cfg.JWTExpirySeconds = 600
	cfg.RefreshExpirySeconds = 7200
	cfg.LoginMaxFailedAttempts = 10
	cfg.LoginLockoutSeconds = 1800
	cfg.EmailTokenExpirySeconds = 3600
	cfg.EmailSendCooldownSeconds = 30
	return cfg
}

// policyConfigJSON is config_json setting one policy value at path to raw.
func policyConfigJSON(path, raw string) string {
	section, key, _ := strings.Cut(path, ".")
	return fmt.Sprintf(`{%q:{%q:%s}}`, section, key, raw)
}

func withHostBounds(t *testing.T, cfg *config.Config, bounds string) *config.Config {
	t.Helper()
	cfg.ProjectPolicyBoundsJSON = bounds
	require.NoError(t, cfg.ValidateProjectPolicyBounds())
	return cfg
}

// ── What a project shares with the host ──────────────────────────────────

// A project that has not opted in gets the compiled defaults for every policy
// value, whatever the server runs with; one that has opted in gets the
// server's; and a call no project governs is the server's.
func TestAuthPolicy_ProjectsShareNothingWithTheHostByDefault(t *testing.T) {
	cfg := withHostBounds(t, policyHost(), "")
	ordinary := resolveAuthPolicy(cfg, &ProjectScope{ProjectID: "acme"})
	optedIn := resolveAuthPolicy(cfg, hostPolicyScope(&ProjectScope{ProjectID: "acme"}))
	ungoverned := resolveAuthPolicy(cfg, nil)

	differs := 0
	for _, v := range config.PolicyValues() {
		assert.Equal(t, v.Default, ordinary.value(v.Path), "%s: a project that has not opted in", v.Path)
		assert.Equal(t, v.HostValue(cfg), optedIn.value(v.Path), "%s: a project on the host default", v.Path)
		assert.Equal(t, v.HostValue(cfg), ungoverned.value(v.Path), "%s: no project", v.Path)
		if v.HostValue(cfg) != v.Default {
			differs++
		}
	}
	require.Positive(t, differs, "the host in this test must differ from the defaults, or it proves nothing")
}

// The default project is the host's own: with no stored config, or a row with
// an empty one, the server's values reach it, and they reach it through the
// one rule that reads every scope. A section that names a source keeps it, and
// no other project is affected.
func TestAuthPolicy_TheDefaultProjectTakesTheHostsValuesWithAnEmptyStoredConfig(t *testing.T) {
	cfg := withHostBounds(t, policyHost(), "")
	cfg.DefaultProjectID = "default-project"
	stored, err := ParseProjectConfig(`{}`)
	require.NoError(t, err)
	emptyRow := &ProjectScope{
		ProjectID: cfg.DefaultProjectID, LoginDefaults: stored.Login, Sessions: stored.Sessions,
		Lifetimes: stored.Lifetimes, Cooldowns: stored.Cooldowns,
	}
	noRow := &ProjectScope{ProjectID: cfg.DefaultProjectID}

	for name, scope := range map[string]*ProjectScope{"an empty stored config": emptyRow, "no stored config": noRow} {
		policy := resolveAuthPolicy(cfg, scope)
		for _, v := range config.PolicyValues() {
			assert.Equal(t, v.HostValue(cfg), policy.value(v.Path), "%s: %s", name, v.Path)
		}
	}

	chosen := *emptyRow
	chosen.Sessions.Source = IntegrationSourceNone
	policy := resolveAuthPolicy(cfg, &chosen)
	assert.Equal(t, policyValueByPath[config.PolicyRefreshTokenSeconds].Default, policy.value(config.PolicyRefreshTokenSeconds),
		"a section the default project set to none keeps the compiled defaults")
	assert.Zero(t, policy.value(config.PolicyPasswordSignup), "its other sections still take the host's")

	elsewhere := resolveAuthPolicy(cfg, &ProjectScope{ProjectID: "acme"})
	for _, v := range config.PolicyValues() {
		assert.Equal(t, v.Default, elsewhere.value(v.Path), "%s: another project with an empty config", v.Path)
	}

	// A request with no project of its own is the default project's, whatever
	// its id (sourceForProject), so it takes the host's values too.
	unpinned := withHostBounds(t, policyHost(), "")
	unpinned.DefaultProjectID = ""
	policy = resolveAuthPolicy(unpinned, &ProjectScope{})
	for _, v := range config.PolicyValues() {
		assert.Equal(t, v.HostValue(unpinned), policy.value(v.Path), "%s: a request with no project of its own", v.Path)
	}

	// The developer and staff projects are the host's own too, through the same
	// rule, and a project that is not any of them is not.
	named := withHostBounds(t, policyHost(), "")
	named.DefaultProjectID, named.DeveloperProjectID, named.StaffProjectID = "default-project", "developer-project", "staff-project"
	for _, id := range []string{"default-project", "developer-project", "staff-project"} {
		policy = resolveAuthPolicy(named, &ProjectScope{ProjectID: id})
		for _, v := range config.PolicyValues() {
			assert.Equal(t, v.HostValue(named), policy.value(v.Path), "%s: the host's own project %s", v.Path, id)
		}
	}
	stranger := resolveAuthPolicy(named, &ProjectScope{ProjectID: "acme"})
	for _, v := range config.PolicyValues() {
		assert.Equal(t, v.Default, stranger.value(v.Path), "%s: a project the host does not name", v.Path)
	}
}

// A request the transport pinned to the default project, or one with no
// project scope at all, reads the default project's stored policy like every
// other, not only where a token is minted: a password reset the project turned
// off is not sent, whatever the server's own switch says.
func TestAuthService_PinnedAndUnscopedRequestsReadTheDefaultProjectsStoredPolicy(t *testing.T) {
	const defaultProject = "default-project"
	storedLogin := func(reset string) *fakeActiveProjects {
		return &fakeActiveProjects{active: map[string]*AdminProject{
			defaultProject: {ID: defaultProject, Login: ProjectLoginConfig{PasswordReset: reset}},
		}}
	}
	for name, request := range map[string]context.Context{
		"pinned":   WithProjectScope(context.Background(), &ProjectScope{ProjectID: defaultProject, Access: ProjectAccessConfig{Mode: AccessModeOpen}}),
		"unscoped": context.Background(),
	} {
		t.Run(name, func(t *testing.T) {
			for reset, wantSent := range map[string]int{PolicySwitchOff: 0, PolicySwitchOn: 1} {
				svc, repo, rec := newAuthSvcWithMailer(t)
				svc.cfg.DefaultProjectID = defaultProject
				svc.cfg.PasswordResetEnabled = true
				svc.emailThrottle = newKeyCooldown(0)
				svc.WithActiveProjects(storedLogin(reset))
				seedUser(repo, "member@example.com", hashPW(t, strongPW), "active")

				require.NoError(t, svc.RequestPasswordReset(request, "member@example.com", EmailLinkParams{}))
				assert.Len(t, rec.Sent(), wantSent, "the default project's stored password reset is %q", reset)
			}
		})
	}

	t.Run("a policy that cannot be read refuses the request", func(t *testing.T) {
		svc, _, rec := newAuthSvcWithMailer(t)
		svc.cfg.DefaultProjectID = defaultProject
		svc.WithActiveProjects(&fakeActiveProjects{err: errors.New("store down")})
		err := svc.RequestPasswordReset(WithProjectScope(context.Background(), &ProjectScope{ProjectID: defaultProject, Access: ProjectAccessConfig{Mode: AccessModeOpen}}), "member@example.com", EmailLinkParams{})
		require.ErrorIs(t, err, ErrUnavailable)
		assert.Empty(t, rec.Sent())
	})
	t.Run("a suspended project is refused", func(t *testing.T) {
		svc, _, _ := newAuthSvcWithMailer(t)
		svc.cfg.DefaultProjectID = defaultProject
		svc.WithActiveProjects(&fakeActiveProjects{})
		err := svc.RequestPasswordReset(WithProjectScope(context.Background(), &ProjectScope{ProjectID: defaultProject, Access: ProjectAccessConfig{Mode: AccessModeOpen}}), "member@example.com", EmailLinkParams{})
		require.ErrorIs(t, err, ErrPermissionDenied)
	})
}

// The host's bounds hold a value a project leaves unset as well as one it sets:
// a project with an empty config gets the compiled default only as far as the
// bounds allow it, so an operator who requires a verified email, or a longer
// password, or no password sign-up, gets it from every project.
func TestAuthPolicy_BoundsApplyToValuesAProjectLeavesUnset(t *testing.T) {
	cfg := policyHost()
	cfg.PasswordMinLength = 12
	cfg.AuthRequireVerifiedEmail = true
	cfg.PasswordSignupEnabled = false
	cfg.RefreshExpirySeconds = 3600
	cfg.EmailSendCooldownSeconds = 60
	withHostBounds(t, cfg, `{
		"login.password_min_length":{"min":12},
		"login.require_verified_email":{"min":1},
		"login.password_signup":{"max":0},
		"sessions.refresh_token_seconds":{"max":3600},
		"cooldowns.email_send_seconds":{"min":60}
	}`)
	empty := resolveAuthPolicy(cfg, &ProjectScope{ProjectID: "acme"})

	assert.EqualValues(t, 12, empty.value(config.PolicyPasswordMinLength), "the default of 8 is below the host's minimum")
	assert.True(t, empty.RequireVerifiedEmail(), "the host requires it of every project")
	assert.False(t, empty.PasswordSignupEnabled(), "the host forbids it of every project")
	assert.EqualValues(t, 3600, empty.value(config.PolicyRefreshTokenSeconds), "the default week is above the host's maximum")
	assert.EqualValues(t, 60, empty.value(config.PolicyEmailSendCooldownSeconds), "the default wait is below the host's minimum")
	assert.EqualValues(t, config.DefaultLoginLockoutSeconds, empty.value(config.PolicyLockoutSeconds), "a value the host does not bound is the default")

	// A project on the host's defaults is held to them too, bar a cooldown
	// the server itself runs without.
	hostDefault := resolveAuthPolicy(cfg, hostPolicyScope(&ProjectScope{ProjectID: "acme"}))
	assert.EqualValues(t, 12, hostDefault.value(config.PolicyPasswordMinLength))
	cfg.EmailSendCooldownSeconds = 0
	assert.Zero(t, resolveAuthPolicy(cfg, hostPolicyScope(&ProjectScope{ProjectID: "acme"})).value(config.PolicyEmailSendCooldownSeconds),
		"a server that runs without a wait keeps running without it")
	assert.EqualValues(t, 60, resolveAuthPolicy(cfg, &ProjectScope{ProjectID: "acme"}).value(config.PolicyEmailSendCooldownSeconds),
		"but a project that has not chosen the host's defaults is bounded")
}

// A server that ran on values outside what a project may hold, and sets no
// bounds, keeps running on them: a project on the host's defaults gets them as
// they are, not clamped to the compiled range, and the boot check that holds
// them to the operator's bounds lets them through with none set.
func TestAuthPolicy_AServerKeepsTheValuesItAlreadyRanOn(t *testing.T) {
	cfg := policyHost()
	cfg.EmailSendCooldownSeconds = 1
	cfg.SignupEmailCooldownSeconds = 2
	cfg.PhoneCodeCooldownSeconds = 4
	cfg.LoginLockoutSeconds = 10
	cfg.JWTExpirySeconds = 30
	cfg.RefreshExpirySeconds = 600
	cfg.PhoneCodeMaxAttempts = 2
	cfg.LoginMaxFailedAttempts = 100
	require.NoError(t, cfg.ValidateProjectPolicyBounds())

	hostDefault := resolveAuthPolicy(cfg, hostPolicyScope(&ProjectScope{ProjectID: "acme"}))
	for path, want := range map[string]int64{
		config.PolicyEmailSendCooldownSeconds:   1,
		config.PolicySignupEmailCooldownSeconds: 2,
		config.PolicyPhoneCodeCooldownSeconds:   4,
		config.PolicyLockoutSeconds:             10,
		config.PolicyAccessTokenSeconds:         30,
		config.PolicyRefreshTokenSeconds:        600,
		config.PolicyPhoneCodeMaxAttempts:       2,
		config.PolicyLockoutMaxFailedAttempts:   100,
	} {
		assert.Equal(t, want, hostDefault.value(path), "%s is what the server runs on", path)
	}

	unchosen := resolveAuthPolicy(cfg, &ProjectScope{ProjectID: "acme"})
	assert.EqualValues(t, config.DefaultLoginLockoutSeconds, unchosen.value(config.PolicyLockoutSeconds), "a project that has not chosen them is on the defaults")
}

// The bounds reach the sign-up rule itself: where the operator bounds password
// sign-up off, a project whose config says nothing about it is refused.
func TestPasswordSignup_RefusedWhereTheHostBoundsItOffForAnEmptyConfig(t *testing.T) {
	svc, _, _ := newAuthSvcWithMailer(t)
	svc.cfg = withHostBounds(t, policyHost(), `{"login.password_signup":{"max":0}}`)

	_, err := svc.PasswordSignup(policyProject("acme", nil), "new@example.com", strongPW, "", "", nil, "", EmailLinkParams{})
	require.ErrorIs(t, err, ErrSignupDisabled)

	open := policyProject("open", func(s *ProjectScope) {
		s.LoginDefaults = ProjectLoginConfig{PasswordSignup: PolicySwitchOn, RequireVerifiedEmail: PolicySwitchOff}
	})
	_, err = svc.PasswordSignup(open, "open@example.com", strongPW, "", "", nil, "", EmailLinkParams{})
	require.ErrorIs(t, err, ErrSignupDisabled, "a project that switches it on is held to the bound as well")
}

// Opting in is per section: a project on the host default for its sessions
// still has the compiled defaults for its codes.
func TestAuthPolicy_EachSectionOptsInOnItsOwn(t *testing.T) {
	cfg := withHostBounds(t, policyHost(), "")
	for section, optIn := range map[string]func(*ProjectScope){
		"login":     func(s *ProjectScope) { s.LoginDefaults.Source = IntegrationSourceHostDefault },
		"sessions":  func(s *ProjectScope) { s.Sessions.Source = IntegrationSourceHostDefault },
		"lifetimes": func(s *ProjectScope) { s.Lifetimes.Source = IntegrationSourceHostDefault },
		"cooldowns": func(s *ProjectScope) { s.Cooldowns.Source = IntegrationSourceHostDefault },
	} {
		t.Run(section, func(t *testing.T) {
			scope := &ProjectScope{ProjectID: "acme"}
			optIn(scope)
			policy := resolveAuthPolicy(cfg, scope)
			for _, v := range config.PolicyValues() {
				want := v.Default
				if strings.HasPrefix(v.Path, section+".") {
					want = v.HostValue(cfg)
				}
				assert.Equal(t, want, policy.value(v.Path), v.Path)
			}
		})
	}
}

// A project's own value beats the host's default, and one project's value
// never reaches another.
func TestAuthPolicy_AProjectsOwnValueBeatsTheHostDefaultAndStaysItsOwn(t *testing.T) {
	cfg := withHostBounds(t, policyHost(), "")
	own := &ProjectScope{ProjectID: "own", Sessions: ProjectSessionsConfig{Source: IntegrationSourceHostDefault, RefreshTokenSeconds: 86400}}
	other := &ProjectScope{ProjectID: "other", Sessions: ProjectSessionsConfig{Source: IntegrationSourceHostDefault}}

	assert.Equal(t, 24*time.Hour, resolveAuthPolicy(cfg, own).RefreshExpiry())
	assert.Equal(t, 2*time.Hour, resolveAuthPolicy(cfg, other).RefreshExpiry(), "the host's own value for the project that chose none of its own")
	assert.Equal(t, time.Duration(config.DefaultRefreshExpirySeconds)*time.Second,
		resolveAuthPolicy(cfg, &ProjectScope{ProjectID: "third"}).RefreshExpiry())
}

// A value stored before the host tightened its bounds is held to them when
// it is read, so tightening takes effect for projects that already chose.
func TestAuthPolicy_HostBoundsClampWhatAProjectStoredEarlier(t *testing.T) {
	cfg := withHostBounds(t, policyHost(), `{"sessions.refresh_token_seconds":{"max":43200},"login.lockout_seconds":{"min":600}}`)
	scope := &ProjectScope{
		ProjectID: "acme",
		Sessions:  ProjectSessionsConfig{RefreshTokenSeconds: 86400},
		LoginDefaults: ProjectLoginConfig{
			LockoutSeconds: 120,
		},
	}
	policy := resolveAuthPolicy(cfg, scope)
	assert.Equal(t, 12*time.Hour, policy.RefreshExpiry())
	assert.Equal(t, 10*time.Minute, policy.LoginLockout())

	// Below the compiled floor, which no config the server wrote could hold:
	// it is raised rather than used.
	scope.LoginDefaults.LockoutSeconds = 1
	assert.Equal(t, 10*time.Minute, resolveAuthPolicy(cfg, scope).LoginLockout())
}

// ── Writes are held to the bounds ────────────────────────────────────────

// Every number a project sets is refused one step outside the compiled
// bounds and accepted at each end of them.
func TestProjectConfig_EveryPolicyNumberIsHeldToItsCompiledBounds(t *testing.T) {
	for _, v := range config.PolicyValues() {
		if v.Kind == config.PolicySwitch {
			continue
		}
		t.Run(v.Path, func(t *testing.T) {
			for _, ok := range []int64{v.Floor, v.Ceiling} {
				_, err := ParseProjectConfig(policyConfigJSON(v.Path, strconv.FormatInt(ok, 10)))
				require.NoError(t, err, "%d is inside the bounds", ok)
			}
			for _, refused := range []int64{v.Floor - 1, v.Ceiling + 1} {
				_, err := ParseProjectConfig(policyConfigJSON(v.Path, strconv.FormatInt(refused, 10)))
				require.ErrorIs(t, err, ErrInvalidArgument, "%d is outside the bounds", refused)
				assert.Contains(t, err.Error(), v.Path)
			}
		})
	}
}

func TestProjectConfig_PolicySwitchesTakeOnOrOffOnly(t *testing.T) {
	for _, v := range config.PolicyValues() {
		if v.Kind != config.PolicySwitch {
			continue
		}
		for _, ok := range []string{`"on"`, `"off"`, `""`} {
			_, err := ParseProjectConfig(policyConfigJSON(v.Path, ok))
			require.NoError(t, err, "%s %s", v.Path, ok)
		}
		for _, refused := range []string{`"yes"`, `"ON"`, `true`} {
			_, err := ParseProjectConfig(policyConfigJSON(v.Path, refused))
			require.Error(t, err, "%s %s", v.Path, refused)
		}
	}
}

func TestProjectConfig_ASourceIsOneOfTheThree(t *testing.T) {
	for _, section := range []string{"login", "sessions", "lifetimes", "cooldowns"} {
		for _, ok := range []string{IntegrationSourceNone, IntegrationSourceProject, IntegrationSourceHostDefault, ""} {
			_, err := ParseProjectConfig(policyConfigJSON(section+".source", fmt.Sprintf("%q", ok)))
			require.NoError(t, err, "%s %q", section, ok)
		}
		_, err := ParseProjectConfig(policyConfigJSON(section+".source", `"shared"`))
		require.ErrorIs(t, err, ErrInvalidArgument, section)
	}
}

// The host's bounds refuse a write outside them, at the least and at the most
// each of the values the operator limits. The server's own value for a bounded
// setting must sit inside its bounds for boot to accept them, so a case that
// bounds one sets it.
func TestValidateProjectConfig_HostBoundsRefuseAWriteOutsideThem(t *testing.T) {
	for name, tc := range map[string]struct {
		bounds   string
		path     string
		accepted []string
		refused  []string
		host     func(*config.Config)
	}{
		"minimum password length": {
			`{"login.password_min_length":{"min":12}}`, config.PolicyPasswordMinLength,
			[]string{"12", "72"},
			[]string{"11", "8"},
			func(c *config.Config) { c.PasswordMinLength = 12 },
		},
		"maximum session lifetime": {
			`{"sessions.refresh_token_seconds":{"max":86400}}`, config.PolicyRefreshTokenSeconds,
			[]string{"3600", "86400"},
			[]string{"86401", "31536000"},
			func(c *config.Config) { c.RefreshExpirySeconds = 86400 },
		},
		"minimum lockout": {
			`{"login.lockout_seconds":{"min":600}}`, config.PolicyLockoutSeconds,
			[]string{"600", "604800"},
			[]string{"599", "60"},
			nil,
		},
		"maximum lockout": {
			`{"login.lockout_seconds":{"max":3600}}`, config.PolicyLockoutSeconds,
			[]string{"60", "3600"},
			[]string{"3601", "604800"},
			nil,
		},
		"lockout between both": {
			`{"login.lockout_seconds":{"min":600,"max":3600}}`, config.PolicyLockoutSeconds,
			[]string{"600", "3600"},
			[]string{"599", "3601"},
			nil,
		},
		"failed attempts": {
			`{"login.lockout_max_failed_attempts":{"max":10}}`, config.PolicyLockoutMaxFailedAttempts,
			[]string{"3", "10"},
			[]string{"11", "20"},
			nil,
		},
		"cooldown": {
			`{"cooldowns.email_send_seconds":{"min":30}}`, config.PolicyEmailSendCooldownSeconds,
			[]string{"30", "3600"},
			[]string{"29", "5"},
			nil,
		},
		"force a switch on": {
			`{"login.require_verified_email":{"min":1}}`, config.PolicyRequireVerifiedEmail,
			[]string{`"on"`},
			[]string{`"off"`},
			func(c *config.Config) { c.AuthRequireVerifiedEmail = true },
		},
		"force a switch off": {
			`{"login.passwordless_signup":{"max":0}}`, config.PolicyPasswordlessSignup,
			[]string{`"off"`},
			[]string{`"on"`},
			nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := &config.Config{}
			if tc.host != nil {
				tc.host(cfg)
			}
			host := withHostBounds(t, cfg, tc.bounds)
			for _, ok := range tc.accepted {
				require.NoError(t, validateProjectConfigJSON(host, policyConfigJSON(tc.path, ok)), ok)
			}
			for _, refused := range tc.refused {
				err := validateProjectConfigJSON(host, policyConfigJSON(tc.path, refused))
				require.ErrorIs(t, err, ErrInvalidArgument, refused)
				assert.Contains(t, err.Error(), "the server lets a project choose", "the refusal says whose limit it is")
			}
		})
	}
}

// Without bounds the host leaves a project the whole compiled range.
func TestValidateProjectConfig_NoHostBoundsLeavesTheCompiledRange(t *testing.T) {
	host := withHostBounds(t, &config.Config{}, "")
	require.NoError(t, validateProjectConfigJSON(host, policyConfigJSON(config.PolicyPasswordMinLength, "8")))
	require.NoError(t, validateProjectConfigJSON(host, policyConfigJSON(config.PolicyLockoutSeconds, "60")))
}

// Where the server revokes by expiry alone an access token may not outlive
// the revocation cache; where it keeps sessions it may.
func TestValidateProjectConfig_AccessTokenCapFollowsTheRevocationMode(t *testing.T) {
	ttl := withHostBounds(t, &config.Config{RevocationMode: config.RevocationModeTTL}, "")
	require.NoError(t, validateProjectConfigJSON(ttl, policyConfigJSON(config.PolicyAccessTokenSeconds, "900")))
	require.ErrorIs(t, validateProjectConfigJSON(ttl, policyConfigJSON(config.PolicyAccessTokenSeconds, "901")), ErrInvalidArgument)

	session := withHostBounds(t, &config.Config{RevocationMode: config.RevocationModeSession}, "")
	require.NoError(t, validateProjectConfigJSON(session, policyConfigJSON(config.PolicyAccessTokenSeconds, "901")))
}

// ── Every value is wired ─────────────────────────────────────────────────

// Each value the host can bound is a setting a project can set: read from its
// config, resolved by the policy, and listed in the settings catalog.
func TestPolicyValues_AreSettingsTheCatalogAndTheResolverKnow(t *testing.T) {
	built, err := projectSettingsCatalog()
	require.NoError(t, err)
	catalog := map[string]bool{}
	for _, entry := range built.Settings {
		catalog[entry.Path] = true
	}
	for _, v := range config.PolicyValues() {
		assert.True(t, catalog[v.Path], "%s is not in the settings catalog", v.Path)
		_, _, err := (ProjectConfig{}).policySections().value(v.Path)
		assert.NoError(t, err, "%s is not read from a project's config", v.Path)
		assert.NotPanics(t, func() { resolveAuthPolicy(&config.Config{}, nil).value(v.Path) }, v.Path)
	}
}

// ── Behaviour: each project's own policy governs its sign-ins ───────────

func TestPolicy_PasswordSignupSwitchIsEachProjectsOwn(t *testing.T) {
	svc, _, _ := newAuthSvcWithMailer(t)
	svc.cfg = policyHost() // the server runs with password sign-up off

	off := policyProject("off", func(s *ProjectScope) {
		s.LoginDefaults = ProjectLoginConfig{PasswordSignup: PolicySwitchOff, RequireVerifiedEmail: PolicySwitchOff}
	})
	_, err := svc.PasswordSignup(off, "one@example.com", strongPW, "", "", nil, "", EmailLinkParams{})
	require.ErrorIs(t, err, ErrSignupDisabled, "the project that switched it off")

	ordinary := policyProject("ordinary", func(s *ProjectScope) {
		s.LoginDefaults = ProjectLoginConfig{RequireVerifiedEmail: PolicySwitchOff}
	})
	res, err := svc.PasswordSignup(ordinary, "two@example.com", strongPW, "", "", nil, "", EmailLinkParams{})
	require.NoError(t, err, "the server's own switch does not reach a project that has not opted in")
	assert.NotEmpty(t, res.AccessToken)

	optedIn := policyProject("opted-in", func(s *ProjectScope) {
		s.LoginDefaults = ProjectLoginConfig{Source: IntegrationSourceHostDefault, RequireVerifiedEmail: PolicySwitchOff}
	})
	_, err = svc.PasswordSignup(optedIn, "three@example.com", strongPW, "", "", nil, "", EmailLinkParams{})
	require.ErrorIs(t, err, ErrSignupDisabled, "a project on the host default follows the server")
}

func TestPolicy_RequireVerifiedEmailIsEachProjectsOwn(t *testing.T) {
	svc, _, _ := newAuthSvcWithMailer(t)
	svc.cfg = policyHost() // the server does not require it

	for name, tc := range map[string]struct {
		login   ProjectLoginConfig
		session bool
	}{
		"a project that has not opted in requires it":    {ProjectLoginConfig{}, false},
		"a project that turned it off gets a session":    {ProjectLoginConfig{RequireVerifiedEmail: PolicySwitchOff}, true},
		"a project that turned it on holds the address":  {ProjectLoginConfig{RequireVerifiedEmail: PolicySwitchOn}, false},
		"a project on the host default follows the host": {ProjectLoginConfig{Source: IntegrationSourceHostDefault, PasswordSignup: PolicySwitchOn}, true},
		"its own switch beats the host default it chose": {ProjectLoginConfig{Source: IntegrationSourceHostDefault, PasswordSignup: PolicySwitchOn, RequireVerifiedEmail: PolicySwitchOn}, false},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := policyProject("acme", func(s *ProjectScope) { s.LoginDefaults = tc.login })
			email := fmt.Sprintf("v%d@example.com", len(name))
			res, err := svc.PasswordSignup(ctx, email, strongPW, "", "", nil, "", EmailLinkParams{})
			require.NoError(t, err)
			assert.Equal(t, tc.session, res.AccessToken != "")
		})
	}
}

func TestPolicy_MinimumPasswordLengthIsEachProjectsOwn(t *testing.T) {
	svc, _, _ := newAuthSvcWithMailer(t)
	const tenChars = "Aa1!aaaaaa"

	strict := policyProject("strict", func(s *ProjectScope) {
		s.LoginDefaults = ProjectLoginConfig{PasswordMinLength: 16, RequireVerifiedEmail: PolicySwitchOff}
	})
	_, err := svc.PasswordSignup(strict, "strict@example.com", tenChars, "", "", nil, "", EmailLinkParams{})
	require.ErrorIs(t, err, ErrWeakPassword)

	ordinary := policyProject("ordinary", func(s *ProjectScope) {
		s.LoginDefaults = ProjectLoginConfig{RequireVerifiedEmail: PolicySwitchOff}
	})
	_, err = svc.PasswordSignup(ordinary, "ordinary@example.com", tenChars, "", "", nil, "", EmailLinkParams{})
	require.NoError(t, err, "another project's longer minimum does not reach this one")

	// The reset path holds a new password to the same minimum, before it
	// looks the token up.
	err = svc.ConfirmPasswordReset(strict, "unused-token", tenChars)
	require.ErrorIs(t, err, ErrWeakPassword)
}

func TestPolicy_LockoutIsEachProjectsOwn(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestAuthService(t, repo)
	svc.cfg = policyHost() // 10 attempts for a host default
	seedVerified(repo, "strict@example.com", hashPW(t, strongPW))
	seedVerified(repo, "ordinary@example.com", hashPW(t, strongPW))

	strict := policyProject("strict", func(s *ProjectScope) {
		s.LoginDefaults = ProjectLoginConfig{LockoutMaxFailedAttempts: 3}
	})
	ordinary := policyProject("ordinary", nil)

	for range 3 {
		_, err := svc.PasswordLogin(strict, "strict@example.com", "Wrong-PW!9", "", "")
		require.ErrorIs(t, err, ErrUnauthenticated)
	}
	_, err := svc.PasswordLogin(strict, "strict@example.com", strongPW, "", "")
	require.ErrorIs(t, err, ErrUnauthenticated, "locked after the project's own three failures")
	assert.Equal(t, []string{"strict@example.com"}, lockedUsers(repo))

	for range 3 {
		_, err := svc.PasswordLogin(ordinary, "ordinary@example.com", "Wrong-PW!9", "", "")
		require.ErrorIs(t, err, ErrUnauthenticated)
	}
	res, err := svc.PasswordLogin(ordinary, "ordinary@example.com", strongPW, "", "")
	require.NoError(t, err, "three failures lock nothing in a project whose limit is the default five")
	assert.NotEmpty(t, res.AccessToken)
}

func TestPolicy_SessionLengthIsEachProjectsOwn(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestAuthService(t, repo)
	svc.cfg = policyHost() // 600-second access tokens for a host default
	seedVerified(repo, "a@example.com", hashPW(t, strongPW))

	short := policyProject("short", func(s *ProjectScope) { s.Sessions = ProjectSessionsConfig{AccessTokenSeconds: 120} })
	ordinary := policyProject("ordinary", nil)
	optedIn := policyProject("opted-in", func(s *ProjectScope) { s.Sessions = ProjectSessionsConfig{Source: IntegrationSourceHostDefault} })

	for name, tc := range map[string]struct {
		ctx  context.Context
		want int32
	}{
		"its own":                      {short, 120},
		"the default, not the host's":  {ordinary, config.DefaultJWTExpirySeconds},
		"the host's where it opted in": {optedIn, 600},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := svc.PasswordLogin(tc.ctx, "a@example.com", strongPW, "", "")
			require.NoError(t, err)
			assert.Equal(t, tc.want, res.ExpiresIn)
		})
	}
}

// The wait between emails to one address belongs to one project: each project
// waits as long as its own cooldown says, and one project's message does not
// hold back another's.
func TestPolicy_EmailCooldownIsEachProjectsOwnAndKeyedByProject(t *testing.T) {
	svc, repo, rec := newAuthSvcWithMailer(t)
	svc.cfg.EmailSendCooldownSeconds = 30
	now := time.Now()
	svc.nowFunc = func() time.Time { return now }
	svc.emailThrottle = newKeyCooldown(0)
	seedUser(repo, "alice@example.com", hashPW(t, strongPW), "active")
	login := func(s *ProjectScope) { s.LoginDefaults = ProjectLoginConfig{PasswordReset: PolicySwitchOn} }

	quick := policyProject("quick", func(s *ProjectScope) {
		login(s)
		s.Cooldowns = ProjectCooldownsConfig{EmailSendSeconds: 5}
	})
	slow := policyProject("slow", login)

	reset := func(ctx context.Context) {
		t.Helper()
		require.NoError(t, svc.RequestPasswordReset(ctx, "alice@example.com", EmailLinkParams{}))
	}
	reset(quick)
	require.Len(t, rec.Sent(), 1)

	now = now.Add(6 * time.Second)
	reset(slow)
	require.Len(t, rec.Sent(), 2, "the other project's own wait has not begun, whatever the quick project sent a moment ago")

	now = now.Add(6 * time.Second)
	reset(quick)
	require.Len(t, rec.Sent(), 3, "the quick project's five seconds have passed, and the slow project's message does not hold it back")
	reset(slow)
	require.Len(t, rec.Sent(), 3, "the slow project's sixty have not")
}

// Projects share nothing, so whoever can make one project mail an address
// cannot use that to keep another project's mail from it. A caller that has a
// project send to an address every few seconds, the shortest wait a project may
// choose, holds back that project's own mail and nobody else's. A server that
// runs without a wait runs without any.
func TestPolicy_OneProjectsSendsNeverHoldBackAnothers(t *testing.T) {
	const shortest = 5
	for name, hostCooldown := range map[string]int{"the server waits": 30, "the server has none": 0} {
		t.Run(name, func(t *testing.T) {
			svc, repo, rec := newAuthSvcWithMailer(t)
			svc.cfg.EmailSendCooldownSeconds = hostCooldown
			now := time.Now()
			svc.nowFunc = func() time.Time { return now }
			svc.emailThrottle = newKeyCooldown(0)
			seedUser(repo, "victim@example.com", hashPW(t, strongPW), "active")

			attacker := policyProject("attacker", func(s *ProjectScope) {
				s.LoginDefaults = ProjectLoginConfig{PasswordReset: PolicySwitchOn}
				s.Cooldowns = ProjectCooldownsConfig{EmailSendSeconds: shortest}
			})
			bystander := policyProject("bystander", func(s *ProjectScope) { s.LoginDefaults = ProjectLoginConfig{PasswordReset: PolicySwitchOn} })
			sentTo := func() int { return len(rec.Sent()) }

			for range 6 {
				require.NoError(t, svc.RequestPasswordReset(attacker, "victim@example.com", EmailLinkParams{}))
				now = now.Add(shortest * time.Second)
			}
			before := sentTo()
			now = now.Add(-time.Second)
			require.NoError(t, svc.RequestPasswordReset(bystander, "victim@example.com", EmailLinkParams{}))
			assert.Equal(t, before+1, sentTo(), "the bystander's mail goes out a moment after the attacker's, however often the attacker sends")
		})
	}
}

// ── The host's say over who may choose its defaults ─────────────────────

func TestHostDefault_PolicySectionsAreTheOperatorsUnlessTheHostLetsOwners(t *testing.T) {
	sections := map[string]func(string) ProjectConfig{
		"login.source":     func(s string) ProjectConfig { return ProjectConfig{Login: ProjectLoginConfig{Source: s}} },
		"sessions.source":  func(s string) ProjectConfig { return ProjectConfig{Sessions: ProjectSessionsConfig{Source: s}} },
		"lifetimes.source": func(s string) ProjectConfig { return ProjectConfig{Lifetimes: ProjectLifetimesConfig{Source: s}} },
		"cooldowns.source": func(s string) ProjectConfig { return ProjectConfig{Cooldowns: ProjectCooldownsConfig{Source: s}} },
	}
	allowed := &config.Config{ProjectPolicyOwnersMayChooseHostDefault: true}
	denied := &config.Config{}
	for path, with := range sections {
		t.Run(path, func(t *testing.T) {
			none, hostDefault := with(IntegrationSourceNone), with(IntegrationSourceHostDefault)
			require.ErrorIs(t, refuseUnpermittedHostDefaults(&MemberProject{ID: "acme"}, none, hostDefault, denied), ErrPermissionDenied)
			require.ErrorIs(t, refuseUnpermittedHostDefaults(&MemberProject{ID: "acme"}, none, hostDefault, nil), ErrPermissionDenied)
			require.ErrorContains(t, refuseUnpermittedHostDefaults(&MemberProject{ID: "acme"}, none, hostDefault, denied), "GATEWAY_PROJECT_POLICY_OWNERS_MAY_CHOOSE_HOST_DEFAULT")
			require.NoError(t, refuseUnpermittedHostDefaults(&MemberProject{ID: "acme"}, none, hostDefault, allowed))
			require.NoError(t, refuseUnpermittedHostDefaults(&MemberProject{ID: "acme"}, hostDefault, hostDefault, denied), "a project already on it keeps it through other edits")
			require.NoError(t, refuseUnpermittedHostDefaults(&MemberProject{ID: "acme"}, hostDefault, with(IntegrationSourceProject), denied))
		})
	}
}

// ── The upgrade ──────────────────────────────────────────────────────────

func TestHostConfiguresPolicy_OnlyWhereTheServerDiffersFromTheDefaults(t *testing.T) {
	stock := config.Load()
	for _, section := range []string{"login", "sessions", "lifetimes", "cooldowns"} {
		assert.False(t, HostConfiguresPolicy(stock, section), "a server on its defaults configures nothing in %s", section)
	}

	for section, change := range map[string]func(*config.Config){
		"login":     func(c *config.Config) { c.AuthRequireVerifiedEmail = false },
		"sessions":  func(c *config.Config) { c.RefreshExpirySeconds = 7200 },
		"lifetimes": func(c *config.Config) { c.PasswordlessCodeTTLSeconds = 120 },
		"cooldowns": func(c *config.Config) { c.EmailSendCooldownSeconds = 0 },
	} {
		cfg := config.Load()
		change(cfg)
		for _, other := range []string{"login", "sessions", "lifetimes", "cooldowns"} {
			assert.Equal(t, other == section, HostConfiguresPolicy(cfg, other), "%s changed, asking about %s", section, other)
		}
	}
}

func TestAdoptHostDefaults_RecordsThePolicySectionsTheHostConfiguresOnly(t *testing.T) {
	host := HostDefaults{Sessions: true, Cooldowns: true}

	next, adopted, err := adoptHostDefaults(`{"access":{"mode":"open"}}`, host, policyIntegrationSources())
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"sessions.source", "cooldowns.source"}, adopted)
	assert.JSONEq(t, `{"access":{"mode":"open"},"sessions":{"source":"host_default"},"cooldowns":{"source":"host_default"}}`, next)

	_, adopted, err = adoptHostDefaults(`{}`, HostDefaults{}, policyIntegrationSources())
	require.NoError(t, err)
	assert.Empty(t, adopted, "a host with nothing configured grants nothing")

	next, adopted, err = adoptHostDefaults(`{"sessions":{"source":"none","refresh_token_seconds":86400}}`, host, policyIntegrationSources())
	require.NoError(t, err)
	assert.Equal(t, []string{"cooldowns.source"}, adopted, "a project that chose a source keeps it")
	assert.Contains(t, next, `"refresh_token_seconds":86400`)
}

// Upgrade steps run once per name, so each policy section's adoption has a name
// of its own: a database that already ran the integrations' adoption still
// adopts the policy sections, and each step is recorded separately.
func TestHostDefaultAdoption_PolicyStepRunsOnADatabaseThatRanTheIntegrationsStep(t *testing.T) {
	loginStep := policyAdoptionStep("login")
	require.NotEqual(t, adoptionStepName, loginStep)
	f := newSecretsFixture(t)
	ctx := context.Background()
	f.projects.configs[f.projectID] = `{}`
	f.projects.listed = []*ProjectSummary{{ID: f.projectID}}
	steps := &fakeUpgradeSteps{done: map[string]int64{adoptionStepName: 1}}
	adoption := NewHostDefaultAdoption(f.projects, steps, HostDefaults{LoginPolicy: true}, audit.NewLogger(f.audit, "test-project", zap.NewNop()), zap.NewNop())

	adopted, err := adoption.Run(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, adopted.Adopted)
	assert.Contains(t, f.projects.configs[f.projectID], `"login":{"source":"host_default"}`)
	assert.Contains(t, steps.done, loginStep)
	assert.Contains(t, steps.done, loginStep+adoptionCutoffSuffix, "each step keeps its own start time")

	again, err := adoption.Run(ctx)
	require.NoError(t, err)
	assert.Zero(t, again.Adopted, "each step runs once")
}

func TestHostDefaultAdoption_PolicyIsRecordedOncePerProjectAndAudited(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	other, err := f.svc.AdminCreateProject(ctx, f.creds, "Other", "scope-other")
	require.NoError(t, err)
	f.projects.configs[f.projectID] = `{"access":{"mode":"open"}}`
	f.projects.configs[other] = `{"sessions":{"source":"none"}}`
	f.projects.listed = []*ProjectSummary{{ID: f.projectID}, {ID: other}}
	slices.SortFunc(f.projects.listed, func(a, b *ProjectSummary) int { return strings.Compare(a.ID, b.ID) })

	steps := &fakeUpgradeSteps{done: map[string]int64{}}
	auditLog := audit.NewLogger(f.audit, "test-project", zap.NewNop())
	adoption := NewHostDefaultAdoption(f.projects, steps, HostDefaults{Sessions: true}, auditLog, zap.NewNop())

	adopted, err := adoption.Run(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, adopted.Adopted, "the project that chose none stays on it")
	assert.Contains(t, f.projects.configs[f.projectID], `"sessions":{"source":"host_default"}`)
	assert.JSONEq(t, `{"sessions":{"source":"none"}}`, f.projects.configs[other])
	require.Equal(t, []string{string(audit.EventProjectConfigUpdated)}, f.audit.events, "one event per project changed")
	assert.Contains(t, f.audit.details[0], "sessions.source")

	// A project made after the upgrade starts at none, and a later boot
	// leaves it so.
	late, err := f.svc.AdminCreateProject(ctx, f.creds, "Late", "scope-late")
	require.NoError(t, err)
	f.projects.configs[late] = `{}`
	f.projects.listed = append(f.projects.listed, &ProjectSummary{ID: late})
	again, err := adoption.Run(ctx)
	require.NoError(t, err)
	assert.Zero(t, again.Adopted)
	assert.JSONEq(t, `{}`, f.projects.configs[late])
}
