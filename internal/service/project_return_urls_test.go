package service

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
)

// withReturnURLs is ctx with its project scope (a copy, or a new one for
// project-a) listing entries as the project's own return URLs.
func withReturnURLs(ctx context.Context, t *testing.T, entries ...string) context.Context {
	t.Helper()
	scope := ProjectScope{ProjectID: "project-a"}
	if existing := ProjectScopeFromContext(ctx); existing != nil {
		scope = *existing
	}
	resolved, err := ProjectReturnURLsConfig{Source: IntegrationSourceProject, Allowed: entries}.Resolve()
	require.NoError(t, err)
	scope.ReturnURLs = resolved
	return WithProjectScope(ctx, &scope)
}

// projectReturnURLsScope is a scope for projectID whose return_urls section
// is configJSON's.
func projectReturnURLsScope(t *testing.T, projectID, configJSON string) context.Context {
	t.Helper()
	cfg, err := ParseProjectConfig(configJSON)
	require.NoError(t, err)
	resolved, err := cfg.ReturnURLs.Resolve()
	require.NoError(t, err)
	return WithProjectScope(context.Background(), &ProjectScope{ProjectID: projectID, ReturnURLs: resolved})
}

const (
	testHostReturnURL    = "https://host-app.example.test/"
	testProjectAReturn   = "https://a.example.test/done"
	testProjectBReturn   = "https://b.example.test/done"
	testDefaultProjectID = "default"
	testStaffProjectID   = "staff"
)

func newReturnURLsService(t *testing.T) *AuthService {
	t.Helper()
	cfg := &config.Config{DefaultProjectID: testDefaultProjectID, StaffProjectID: testStaffProjectID}
	return (&AuthService{cfg: cfg, logger: zap.NewNop()}).
		WithHostReturnAllowlist(mustReturnAllowlist(t, testHostReturnURL))
}

// Each project's flows check the list its source chooses: a URL another
// project allows, or the host's list, is refused unless the project takes
// the host default.
func TestReturnAllowlist_PerProject(t *testing.T) {
	t.Parallel()
	s := newReturnURLsService(t)
	for _, tc := range []struct {
		name             string
		ctx              context.Context
		allowed, refused []string
	}{
		{
			name:    "own list",
			ctx:     projectReturnURLsScope(t, "a", `{"return_urls":{"source":"project","allowed":["https://a.example.test/"]}}`),
			allowed: []string{testProjectAReturn},
			refused: []string{testProjectBReturn, testHostReturnURL},
		},
		{
			name:    "another project's list",
			ctx:     projectReturnURLsScope(t, "b", `{"return_urls":{"source":"project","allowed":["https://b.example.test/"]}}`),
			allowed: []string{testProjectBReturn},
			refused: []string{testProjectAReturn, testHostReturnURL},
		},
		{
			name:    "no section",
			ctx:     projectReturnURLsScope(t, "c", `{}`),
			refused: []string{testProjectAReturn, testHostReturnURL},
		},
		{
			name:    "a list with no source",
			ctx:     projectReturnURLsScope(t, "c", `{"return_urls":{"allowed":["https://a.example.test/"]}}`),
			refused: []string{testProjectAReturn, testHostReturnURL},
		},
		{
			name:    "host default",
			ctx:     projectReturnURLsScope(t, "d", `{"return_urls":{"source":"host_default","allowed":["https://a.example.test/"]}}`),
			allowed: []string{testHostReturnURL},
			refused: []string{testProjectAReturn},
		},
		{
			name:    "none",
			ctx:     projectReturnURLsScope(t, "e", `{"return_urls":{"source":"none","allowed":["https://a.example.test/"]}}`),
			refused: []string{testProjectAReturn, testHostReturnURL},
		},
		{
			name:    "the default project with no section takes the host's list",
			ctx:     projectReturnURLsScope(t, testDefaultProjectID, `{}`),
			allowed: []string{testHostReturnURL},
			refused: []string{testProjectAReturn},
		},
		{
			name:    "another of the host's own projects with no section takes the host's list",
			ctx:     projectReturnURLsScope(t, testStaffProjectID, `{}`),
			allowed: []string{testHostReturnURL},
			refused: []string{testProjectAReturn},
		},
		{
			name:    "another of the host's own projects keeps a source it chose",
			ctx:     projectReturnURLsScope(t, testStaffProjectID, `{"return_urls":{"source":"none"}}`),
			refused: []string{testHostReturnURL, testProjectAReturn},
		},
		{
			name:    "the default project with a list but no source takes the host's list",
			ctx:     projectReturnURLsScope(t, testDefaultProjectID, `{"return_urls":{"allowed":["https://a.example.test/"]}}`),
			allowed: []string{testHostReturnURL},
			refused: []string{testProjectAReturn},
		},
		{
			name:    "the default project's own list",
			ctx:     projectReturnURLsScope(t, testDefaultProjectID, `{"return_urls":{"source":"project","allowed":["https://a.example.test/"]}}`),
			allowed: []string{testProjectAReturn},
			refused: []string{testHostReturnURL},
		},
		{
			name:    "the default project that chose none",
			ctx:     projectReturnURLsScope(t, testDefaultProjectID, `{"return_urls":{"source":"none"}}`),
			refused: []string{testProjectAReturn, testHostReturnURL},
		},
		{
			name:    "a scope with no project id is the default project",
			ctx:     WithProjectScope(context.Background(), &ProjectScope{}),
			allowed: []string{testHostReturnURL},
			refused: []string{testProjectAReturn},
		},
		{
			name:    "no scope is the default project",
			ctx:     context.Background(),
			allowed: []string{testHostReturnURL},
			refused: []string{testProjectAReturn},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			allow, err := s.ReturnAllowlist(tc.ctx)
			require.NoError(t, err)
			for _, u := range tc.allowed {
				require.True(t, allow.Allows(u), "%s must be allowed", u)
			}
			for _, u := range tc.refused {
				require.False(t, allow.Allows(u), "%s must be refused", u)
			}
		})
	}
}

// storedReturnURLs is the default project as the control plane stores it,
// with configJSON's return_urls section.
func storedReturnURLs(t *testing.T, configJSON string) *fakeActiveProjects {
	t.Helper()
	cfg, err := ParseProjectConfig(configJSON)
	require.NoError(t, err)
	resolved, err := cfg.ReturnURLs.Resolve()
	require.NoError(t, err)
	return &fakeActiveProjects{active: map[string]*AdminProject{
		testDefaultProjectID: {ID: testDefaultProjectID, ReturnURLs: resolved},
	}}
}

// A request pinned to the default project, because its host resolved no
// project, carries none of the project's stored config; the allowlist is the
// one that config chose all the same, so a stored none is not undone by the
// pin.
func TestReturnAllowlist_PinnedDefaultProjectReadsItsStoredSource(t *testing.T) {
	t.Parallel()
	pinned := WithProjectScope(context.Background(), &ProjectScope{ProjectID: testDefaultProjectID})
	unscoped := context.Background()
	for _, tc := range []struct {
		name             string
		stored           string
		allowed, refused []string
	}{
		{
			name:    "stored none",
			stored:  `{"return_urls":{"source":"none"}}`,
			refused: []string{testHostReturnURL, testProjectAReturn},
		},
		{
			name:    "stored own list",
			stored:  `{"return_urls":{"source":"project","allowed":["https://a.example.test/"]}}`,
			allowed: []string{testProjectAReturn},
			refused: []string{testHostReturnURL},
		},
		{
			name:    "nothing stored",
			stored:  `{}`,
			allowed: []string{testHostReturnURL},
			refused: []string{testProjectAReturn},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newReturnURLsService(t).WithActiveProjects(storedReturnURLs(t, tc.stored))
			pinnedAllow, err := s.ReturnAllowlist(pinned)
			require.NoError(t, err)
			unscopedAllow, err := s.ReturnAllowlist(unscoped)
			require.NoError(t, err)
			for _, allow := range []ReturnAllowlist{pinnedAllow, unscopedAllow} {
				for _, u := range tc.allowed {
					require.True(t, allow.Allows(u), "%s must be allowed", u)
				}
				for _, u := range tc.refused {
					require.False(t, allow.Allows(u), "%s must be refused", u)
				}
			}
		})
	}
}

// A project's return URLs that cannot be read refuse every return_to rather
// than fall back to the host's list.
func TestReturnAllowlist_StoredConfigUnavailable(t *testing.T) {
	t.Parallel()
	s := newReturnURLsService(t).WithActiveProjects(failingActiveProjects{})
	pinned := WithProjectScope(context.Background(), &ProjectScope{ProjectID: testDefaultProjectID})
	_, err := s.ReturnAllowlist(pinned)
	require.ErrorIs(t, err, ErrUnavailable)
	require.ErrorIs(t, s.RequestMagicLink(pinned, "someone@example.test", testHostReturnURL), ErrUnavailable)
	_, err = s.checkEmailLinkParams(pinned, EmailLinkParams{ReturnTo: testHostReturnURL})
	require.ErrorIs(t, err, ErrUnavailable)
	require.False(t, s.HostedUIOptions(pinned, "https://auth.example.test").ReturnAllowlist.Enabled(),
		"the hosted page offers no return it cannot check")
}

// A host with no list gives the projects that chose its default none.
func TestReturnAllowlist_HostDefaultWithoutAHostList(t *testing.T) {
	t.Parallel()
	s := &AuthService{cfg: &config.Config{DefaultProjectID: testDefaultProjectID}}
	ctx := projectReturnURLsScope(t, "a", `{"return_urls":{"source":"host_default"}}`)
	allow, err := s.ReturnAllowlist(ctx)
	require.NoError(t, err)
	require.False(t, allow.Enabled())
}

// A URL only project A allows is refused in project B's magic link and
// emailed-link flows, before any account work.
func TestReturnAllowlist_CrossProjectRefusal(t *testing.T) {
	t.Parallel()
	s := newReturnURLsService(t)
	a := projectReturnURLsScope(t, "a", `{"return_urls":{"source":"project","allowed":["https://a.example.test/"]}}`)
	b := projectReturnURLsScope(t, "b", `{"return_urls":{"source":"project","allowed":["https://b.example.test/"]}}`)

	if _, err := s.checkEmailLinkParams(a, EmailLinkParams{ReturnTo: testProjectAReturn}); err != nil {
		t.Fatalf("project A's own return_to refused: %v", err)
	}
	if _, err := s.checkEmailLinkParams(b, EmailLinkParams{ReturnTo: testProjectAReturn}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("project A's return_to in project B's emailed link: err = %v, want ErrInvalidArgument", err)
	}
	if err := s.RequestMagicLink(b, "someone@example.test", testProjectAReturn); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("project A's return_to in project B's magic link: err = %v, want ErrInvalidArgument", err)
	}
}

// The open-redirect shapes are refused against a project's own list as they
// are against the host's.
func TestReturnAllowlist_ProjectListRefusesRedirectTricks(t *testing.T) {
	t.Parallel()
	s := newReturnURLsService(t)
	ctx := projectReturnURLsScope(t, "a",
		`{"return_urls":{"source":"project","allowed":["https://a.example.test/app","https://*.previews.example.test"]}}`)
	allow, err := s.ReturnAllowlist(ctx)
	require.NoError(t, err)
	for _, ok := range []string{
		"https://a.example.test/app",
		"https://a.example.test/app/done?x=1",
		"https://pr-1.previews.example.test/x",
	} {
		require.True(t, allow.Allows(ok), "%s must be allowed", ok)
	}
	for _, bad := range []string{
		"//a.example.test/app",
		"https://evil.example.test@a.example.test/app",
		"https://a.example.test@evil.example.test/app",
		`https://a.example.test/app\..\admin`,
		"https://a.example.test:8443/app",
		"http://a.example.test/app",
		"https://a.example.test/app/../admin",
		"https://a.example.test/application",
		"https://a.b.previews.example.test/x",
		"https://previews.example.test/x",
		"https://a.example.test.evil.example/app",
		"javascript:alert(1)",
	} {
		require.False(t, allow.Allows(bad), "%s must be refused", bad)
	}
}

// A project's list is held to the parser's rules, and what the host's list
// only warns about is refused outright.
func TestProjectReturnURLsConfig_Validate(t *testing.T) {
	t.Parallel()
	for _, ok := range []string{
		`{}`,
		`{"return_urls":{"source":"host_default"}}`,
		`{"return_urls":{"source":"none"}}`,
		`{"return_urls":{"source":"none","allowed":["https://app.example.test"]}}`,
		`{"return_urls":{"source":"project","allowed":["https://app.example.test"]}}`,
		`{"return_urls":{"source":"project","allowed":["https://app.example.test/auth","https://*.previews.example.test/x","http://localhost:3000/cb","http://127.0.0.1/cb"]}}`,
	} {
		_, err := ParseProjectConfig(ok)
		require.NoError(t, err, ok)
	}
	for name, bad := range map[string]string{
		"unknown source":       `{"return_urls":{"source":"everyone"}}`,
		"project with no list": `{"return_urls":{"source":"project"}}`,
		"project, empty list":  `{"return_urls":{"source":"project","allowed":[]}}`,
		"blank entry":          `{"return_urls":{"allowed":[""]}}`,
		"padded entry":         `{"return_urls":{"allowed":[" https://app.example.test"]}}`,
		"relative":             `{"return_urls":{"allowed":["/done"]}}`,
		"scheme-relative":      `{"return_urls":{"allowed":["//app.example.test"]}}`,
		"plaintext":            `{"return_urls":{"allowed":["http://app.example.test"]}}`,
		"other scheme":         `{"return_urls":{"allowed":["javascript:alert(1)"]}}`,
		"userinfo":             `{"return_urls":{"allowed":["https://user:pass@app.example.test"]}}`,
		"query":                `{"return_urls":{"allowed":["https://app.example.test/?next=x"]}}`,
		"bare question mark":   `{"return_urls":{"allowed":["https://app.example.test/?"]}}`,
		"fragment":             `{"return_urls":{"allowed":["https://app.example.test/#x"]}}`,
		"backslash":            `{"return_urls":{"allowed":["https://app.example.test\\evil"]}}`,
		"bad port":             `{"return_urls":{"allowed":["https://app.example.test:99999"]}}`,
		"bare wildcard":        `{"return_urls":{"allowed":["*"]}}`,
		"wildcard tld":         `{"return_urls":{"allowed":["https://*.com"]}}`,
		"plaintext wildcard":   `{"return_urls":{"allowed":["http://*.example.test"]}}`,
		"deep wildcard":        `{"return_urls":{"allowed":["https://*.*.example.test"]}}`,
		"partial wildcard":     `{"return_urls":{"allowed":["https://pr-*.example.test"]}}`,
		"public suffix parent": `{"return_urls":{"allowed":["https://*.github.io"]}}`,
	} {
		_, err := ParseProjectConfig(bad)
		require.Error(t, err, name)
		require.ErrorIs(t, err, ErrInvalidArgument, name)
		require.False(t, strings.Contains(err.Error(), "pass"), "%s: the refusal echoed a credential: %v", name, err)
	}
}

// Adoption gives every existing project the host's return URLs where the
// host has a list, under its own step, and leaves a project that chose a
// source as it is.
func TestAdoptHostDefaults_ReturnURLs(t *testing.T) {
	t.Parallel()
	settings := []integrationSourceSetting{returnURLsSourceSetting(t)}
	for _, tc := range []struct {
		name, config, want string
		host               HostDefaults
	}{
		{name: "host list, nothing chosen", config: `{}`, host: HostDefaults{ReturnURLs: true}, want: `{"return_urls":{"source":"host_default"}}`},
		{name: "host list, own list kept", config: `{"return_urls":{"allowed":["https://app.example.test"]}}`, host: HostDefaults{ReturnURLs: true}, want: `{"return_urls":{"source":"host_default","allowed":["https://app.example.test"]}}`},
		{name: "host list, source chosen", config: `{"return_urls":{"source":"none"}}`, host: HostDefaults{ReturnURLs: true}, want: `{"return_urls":{"source":"none"}}`},
		{name: "no host list", config: `{}`, host: HostDefaults{}, want: `{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			next, _, err := adoptHostDefaults(tc.config, tc.host, settings)
			require.NoError(t, err)
			require.JSONEq(t, tc.want, next)
		})
	}
}

func returnURLsSourceSetting(t *testing.T) integrationSourceSetting {
	t.Helper()
	for _, setting := range integrationSourceSettings {
		if setting.Path == "return_urls.source" {
			require.Equal(t, "host_default_sources.return_urls", setting.AdoptionStep)
			return setting
		}
	}
	t.Fatal("return_urls.source is not a registered source setting")
	return integrationSourceSetting{}
}

// A deployment that already ran the earlier settings' adoption still adopts
// the return URLs on its next boot, once, and leaves the earlier ones alone.
// The return URLs' adoption has its own cutoff, so it reaches a project
// created after the earlier adoption began, which the earlier one did not.
func TestHostDefaultAdoption_ReturnURLsAdoptedAfterEarlierSteps(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	const earlierAdoptionBeganMs, createdAfterItMs = 1000, 2000
	f.projects.configs[f.projectID] = `{"phone":{"channels":["message"],"message_template":"c"}}`
	f.projects.listed = []*ProjectSummary{{ID: f.projectID, CreatedAtMs: createdAfterItMs}}
	steps := &fakeUpgradeSteps{done: map[string]int64{
		adoptionStepName:                     earlierAdoptionBeganMs,
		adoptionCutoffStep(adoptionStepName): earlierAdoptionBeganMs,
	}}
	adoption := NewHostDefaultAdoption(f.projects, steps,
		HostDefaults{TemplateMessages: true, ReturnURLs: true},
		audit.NewLogger(f.audit, "test-project", zap.NewNop()), zap.NewNop())

	result, err := adoption.Run(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, result.Adopted)
	require.Empty(t, result.Skipped)
	parsed, err := ParseProjectConfig(f.projects.configs[f.projectID])
	require.NoError(t, err)
	require.Equal(t, IntegrationSourceHostDefault, parsed.ReturnURLs.Source)
	require.Empty(t, parsed.Phone.WhatsApp.Source, "an adoption already run is not run again")
	require.Contains(t, steps.done, "host_default_sources.return_urls")
	require.Greater(t, steps.done[adoptionCutoffStep("host_default_sources.return_urls")], int64(createdAfterItMs),
		"the return URLs' adoption records a cutoff of its own")
	require.Equal(t, int64(earlierAdoptionBeganMs), steps.done[adoptionCutoffStep(adoptionStepName)],
		"the earlier adoption's cutoff is left as it was")
	require.Contains(t, f.audit.details[0], "return_urls.source")

	again, err := adoption.Run(ctx)
	require.NoError(t, err)
	require.Zero(t, again.Adopted)
}

// A project's owners list their own return URLs and choose them or none,
// and choose the host's list only where the host lets them; a member write
// is held to the same validation as the operator's.
func TestConsoleSettings_ReturnURLs(t *testing.T) {
	f, call := newSecretsConsole(t)
	f.settings.config[testConsoleProject] = `{"access": {"mode": "invite"}, "console": {"owner_editable_settings": ["return_urls"]}}`
	update := func(settings string) error {
		t.Helper()
		_, version, _ := f.settings.GetProjectConfig(context.Background(), testUsersProject)
		_, _, err := f.svc.UpdateProjectSettings(consoleCtx(), call.CallerID, call.SignIn, testUsersProject, settings, version, "", "")
		return err
	}

	require.NoError(t, update(`{"return_urls":{"source":"project","allowed":["https://app.example.test/auth"]}}`))
	require.Contains(t, f.settings.config[testUsersProject], "https://app.example.test/auth")
	require.NoError(t, update(`{"return_urls":{"source":"none","allowed":["https://app.example.test/auth"]}}`))

	require.ErrorIs(t, update(`{"return_urls":{"source":"project","allowed":["https://*.github.io"]}}`), ErrInvalidArgument)
	require.ErrorIs(t, update(`{"return_urls":{"source":"project","allowed":["//app.example.test"]}}`), ErrInvalidArgument)
	require.ErrorIs(t, update(`{"return_urls":{"source":"project"}}`), ErrInvalidArgument)

	hostDefault := `{"return_urls":{"source":"host_default"}}`
	require.ErrorIs(t, update(hostDefault), ErrPermissionDenied)
	require.NotContains(t, f.settings.config[testUsersProject], "host_default")
	f.svc.serverConfig = &config.Config{OAuthReturnURLsOwnersMayChooseHostDefault: true}
	require.NoError(t, update(hostDefault))
	require.Contains(t, f.settings.config[testUsersProject], "host_default")
}

// In the default project an unset return_urls.source resolves to the host's
// list, so an owner who clears a source the project chose is moving it to
// the host's list, which only the operator may do unless the server lets
// owners (GATEWAY_OAUTH_RETURN_URLS_OWNERS_MAY_CHOOSE_HOST_DEFAULT). In any
// other project clearing it is choosing none.
func TestProjectConsole_ClearingTheDefaultProjectsReturnURLsSourceIsChoosingTheHostDefault(t *testing.T) {
	const (
		defaultProject = "project-default"
		otherProject   = "project-other"
		chose          = `{"return_urls":{"source":"project","allowed":["https://app.example.test/"]}}`
		cleared        = `{"return_urls":{"source":"","allowed":["https://app.example.test/"]}}`
	)
	f := newConsoleFixture(t, true)
	f.setConsole(`{"owner_editable_settings": ["access", "return_urls"]}`)
	for _, projectID := range []string{defaultProject, otherProject} {
		f.members.add(projectID, testConsoleOwner, ProjectRoleOwner)
		f.settings.config[projectID] = chose
		f.settings.version[projectID] = 2
	}
	update := func(projectID string) error {
		_, _, err := f.svc.UpdateProjectSettings(consoleCtx(), testConsoleOwner, passwordSignIn(), projectID, cleared, f.settings.version[projectID], "", "")
		return err
	}

	f.svc.serverConfig = &config.Config{DefaultProjectID: defaultProject}
	require.ErrorIs(t, update(defaultProject), ErrPermissionDenied, "clearing the default project's source unlet")
	require.Equal(t, decodeForTest(t, chose), decodeForTest(t, f.settings.config[defaultProject]), "the stored config is unchanged")
	require.NoError(t, update(otherProject), "clearing another project's source is choosing none")

	f.svc.serverConfig = &config.Config{DefaultProjectID: defaultProject, OAuthReturnURLsOwnersMayChooseHostDefault: true}
	require.NoError(t, update(defaultProject), "clearing the default project's source where the server lets owners")
}

// The refusal judges the return-URL source the project resolves to: in the
// host's own projects (the default, developer and staff projects) an unset
// source is the host's list, and a list of its own or none is not; in any
// other project unset is none.
func TestRefuseUnpermittedHostDefaults_ReturnURLsResolvedSource(t *testing.T) {
	t.Parallel()
	parse := func(text string) ProjectConfig {
		cfg, err := ParseProjectConfig(text)
		require.NoError(t, err)
		return cfg
	}
	own := parse(`{"return_urls":{"source":"project","allowed":["https://app.example.test/"]}}`)
	none := parse(`{"return_urls":{"source":"none"}}`)
	unset := parse(`{}`)
	denied := &config.Config{DefaultProjectID: hostProject, DeveloperProjectID: hostDeveloperProject, StaffProjectID: hostStaffProject}
	allowed := &config.Config{DefaultProjectID: hostProject, OAuthReturnURLsOwnersMayChooseHostDefault: true}

	for _, hosts := range []string{hostProject, hostDeveloperProject, hostStaffProject} {
		require.ErrorIs(t, refuseUnpermittedHostDefaults(&MemberProject{ID: hosts}, own, unset, denied), ErrPermissionDenied, "clearing to the host's list in %s", hosts)
		require.ErrorIs(t, refuseUnpermittedHostDefaults(&MemberProject{ID: hosts}, none, unset, denied), ErrPermissionDenied, "clearing a chosen none to the host's list in %s", hosts)
	}
	require.NoError(t, refuseUnpermittedHostDefaults(&MemberProject{ID: hostProject}, own, unset, allowed))
	require.NoError(t, refuseUnpermittedHostDefaults(&MemberProject{ID: idvPolicyProject}, own, unset, denied), "elsewhere unset is none")
	require.NoError(t, refuseUnpermittedHostDefaults(&MemberProject{ID: hostProject}, unset, unset, denied), "already on the host's list")
	require.NoError(t, refuseUnpermittedHostDefaults(&MemberProject{ID: hostProject}, unset, own, denied), "its own list is not the host's")
	require.NoError(t, refuseUnpermittedHostDefaults(&MemberProject{ID: hostProject}, unset, none, denied))
	require.ErrorIs(t, refuseUnpermittedHostDefaults(nil, own, none, allowed), ErrPermissionDenied, "no resolved project permits nothing")
}
