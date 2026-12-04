package service

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
)

func TestProjectConfig_BrandingFieldsAreValidated(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		config string
		ok     bool
	}{
		{"all of it", `{"branding":{"source":"host_default","list_unsubscribe":"<mailto:stop@acme.example>, <https://acme.example/stop>","terms_url":"https://acme.example/terms","privacy_url":"https://acme.example/privacy","totp_issuer":"Acme"}}`, true},
		{"a product's own legal pages and issuer", `{"products":{"kids":{"branding":{"terms_url":"https://kids.acme.example/terms","privacy_url":"https://kids.acme.example/privacy","totp_issuer":"Acme Kids","list_unsubscribe":"<mailto:stop@acme.example>"}}}}`, true},
		{"unknown source", `{"branding":{"source":"everyone"}}`, false},
		{"a product chooses a source", `{"products":{"kids":{"branding":{"source":"host_default"}}}}`, false},
		{"terms over http", `{"branding":{"terms_url":"http://acme.example/terms"}}`, false},
		{"terms with userinfo", `{"branding":{"terms_url":"https://user:pw@acme.example/terms"}}`, false},
		{"terms with a space", `{"branding":{"terms_url":"https://acme.example/the terms"}}`, false},
		{"terms too long", `{"branding":{"terms_url":"https://acme.example/` + strings.Repeat("a", maxPageURLLen) + `"}}`, false},
		{"privacy not a URL", `{"branding":{"privacy_url":"privacy"}}`, false},
		{"a product's privacy over http", `{"products":{"kids":{"branding":{"privacy_url":"http://acme.example/p"}}}}`, false},
		{"unsubscribe without brackets", `{"branding":{"list_unsubscribe":"mailto:stop@acme.example"}}`, false},
		{"unsubscribe over http", `{"branding":{"list_unsubscribe":"<http://acme.example/stop>"}}`, false},
		{"unsubscribe with a line break", `{"branding":{"list_unsubscribe":"<mailto:a@acme.example>\r\nBcc: x@example.test"}}`, false},
		{"issuer with a colon", `{"branding":{"totp_issuer":"Acme:Auth"}}`, false},
		{"issuer with a control character", `{"branding":{"totp_issuer":"Acme\nAuth"}}`, false},
		{"issuer padded", `{"branding":{"totp_issuer":" Acme"}}`, false},
		{"issuer too long", `{"branding":{"totp_issuer":"` + strings.Repeat("a", config.MaxTOTPIssuerLen+1) + `"}}`, false},
		{"a product's issuer with a colon", `{"products":{"kids":{"branding":{"totp_issuer":"a:b"}}}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := ParseProjectConfig(tc.config)
			if tc.ok {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
		})
	}
}

func TestCheckNewEmailFromDomains(t *testing.T) {
	t.Parallel()
	const project = "acme"
	domains := &fakeAuthDomains{byProject: map[string][]*AdminProjectAuthDomain{
		project: {
			{Hostname: "Mail.Acme.Example", VerifiedAtMs: 1},
			{Hostname: "pending.acme.example", VerifiedAtMs: 0},
		},
		"globex": {{Hostname: "globex.example", VerifiedAtMs: 1}},
	}}
	from := func(address string) string { return `{"branding":{"email_from":"` + address + `"}}` }
	for _, tc := range []struct {
		name          string
		current, next string
		ok            bool
	}{
		{"a verified domain", `{}`, from("no-reply@mail.acme.example"), true},
		{"the case of the domain is not significant", `{}`, from("no-reply@MAIL.ACME.EXAMPLE"), true},
		{"a subdomain of a verified domain", `{}`, from("no-reply@news.mail.acme.example"), true},
		{"a domain that only ends the same way", `{}`, from("no-reply@evilmail.acme.example"), false},
		{"the parent of a verified domain", `{}`, from("no-reply@acme.example"), false},
		{"an unverified domain", `{}`, from("no-reply@pending.acme.example"), false},
		{"another project's domain", `{}`, from("no-reply@globex.example"), false},
		{"a domain nobody verified", `{}`, from("no-reply@example.org"), false},
		{"an address with a display name", `{}`, from("Acme <no-reply@mail.acme.example>"), false},
		{"a product's own address", `{}`, `{"products":{"kids":{"branding":{"email_from":"kids@example.org"}}}}`, false},
		{"a product's verified address", `{}`, `{"products":{"kids":{"branding":{"email_from":"kids@mail.acme.example"}}}}`, true},
		{"an address already stored is kept", from("legacy@example.org"), from("legacy@example.org"), true},
		{"an address already stored on a product is kept", `{"products":{"kids":{"branding":{"email_from":"legacy@example.org"}}}}`, `{"products":{"kids":{"branding":{"email_from":"legacy@example.org"}},"teens":{"minimum_age_band":"teen"}}}`, true},
		{"a changed address is checked again", from("legacy@example.org"), from("other@example.org"), false},
		{"a config that no longer parses holds none", `{"branding":{"logo_url":"http://x"}}`, from("legacy@example.org"), false},
		{"no address needs no lookup", `{}`, `{"branding":{"product_name":"Acme"}}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := checkNewEmailFromDomains(context.Background(), domains, project, tc.current, tc.next)
			if tc.ok {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrInvalidArgument)
		})
	}
}

func TestCheckNewEmailFromDomains_NoAddressNoLookup(t *testing.T) {
	t.Parallel()
	domains := &fakeAuthDomains{err: errors.New("store down")}
	require.NoError(t, checkNewEmailFromDomains(context.Background(), domains, "acme", `{}`, `{"branding":{"product_name":"Acme"}}`))
	require.Error(t, checkNewEmailFromDomains(context.Background(), domains, "acme", `{}`, `{"branding":{"email_from":"a@acme.example"}}`),
		"a lookup that fails refuses the write")
}

type fakeAuthDomains struct {
	byProject map[string][]*AdminProjectAuthDomain
	err       error
}

func (f *fakeAuthDomains) ListAuthDomains(_ context.Context, projectID string) ([]*AdminProjectAuthDomain, error) {
	return f.byProject[projectID], f.err
}

// The operator is held to the rule as an owner is: a From address on a domain
// the project has not verified is refused whoever writes it.
func TestUpsertProjectConfig_EmailFromNeedsAVerifiedDomain(t *testing.T) {
	t.Parallel()
	f := newAdminFixture(oauthAdminSecret)
	creds := OperatorCredentials{AdminSecret: oauthAdminSecret}
	projectID := seedOAuthProject(t, f)
	other := seedOAuthProject(t, f)
	f.projects.putDomain(projectID, "mail.acme.example", false, 1)
	f.projects.putDomain(projectID, "pending.acme.example", false, 0)
	f.projects.putDomain(other, "mail.globex.example", false, 1)
	write := func(project, address string) error {
		_, _, err := f.svc.UpsertProjectConfig(context.Background(), creds, project, `{"branding":{"email_from":"`+address+`"}}`, nil)
		return err
	}

	require.NoError(t, write(projectID, "no-reply@mail.acme.example"))
	require.ErrorIs(t, write(projectID, "no-reply@pending.acme.example"), ErrInvalidArgument)
	require.ErrorIs(t, write(projectID, "no-reply@mail.globex.example"), ErrInvalidArgument, "another project's verified domain is not this project's")
	require.ErrorIs(t, write(other, "no-reply@mail.acme.example"), ErrInvalidArgument, "nor is a value set for project A usable by project B")
	assert.Contains(t, f.projects.configs[projectID], "no-reply@mail.acme.example", "a refused write changes nothing")
	assert.NotContains(t, f.projects.configs[other], "mail.acme.example")

	// Writing the stored config back unchanged never fails on an address
	// stored before the rule, even after its domain stopped being verified.
	seedProjectConfig(t, f, other, `{"branding":{"email_from":"legacy@example.org"}}`)
	require.NoError(t, write(other, "legacy@example.org"))
}

func TestConsoleSettings_EmailFromNeedsAVerifiedDomain(t *testing.T) {
	f, call := newSecretsConsole(t)
	f.settings.config[testConsoleProject] = `{"access": {"mode": "invite"}}`
	update := func(address string) error {
		_, version, _ := f.settings.GetProjectConfig(context.Background(), testUsersProject)
		_, _, err := f.svc.UpdateProjectSettings(consoleCtx(), call.CallerID, call.SignIn, testUsersProject,
			`{"branding":{"email_from":"`+address+`"}}`, version, "", "")
		return err
	}

	require.ErrorIs(t, update("no-reply@mail.acme.example"), ErrInvalidArgument, "no domain verified yet")
	f.settings.domains[testUsersProject] = []*AdminProjectAuthDomain{{Hostname: "mail.acme.example", VerifiedAtMs: 1}}
	require.NoError(t, update("no-reply@mail.acme.example"))
	assert.Contains(t, f.settings.config[testUsersProject], "no-reply@mail.acme.example")
	require.ErrorIs(t, update("no-reply@example.org"), ErrInvalidArgument)
}

// Owners edit a project's own branding, but not where its emailed tokens go,
// which stays the operator's.
func TestConsoleSettings_OwnersEditBrandingButNotTheLinkBase(t *testing.T) {
	f, call := newSecretsConsole(t)
	f.settings.config[testConsoleProject] = `{"access": {"mode": "invite"}}`
	update := func(settings string) error {
		_, version, _ := f.settings.GetProjectConfig(context.Background(), testUsersProject)
		_, _, err := f.svc.UpdateProjectSettings(consoleCtx(), call.CallerID, call.SignIn, testUsersProject, settings, version, "", "")
		return err
	}

	require.NoError(t, update(`{"branding":{"product_name":"Acme","terms_url":"https://acme.example/terms","privacy_url":"https://acme.example/privacy","list_unsubscribe":"<mailto:stop@acme.example>","totp_issuer":"Acme"}}`))
	require.ErrorIs(t, update(`{"branding":{"email_link_base_url":"https://signin.acme.example"}}`), ErrInvalidArgument)
	assert.NotContains(t, f.settings.config[testUsersProject], "signin.acme.example")
}

func TestConsoleSettings_OwnersChooseTheHostsBrandingOnlyWhereTheHostLetsThem(t *testing.T) {
	f, call := newSecretsConsole(t)
	f.settings.config[testConsoleProject] = `{"access": {"mode": "invite"}}`
	update := func() error {
		_, version, _ := f.settings.GetProjectConfig(context.Background(), testUsersProject)
		_, _, err := f.svc.UpdateProjectSettings(consoleCtx(), call.CallerID, call.SignIn, testUsersProject,
			`{"branding":{"source":"host_default"}}`, version, "", "")
		return err
	}

	require.ErrorIs(t, update(), ErrPermissionDenied)
	assert.NotContains(t, f.settings.config[testUsersProject], "host_default")

	f.svc.serverConfig = &config.Config{TemplateMessageOwnersMayChooseHostDefault: true}
	require.ErrorIs(t, update(), ErrPermissionDenied, "the WhatsApp switch is not the branding one")

	f.svc.serverConfig = &config.Config{BrandingOwnersMayChooseHostDefault: true}
	require.NoError(t, update())
	assert.Contains(t, f.settings.config[testUsersProject], "host_default")
}

// The one-time upgrade keeps existing projects branded as they were: every
// project gets the host's defaults it was showing, only where the host
// configured some.
func TestAdoptHostDefaults_Branding(t *testing.T) {
	t.Parallel()
	host := HostDefaults{Branding: true}
	for name, tc := range map[string]struct {
		config  string
		host    HostDefaults
		adopted bool
	}{
		"a project with no branding":           {`{}`, host, true},
		"a project with its own branding":      {`{"branding":{"product_name":"Acme"}}`, host, true},
		"a project that chose none":            {`{"branding":{"source":"none"}}`, host, false},
		"a project that chose its own":         {`{"branding":{"source":"project"}}`, host, false},
		"a host with no branding configured":   {`{}`, HostDefaults{}, false},
		"a host with only a WhatsApp default":  {`{}`, HostDefaults{TemplateMessages: true}, false},
		"the rest of the config is kept as is": {`{"access":{"mode":"open"},"branding":{"logo_url":"https://acme.example/l.png"}}`, host, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			next, adopted, err := adoptHostDefaults(tc.config, tc.host, integrationSourceSettings)
			require.NoError(t, err)
			if !tc.adopted {
				assert.Empty(t, adopted)
				assert.Equal(t, tc.config, next)
				return
			}
			assert.Equal(t, []string{"branding.source"}, adopted)
			before, err := ParseProjectConfig(tc.config)
			require.NoError(t, err)
			after, err := ParseProjectConfig(next)
			require.NoError(t, err)
			assert.Equal(t, IntegrationSourceHostDefault, after.Branding.Source)
			after.Branding.Source = before.Branding.Source
			assert.Equal(t, before, after, "only the source changes")
		})
	}
}

// Each integration's adoption is a step of its own: a database that already
// ran the WhatsApp step, as one upgraded from the release that introduced
// sources has, still adopts branding.
func TestHostDefaultAdoption_BrandingRunsEvenWhenAnotherStepAlreadyDid(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	f.projects.configs[f.projectID] = `{"branding":{"product_name":"Acme"}}`
	f.projects.listed = []*ProjectSummary{{ID: f.projectID}}
	steps := &fakeUpgradeSteps{done: map[string]int64{adoptionStepName: 1}}
	adoption := NewHostDefaultAdoption(f.projects, steps, HostDefaults{TemplateMessages: true, Branding: true},
		audit.NewLogger(f.audit, "test-project", zap.NewNop()), zap.NewNop())

	adopted, err := adoption.Run(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, adopted.Adopted)
	parsed, err := ParseProjectConfig(f.projects.configs[f.projectID])
	require.NoError(t, err)
	assert.Equal(t, IntegrationSourceHostDefault, parsed.Branding.Source)
	assert.Equal(t, "Acme", parsed.Branding.ProductName)
	assert.Contains(t, steps.done, adoptionStepBranding)
	assert.Equal(t, int64(1), steps.done[adoptionStepName], "a step that was done is not run again")

	again, err := adoption.Run(ctx)
	require.NoError(t, err)
	assert.Zero(t, again.Adopted, "a step that finished never runs again")
}

// A step runs once per name, so one shared by two areas would leave the second
// unadopted on a database that had run it for the first. The settings of one
// area, such as the OAuth providers, share the step of their area.
func TestAdoptionSteps_EachAreaHasItsOwnName(t *testing.T) {
	t.Parallel()
	area := func(path string) string { return strings.SplitN(path, ".", 2)[0] }
	seen := map[string]string{}
	for _, setting := range integrationSourceSettings {
		require.NotEmpty(t, setting.AdoptionStep, setting.Path)
		if other, shared := seen[setting.AdoptionStep]; shared && area(other) != area(setting.Path) {
			t.Errorf("%s and %s share the adoption step %q: steps run once per name", setting.Path, other, setting.AdoptionStep)
		}
		seen[setting.AdoptionStep] = setting.Path
	}
	assert.Equal(t, "host_default_sources", adoptionStepName, "the name the first release recorded must not change")
}

// The default project is the host's own: with nothing stored it still shows
// the host's branding, and one stored choice is honoured. Every other
// project has none until it chooses.
func TestSourceForProject_BrandingOfTheHostsOwnProjects(t *testing.T) {
	t.Parallel()
	cfg := hostBrandedConfig()
	cfg.DefaultProjectID = "host-project"
	for _, tc := range []struct {
		name      string
		projectID string
		chosen    string
		want      string
	}{
		{"the default project, nothing stored", "host-project", "", IntegrationSourceHostDefault},
		{"the default project chose none", "host-project", IntegrationSourceNone, IntegrationSourceNone},
		{"the default project chose its own", "host-project", IntegrationSourceProject, IntegrationSourceProject},
		{"another project, nothing stored", "acme", "", ""},
		{"another project chose the host's", "acme", IntegrationSourceHostDefault, IntegrationSourceHostDefault},
	} {
		assert.Equal(t, tc.want, sourceForProject(cfg, tc.projectID, tc.chosen, true), tc.name)
	}
	assert.Equal(t, "", sourceForProject(nil, "acme", "", true), "no config, no host defaults")
}

func TestResolveBranding_TheDefaultProjectWithAnEmptyStoredConfigStillGetsTheHosts(t *testing.T) {
	t.Parallel()
	cfg := hostBrandedConfig()
	cfg.DefaultProjectID = "host-project"

	own := resolveBranding(inBrandingScope("host-project", ProjectBrandingConfig{}, nil), cfg, "")
	assert.Equal(t, "Host Product", own.productName)
	assert.Equal(t, "brand@host.example", own.from)
	assert.Equal(t, "Host Issuer", own.totpIssuer)

	other := resolveBranding(inBrandingScope("acme", ProjectBrandingConfig{}, nil), cfg, "")
	assert.Empty(t, other.productName)
	assert.Equal(t, config.DefaultTOTPIssuer, other.totpIssuer)

	optedOut := resolveBranding(inBrandingScope("host-project", ProjectBrandingConfig{Source: IntegrationSourceNone}, nil), cfg, "")
	assert.Empty(t, optedOut.productName, "the default project may still choose none")
}
