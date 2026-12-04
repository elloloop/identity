package service

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
)

// hostLinksConfig is a server that configured every link default, so a leak of
// any of them into a project is visible.
func hostLinksConfig() *config.Config {
	return &config.Config{
		AppBaseURL:              "https://app.host.example",
		EmailLinkBaseURL:        "https://hub.host.example",
		TenantInvitationPageURL: "https://app.host.example/join",
		TenantMembersPageURL:    "https://app.host.example/members",
	}
}

func inLinksScope(projectID string, links ProjectLinksConfig, branding ProjectBrandingConfig, domain string) context.Context {
	return WithProjectScope(context.Background(), &ProjectScope{
		ProjectID: projectID, Links: links, Branding: branding, PrimaryAuthDomain: domain,
	})
}

// A project that did not choose the host's link defaults is never sent to any
// of them, however the host is configured and however the project spells
// "none".
func TestResolveLinks_WithoutAChoiceNothingOfTheHostsAppears(t *testing.T) {
	t.Parallel()
	for _, source := range []string{"", IntegrationSourceNone, IntegrationSourceProject} {
		t.Run("source "+source, func(t *testing.T) {
			t.Parallel()
			got := resolveLinks(inLinksScope("acme", ProjectLinksConfig{Source: source}, ProjectBrandingConfig{}, ""), hostLinksConfig(), "")
			assert.Equal(t, resolvedLinks{}, got)
		})
	}
}

func TestResolveLinks_HostDefaultFillsOnlyTheAddressesTheProjectLeavesEmpty(t *testing.T) {
	t.Parallel()
	own := ProjectLinksConfig{Source: IntegrationSourceHostDefault, TenantInvitationPageURL: "https://acme.example/join"}
	got := resolveLinks(inLinksScope("acme", own, ProjectBrandingConfig{}, ""), hostLinksConfig(), "")

	assert.Equal(t, "https://app.host.example", got.appBase)
	assert.Equal(t, "https://acme.example/join", got.tenantInvitationPage)
	assert.Equal(t, "https://app.host.example/members", got.tenantMembersPage)
	assert.Equal(t, "https://hub.host.example", got.hostEmailLinkBase)
	assert.Empty(t, got.emailLinkBase, "the host's page base is kept apart from the project's own: the console's pages come between them")
}

func TestResolveLinks_ProjectsShareNothing(t *testing.T) {
	t.Parallel()
	cfg := hostLinksConfig()
	acme := resolveLinks(inLinksScope("acme", ProjectLinksConfig{
		AppBaseURL: "https://app.acme.example", TenantInvitationPageURL: "https://app.acme.example/join", TenantMembersPageURL: "https://app.acme.example/members",
	}, ProjectBrandingConfig{EmailLinkBaseURL: "https://signin.acme.example"}, "auth.acme.example"), cfg, "")
	globex := resolveLinks(inLinksScope("globex", ProjectLinksConfig{}, ProjectBrandingConfig{}, "auth.globex.example"), cfg, "")

	assert.Equal(t, "https://app.acme.example", acme.appBase)
	assert.Equal(t, "https://signin.acme.example", acme.emailLinkBase)
	assert.Equal(t, resolvedLinks{appBase: "https://auth.globex.example"}, globex, "another project's values are not this one's, nor the host's")
}

func TestResolveLinks_PageBasePrecedence(t *testing.T) {
	t.Parallel()
	products := ProjectProductsConfig{"kids": {Branding: ProjectBrandingConfig{EmailLinkBaseURL: "https://signin.kids.example"}}}
	scope := func(product, project string) context.Context {
		return WithProjectScope(context.Background(), &ProjectScope{
			ProjectID: "acme", Branding: ProjectBrandingConfig{EmailLinkBaseURL: project}, Products: products,
			Links: ProjectLinksConfig{Source: IntegrationSourceHostDefault},
		})
	}
	cfg := hostLinksConfig()
	assert.Equal(t, "https://signin.kids.example", resolveLinks(scope("kids", "https://signin.acme.example"), cfg, "kids").emailLinkBase, "product over project")
	assert.Equal(t, "https://signin.acme.example", resolveLinks(scope("", "https://signin.acme.example"), cfg, "").emailLinkBase, "project over host")
	assert.Equal(t, "https://signin.acme.example", resolveLinks(scope("kids", "https://signin.acme.example"), cfg, "").emailLinkBase, "an unnamed product gets the project's")
}

func TestResolveLinks_NoProjectIsTheHostsOwn(t *testing.T) {
	t.Parallel()
	got := resolveLinks(context.Background(), hostLinksConfig(), "")
	assert.Equal(t, "https://app.host.example", got.appBase)
	assert.Equal(t, "https://hub.host.example", got.hostEmailLinkBase)
	assert.Equal(t, "https://app.host.example/join", got.tenantInvitationPage)
}

func TestSourceForProject_TheHostsOwnProjectsTakeTheHostsWhenNothingIsChosen(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{DefaultProjectID: "host-default", DeveloperProjectID: "host-developers", StaffProjectID: "host-staff"}
	for _, project := range []string{"host-default", "host-developers", "host-staff"} {
		assert.Equal(t, IntegrationSourceHostDefault, sourceForProject(cfg, project, "", true), project)
		assert.Equal(t, IntegrationSourceNone, sourceForProject(cfg, project, IntegrationSourceNone, true), project+" may still choose none")
	}
	assert.Equal(t, "", sourceForProject(cfg, "acme", "", true))
	empty := &config.Config{}
	assert.Equal(t, "", sourceForProject(empty, "acme", "", true), "an unset developer or staff project is nobody's")
}

func TestProjectConfig_LinksAreValidated(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		config string
		ok     bool
	}{
		{"all of it", `{"links":{"source":"host_default","app_base_url":"https://app.acme.example","tenant_invitation_page_url":"https://app.acme.example/join","tenant_members_page_url":"https://app.acme.example/members"}}`, true},
		{"a loopback app over http", `{"links":{"app_base_url":"http://localhost:3000"}}`, true},
		{"unknown source", `{"links":{"source":"everyone"}}`, false},
		{"app over http", `{"links":{"app_base_url":"http://app.acme.example"}}`, false},
		{"app with userinfo", `{"links":{"app_base_url":"https://user:pw@app.acme.example"}}`, false},
		{"app with a query", `{"links":{"app_base_url":"https://app.acme.example/?x=1"}}`, false},
		{"app with a fragment", `{"links":{"app_base_url":"https://app.acme.example/#x"}}`, false},
		{"invitation page with a space", `{"links":{"tenant_invitation_page_url":"https://app.acme.example/the join"}}`, false},
		{"members page not a URL", `{"links":{"tenant_members_page_url":"members"}}`, false},
		{"too long", `{"links":{"app_base_url":"https://app.acme.example/` + strings.Repeat("a", maxLinkAddressLen) + `"}}`, false},
		{"a product's page base too long", `{"products":{"kids":{"branding":{"email_link_base_url":"https://app.acme.example/` + strings.Repeat("a", maxLinkAddressLen) + `"}}}}`, false},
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

// ── What a send does with a project that has no address ─────────────────

func linksSendScope(links ProjectLinksConfig, domain string) context.Context {
	return WithProjectScope(context.Background(), &ProjectScope{
		ProjectID: "acme", Access: ProjectAccessConfig{Mode: AccessModeOpen}, Links: links, PrimaryAuthDomain: domain,
		EmailDelivery: testHostMail,
	})
}

func TestRequestPasswordReset_LinkAddressIsTheProjectsOrNone(t *testing.T) {
	for _, tc := range []struct {
		name    string
		links   ProjectLinksConfig
		domain  string
		wantURL string // "" means the send is refused
	}{
		{"no address and no choice", ProjectLinksConfig{}, "", ""},
		{"its own domain", ProjectLinksConfig{}, "auth.acme.example", "https://auth.acme.example/auth/reset-password?token="},
		{"its own app base", ProjectLinksConfig{AppBaseURL: "https://app.acme.example"}, "", "https://app.acme.example/auth/reset-password?token="},
		{"the host's, by choice", ProjectLinksConfig{Source: IntegrationSourceHostDefault}, "", "https://hub.host.example/reset-password?token="},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, repo, rec := newAuthSvcWithMailer(t)
			svc.cfg.AppBaseURL = "https://app.host.example"
			svc.cfg.EmailLinkBaseURL = "https://hub.host.example"
			seedUser(repo, "alice@test.com", "x", "active")

			err := svc.RequestPasswordReset(linksSendScope(tc.links, tc.domain), "alice@test.com", EmailLinkParams{})
			require.NoError(t, err, "the answer is the same for every account, so a refusal is not reported")
			if tc.wantURL == "" {
				assert.Empty(t, rec.Sent(), "nothing is mailed, and nothing points at the host's app")
				assert.Empty(t, repo.passwordResets, "no token is left behind for a link that was never sent")
				return
			}
			sent := rec.Sent()
			require.Len(t, sent, 1)
			assert.Equal(t, tc.wantURL+extractTokenFromLink(t, sent[0].Text), linkInBody(t, sent[0].Text, "https://"))
		})
	}
}

func TestInitiateQrLogin_FollowsTheProjectsAppBase(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ctx     context.Context
		wantURL string
		err     error
	}{
		{"its own app base", linksSendScope(ProjectLinksConfig{AppBaseURL: "https://app.acme.example/"}, ""), "https://app.acme.example/qr-login/", nil},
		{"its own domain", linksSendScope(ProjectLinksConfig{}, "auth.acme.example"), "https://auth.acme.example/qr-login/", nil},
		{"the host's, by choice", linksSendScope(ProjectLinksConfig{Source: IntegrationSourceHostDefault}, ""), "https://app.host.example/qr-login/", nil},
		{"none: refused", linksSendScope(ProjectLinksConfig{}, ""), "", ErrLinkBaseUnavailable},
		{"no project", context.Background(), "https://app.host.example/qr-login/", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, _, _ := newAuthSvcWithMailer(t)
			svc.cfg.AppBaseURL = "https://app.host.example"

			got, err := svc.InitiateQrLogin(tc.ctx, "device", "ua", "203.0.113.7")
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantURL+got.SessionID, got.QRURL)
		})
	}
}

func TestTenantInvitationLink_ProjectPageThenHostsThenApp(t *testing.T) {
	t.Parallel()
	cfg := hostLinksConfig()
	for _, tc := range []struct {
		name  string
		ctx   context.Context
		want  string
		fails bool
	}{
		{"its own page", inLinksScope("acme", ProjectLinksConfig{TenantInvitationPageURL: "https://acme.example/join", AppBaseURL: "https://app.acme.example"}, ProjectBrandingConfig{}, ""), "https://acme.example/join?token=t", false},
		{"its app base", inLinksScope("acme", ProjectLinksConfig{AppBaseURL: "https://app.acme.example"}, ProjectBrandingConfig{}, ""), "https://app.acme.example/auth/accept-invitation?token=t", false},
		{"the host's page, by choice", inLinksScope("acme", ProjectLinksConfig{Source: IntegrationSourceHostDefault}, ProjectBrandingConfig{}, ""), "https://app.host.example/join?token=t", false},
		{"the host's page is not used without the choice", inLinksScope("acme", ProjectLinksConfig{}, ProjectBrandingConfig{}, "auth.acme.example"), "https://auth.acme.example/auth/accept-invitation?token=t", false},
		{"nothing", inLinksScope("acme", ProjectLinksConfig{}, ProjectBrandingConfig{}, ""), "", true},
	} {
		got, err := tenantInvitationLink(tc.ctx, cfg, "t")
		if tc.fails {
			require.ErrorIs(t, err, ErrLinkBaseUnavailable, tc.name)
			continue
		}
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.want, got, tc.name)
	}
}

func TestTenantMembersLink_OnlyWhereTheProjectHasAPage(t *testing.T) {
	t.Parallel()
	cfg := hostLinksConfig()
	assert.Equal(t, "https://acme.example/members?tenant_id=t+1",
		tenantMembersLink(inLinksScope("acme", ProjectLinksConfig{TenantMembersPageURL: "https://acme.example/members"}, ProjectBrandingConfig{}, ""), cfg, "t 1"))
	assert.Equal(t, "https://app.host.example/members?tenant_id=t",
		tenantMembersLink(inLinksScope("acme", ProjectLinksConfig{Source: IntegrationSourceHostDefault}, ProjectBrandingConfig{}, ""), cfg, "t"))
	assert.Empty(t, tenantMembersLink(inLinksScope("acme", ProjectLinksConfig{}, ProjectBrandingConfig{}, ""), cfg, "t"), "no button rather than the host's page")
}

// ── Changing a link base ────────────────────────────────────────────────

func TestChangedLinkBases(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		current, next string
		want          []string
	}{
		{"nothing", `{}`, `{}`, nil},
		{"an unrelated edit", `{}`, `{"branding":{"product_name":"Acme"}}`, nil},
		{"the app base", `{}`, `{"links":{"app_base_url":"https://app.acme.example"}}`, []string{"links.app_base_url"}},
		{"cleared", `{"links":{"app_base_url":"https://app.acme.example"}}`, `{}`, []string{"links.app_base_url"}},
		{"unchanged", `{"links":{"app_base_url":"https://app.acme.example"}}`, `{"links":{"app_base_url":"https://app.acme.example"},"branding":{"product_name":"x"}}`, nil},
		{"the page base", `{}`, `{"branding":{"email_link_base_url":"https://signin.acme.example"}}`, []string{"branding.email_link_base_url"}},
		{"a product's page base", `{}`, `{"products":{"kids":{"branding":{"email_link_base_url":"https://signin.kids.example"}}}}`, []string{"products.kids.branding.email_link_base_url"}},
		{"two at once", `{}`, `{"links":{"tenant_members_page_url":"https://a.example/m","tenant_invitation_page_url":"https://a.example/j"}}`, []string{"links.tenant_invitation_page_url", "links.tenant_members_page_url"}},
		{"the source is not a base", `{}`, `{"links":{"source":"host_default"}}`, nil},
		{"a stored config that does not parse holds none", `{"links":{"source":"nope"}}`, `{"links":{"app_base_url":"https://app.acme.example"}}`, []string{"links.app_base_url"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := changedLinkBases(tc.current, tc.next)
			require.NoError(t, err)
			var paths []string
			for _, c := range got {
				paths = append(paths, c.Path)
			}
			assert.Equal(t, tc.want, paths)
		})
	}
}

type recordingNotifier struct {
	mu    sync.Mutex
	users []string
	texts []string
}

func (n *recordingNotifier) NotifyAccount(_ context.Context, userID, headline, detail string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.users = append(n.users, userID)
	n.texts = append(n.texts, headline+" | "+detail)
}

const testSecondOwner = "user-second-owner"

func newLinksConsole(t *testing.T) (*consoleFixture, *recordingNotifier) {
	t.Helper()
	f, _ := newSecretsConsole(t)
	f.settings.config[testConsoleProject] = `{"access": {"mode": "invite"}}`
	f.members.add(testUsersProject, testSecondOwner, ProjectRoleOwner)
	f.members.add(testUsersProject, "user-an-admin", ProjectRoleAdmin)
	notifier := &recordingNotifier{}
	f.svc.notifier = notifier
	return f, notifier
}

func updateLinks(f *consoleFixture, signIn SessionSignIn, settings string) error {
	_, version, _ := f.settings.GetProjectConfig(context.Background(), testUsersProject)
	_, _, err := f.svc.UpdateProjectSettings(consoleCtx(), testConsoleOwner, signIn, testUsersProject, settings, version, "203.0.113.7", "agent")
	return err
}

func TestConsoleSettings_MovingALinkBaseNeedsARecentSignIn(t *testing.T) {
	for _, settings := range []string{
		`{"links":{"app_base_url":"https://app.acme.example"}}`,
		`{"links":{"tenant_invitation_page_url":"https://app.acme.example/join"}}`,
		`{"links":{"tenant_members_page_url":"https://app.acme.example/members"}}`,
		`{"branding":{"email_link_base_url":"https://signin.acme.example"}}`,
	} {
		f, notifier := newLinksConsole(t)
		stale := f.recentSignIn()
		stale.AuthTimeSec = f.now.Unix() - int64(defaultConsoleReauthMaxAgeSeconds) - 60

		require.ErrorIs(t, updateLinks(f, stale, settings), ErrConsoleReauthenticationRequired, settings)
		assert.Equal(t, "{}", f.settings.config[testUsersProject], "a refused change stores nothing")
		assert.Empty(t, notifier.users)

		require.NoError(t, updateLinks(f, f.recentSignIn(), settings), settings)
	}
}

// Where emailed reset and verification links point decides who receives the
// tokens that take an account over, so a move is held to what setting a
// project secret is held to: a session that proved a second factor, and an
// owner.
func TestConsoleSettings_MovingALinkBaseNeedsASecondFactorSession(t *testing.T) {
	const move = `{"links":{"app_base_url":"https://app.acme.example"}}`
	for name, tc := range map[string]struct {
		session func(f *consoleFixture)
		want    error
	}{
		"a password-only session": {func(f *consoleFixture) {
			f.repos.of(testConsoleProject).sessions["node-session"].SecondFactor = false
		}, ErrProjectSecretSecondFactorRequired},
		"a session the server no longer holds": {func(f *consoleFixture) {
			f.repos.of(testConsoleProject).sessions["node-session"].RevokedAtMs = 1
		}, ErrConsoleReauthenticationRequired},
		"a session that is another account's": {func(f *consoleFixture) {
			f.repos.of(testConsoleProject).sessions["node-session"].UserID = "user-someone-else"
		}, ErrConsoleReauthenticationRequired},
	} {
		t.Run(name, func(t *testing.T) {
			f, notifier := newLinksConsole(t)
			tc.session(f)

			require.ErrorIs(t, updateLinks(f, f.recentSignIn(), move), tc.want)
			assert.Equal(t, "{}", f.settings.config[testUsersProject], "a refused change stores nothing")
			assert.Empty(t, notifier.users)
			assert.NotContains(t, f.audit.events, string(audit.EventProjectLinkBaseChanged))
		})
	}

	t.Run("an edit that moves no base needs no second factor", func(t *testing.T) {
		f, _ := newLinksConsole(t)
		f.repos.of(testConsoleProject).sessions["node-session"].SecondFactor = false
		require.NoError(t, updateLinks(f, f.recentSignIn(), `{"branding":{"product_name":"Acme"}}`))
	})
}

func TestConsoleSettings_OnlyAnOwnerMovesALinkBase(t *testing.T) {
	const admin = "user-an-admin"
	f, notifier := newLinksConsole(t)
	f.users.put(testConsoleProject, admin, "admin@example.com")
	f.repos.of(testConsoleProject).sessions["node-admin-session"] = &SessionRecord{
		NodeID: "node-admin-session", SID: "session-admin", UserID: admin, SecondFactor: true,
	}
	signIn := SessionSignIn{AMR: []string{"pwd", "otp"}, SessionID: "session-admin", AuthTimeSec: f.now.Unix() - 10}
	_, version, _ := f.settings.GetProjectConfig(context.Background(), testUsersProject)

	_, _, err := f.svc.UpdateProjectSettings(consoleCtx(), admin, signIn, testUsersProject, `{"links":{"app_base_url":"https://app.acme.example"}}`, version, "", "")

	require.ErrorIs(t, err, ErrPermissionDenied, "an admin with a second-factor session still cannot")
	assert.Equal(t, "{}", f.settings.config[testUsersProject])
	assert.Empty(t, notifier.users)

	// The same admin still edits what is not a link base.
	_, _, err = f.svc.UpdateProjectSettings(consoleCtx(), admin, signIn, testUsersProject, `{"branding":{"product_name":"Acme"}}`, version, "", "")
	require.NoError(t, err)
}

func TestConsoleSettings_OtherEditsDoNotNeedARecentSignIn(t *testing.T) {
	f, notifier := newLinksConsole(t)
	stale := f.recentSignIn()
	stale.AuthTimeSec = f.now.Unix() - int64(defaultConsoleReauthMaxAgeSeconds) - 60

	require.NoError(t, updateLinks(f, stale, `{"branding":{"product_name":"Acme"}}`))
	require.NoError(t, updateLinks(f, stale, `{"links":{"source":"none"}}`), "the source is not a link base")
	assert.Empty(t, notifier.users)
}

func TestConsoleSettings_MovingALinkBaseIsAuditedAndTheOwnersAreTold(t *testing.T) {
	f, notifier := newLinksConsole(t)

	require.NoError(t, updateLinks(f, f.recentSignIn(), `{"links":{"app_base_url":"https://app.acme.example"}}`))

	var found int
	for i, event := range f.audit.events {
		if event != string(audit.EventProjectLinkBaseChanged) {
			continue
		}
		found++
		assert.Equal(t, testConsoleOwner, f.audit.actors[i])
		assert.Equal(t, testUsersProject, f.audit.targets[i], "the event is about the project, not the caller")
		details := f.auditDetails(t, i)
		assert.Equal(t, testUsersProject, details["project_id"])
		moved := details["link_bases"].(map[string]any)["links.app_base_url"].(map[string]any)
		assert.Equal(t, "", moved["from"])
		assert.Equal(t, "https://app.acme.example", moved["to"])
	}
	assert.Equal(t, 1, found, "one project_link_base_changed event")
	assert.ElementsMatch(t, []string{testConsoleOwner, testSecondOwner}, notifier.users, "every owner and the one who made the change, once each, and no admin")
	assert.Contains(t, notifier.texts[0], "links.app_base_url")
	assert.NotContains(t, notifier.texts[0], "https://app.acme.example", "the notice names what moved, not where it moved to")

	// An edit that moves nothing is neither audited nor told.
	before := len(f.audit.events)
	require.NoError(t, updateLinks(f, f.recentSignIn(), `{"branding":{"product_name":"Acme"}}`))
	for _, event := range f.audit.events[before:] {
		assert.NotEqual(t, string(audit.EventProjectLinkBaseChanged), event)
	}
	assert.Len(t, notifier.users, 2)
}

func TestConsoleSettings_ALinkBaseIsHeldToTheRulesOfTheVariable(t *testing.T) {
	f, _ := newLinksConsole(t)
	for _, settings := range []string{
		`{"links":{"app_base_url":"http://app.acme.example"}}`,
		`{"links":{"app_base_url":"https://user:pw@app.acme.example"}}`,
		`{"branding":{"email_link_base_url":"https://signin.acme.example/?x=1"}}`,
	} {
		require.ErrorIs(t, updateLinks(f, f.recentSignIn(), settings), ErrInvalidArgument, settings)
	}
}

func TestConsoleSettings_OwnersChooseTheHostsLinksOnlyWhereTheHostLetsThem(t *testing.T) {
	f, _ := newLinksConsole(t)
	choose := func() error { return updateLinks(f, f.recentSignIn(), `{"links":{"source":"host_default"}}`) }

	require.ErrorIs(t, choose(), ErrPermissionDenied)
	f.svc.serverConfig = &config.Config{BrandingOwnersMayChooseHostDefault: true}
	require.ErrorIs(t, choose(), ErrPermissionDenied, "the branding switch is not the links one")
	assert.NotContains(t, f.settings.config[testUsersProject], "host_default")

	f.svc.serverConfig = &config.Config{LinksOwnersMayChooseHostDefault: true}
	require.NoError(t, choose())
	assert.Contains(t, f.settings.config[testUsersProject], "host_default")
}

func TestNotifyAccount_MailsTheOwner(t *testing.T) {
	svc, repo, rec := newAuthSvcWithMailer(t)
	owner := seedUser(repo, "owner@example.com", "x", "active")

	svc.NotifyAccount(context.Background(), owner.ID, "A change", "Something moved.")

	require.Eventually(t, func() bool { return len(rec.Sent()) == 1 }, 2*time.Second, 10*time.Millisecond)
	sent := rec.Sent()[0]
	assert.Equal(t, "owner@example.com", sent.To)
	assert.Equal(t, "A change", sent.Subject)
	assert.Contains(t, sent.Text, "Something moved.")

	svc.NotifyAccount(context.Background(), "no-such-user", "A change", "x")
	assert.Len(t, rec.Sent(), 1, "an account that is gone is logged, not mailed")
}

// ── Upgrade ─────────────────────────────────────────────────────────────

func TestAdoptHostDefaults_Links(t *testing.T) {
	t.Parallel()
	host := HostDefaults{Links: true}
	for name, tc := range map[string]struct {
		config  string
		host    HostDefaults
		adopted bool
	}{
		"a project with no links":             {`{}`, host, true},
		"a project with its own app base":     {`{"links":{"app_base_url":"https://app.acme.example"}}`, host, true},
		"a project that chose none":           {`{"links":{"source":"none"}}`, host, false},
		"a project that chose its own":        {`{"links":{"source":"project"}}`, host, false},
		"a host with no link default":         {`{}`, HostDefaults{}, false},
		"a host with only a branding default": {`{}`, HostDefaults{Branding: true}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			next, adopted, err := adoptHostDefaults(tc.config, tc.host, linksSettingOnly(t))
			require.NoError(t, err)
			if !tc.adopted {
				assert.Empty(t, adopted)
				assert.Equal(t, tc.config, next)
				return
			}
			assert.Equal(t, []string{"links.source"}, adopted)
			parsed, err := ParseProjectConfig(next)
			require.NoError(t, err)
			assert.Equal(t, IntegrationSourceHostDefault, parsed.Links.Source)
		})
	}
}

func TestHostDefaultAdoption_LinksRunEvenWhenEarlierStepsDid(t *testing.T) {
	f := newSecretsFixture(t)
	f.projects.configs[f.projectID] = `{"links":{"app_base_url":"https://app.acme.example"}}`
	f.projects.listed = []*ProjectSummary{{ID: f.projectID}}
	steps := &fakeUpgradeSteps{done: map[string]int64{adoptionStepName: 1, adoptionStepBranding: 2}}
	adoption := NewHostDefaultAdoption(f.projects, steps, HostDefaults{TemplateMessages: true, Branding: true, Links: true},
		audit.NewLogger(f.audit, "test-project", zap.NewNop()), zap.NewNop())

	adopted, err := adoption.Run(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, adopted.Adopted)
	parsed, err := ParseProjectConfig(f.projects.configs[f.projectID])
	require.NoError(t, err)
	assert.Equal(t, IntegrationSourceHostDefault, parsed.Links.Source)
	assert.Equal(t, "https://app.acme.example", parsed.Links.AppBaseURL)
	assert.Contains(t, steps.done, adoptionStepLinks)
}

func TestResolveLinks_TheDefaultProjectWithAnEmptyStoredConfigStillGetsTheHosts(t *testing.T) {
	t.Parallel()
	cfg := hostLinksConfig()
	cfg.DefaultProjectID = "host-project"

	own := resolveLinks(inLinksScope("host-project", ProjectLinksConfig{}, ProjectBrandingConfig{}, ""), cfg, "")
	assert.Equal(t, "https://app.host.example", own.appBase)
	assert.Equal(t, "https://hub.host.example", own.hostEmailLinkBase)

	other := resolveLinks(inLinksScope("acme", ProjectLinksConfig{}, ProjectBrandingConfig{}, ""), cfg, "")
	assert.Equal(t, resolvedLinks{}, other)
}

// ── The operator ────────────────────────────────────────────────────────

func TestUpsertProjectConfig_MovingALinkBaseIsAudited(t *testing.T) {
	f := newAdminFixture(oauthAdminSecret)
	creds := OperatorCredentials{AdminSecret: oauthAdminSecret}
	projectID := seedOAuthProject(t, f)
	write := func(config string) error {
		_, _, err := f.svc.UpsertProjectConfig(context.Background(), creds, projectID, config, nil)
		return err
	}
	linkEvents := func() int {
		n := 0
		for _, event := range f.audit.events {
			if event == string(audit.EventProjectLinkBaseChanged) {
				n++
			}
		}
		return n
	}

	require.NoError(t, write(`{"branding":{"product_name":"Acme"}}`))
	assert.Zero(t, linkEvents())
	require.NoError(t, write(`{"links":{"app_base_url":"https://app.acme.example"}}`))
	assert.Equal(t, 1, linkEvents())
	require.NoError(t, write(`{"links":{"app_base_url":"https://app.acme.example"},"branding":{"product_name":"Acme"}}`))
	assert.Equal(t, 1, linkEvents(), "an unchanged base is not a change")
	require.ErrorIs(t, write(`{"links":{"app_base_url":"http://app.acme.example"}}`), ErrInvalidArgument)
}

// hostLinksChoice is a project that chose the host's link defaults, for the
// tests of mail that need some address to build a link on and are not about
// which.
var hostLinksChoice = ProjectLinksConfig{Source: IntegrationSourceHostDefault}

// linksSettingOnly is the source settings with only the links', so a case
// about the links adoption is not about the others'.
func linksSettingOnly(t *testing.T) []integrationSourceSetting {
	t.Helper()
	only := slices.DeleteFunc(slices.Clone(integrationSourceSettings), func(s integrationSourceSetting) bool {
		return s.Path != "links.source"
	})
	require.Len(t, only, 1)
	return only
}
