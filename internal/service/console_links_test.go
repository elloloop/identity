package service

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/elloloop/identity/internal/config"
)

const consoleLinksTestToken = "0a1b2c3d4e5f"

// The console redeems the developer project's reset and verification links:
// each goes to the console's one address on the project's own address, with
// the token, the page it is for and the project's publishable key.
func TestConsoleEmailLink(t *testing.T) {
	f := newConsoleFixture(t, false)
	for _, page := range []string{emailLinkPageResetPassword, emailLinkPageVerifyEmail} {
		link, ok, err := f.svc.ConsoleEmailLink(consoleCtx(), page, consoleLinksTestToken)
		if err != nil || !ok {
			t.Fatalf("%s: ok = %v, err = %v; want the console's link", page, ok, err)
		}
		parsed, err := url.Parse(link)
		if err != nil {
			t.Fatalf("%s: the link does not parse: %v", page, err)
		}
		if parsed.Path != ConsolePagePath {
			t.Errorf("%s: link %s is not to the console page", page, link)
		}
		query := parsed.Query()
		if query.Get(emailLinkParamToken) != consoleLinksTestToken || query.Get(ConsoleLinkPageParam) != page ||
			query.Get(ProjectKeyParam) != "pk_"+testConsoleProject || len(query) != 3 {
			t.Errorf("%s: link %s does not carry exactly the token, the page and the developer project's key", page, link)
		}
	}

	// On the developer project's own auth domain, the link is there.
	onDomain := WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{EmailDelivery: testHostMail, ProjectID: testConsoleProject, PrimaryAuthDomain: "console.example.com"}))
	link, ok, err := f.svc.ConsoleEmailLink(onDomain, emailLinkPageVerifyEmail, consoleLinksTestToken)
	if err != nil || !ok || !strings.HasPrefix(link, "https://console.example.com"+ConsolePagePath+"?") {
		t.Errorf("on the project's auth domain: link %q, ok %v, err %v; want the console there", link, ok, err)
	}
}

// Another project's links, and a page the console does not redeem, are not
// the console's.
func TestConsoleEmailLink_NotTheConsoles(t *testing.T) {
	f := newConsoleFixture(t, false)
	for name, tc := range map[string]struct {
		ctx  context.Context
		page string
	}{
		"another project":          {WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{EmailDelivery: testHostMail, ProjectID: "acme-project"})), emailLinkPageVerifyEmail},
		"no project":               {context.Background(), emailLinkPageResetPassword},
		"an invitation's page":     {consoleCtx(), emailLinkPageAcceptInvitation},
		"a page the console lacks": {consoleCtx(), "change-email"},
	} {
		if link, ok, err := f.svc.ConsoleEmailLink(tc.ctx, tc.page, consoleLinksTestToken); ok || err != nil || link != "" {
			t.Errorf("%s: link %q, ok %v, err %v; want none", name, link, ok, err)
		}
	}
}

// stubConsoleLinks stands in for the console: it locates links for one
// project's accounts, or fails.
type stubConsoleLinks struct {
	projectID string
	err       error
	asked     int
}

const stubConsoleLink = "https://console.example.com/console/?token=t"

func (s *stubConsoleLinks) ConsoleEmailLink(ctx context.Context, _, _ string) (string, bool, error) {
	s.asked++
	if s.err != nil {
		return "", false, s.err
	}
	if scope := ProjectScopeFromContext(ctx); scope == nil || scope.ProjectID != s.projectID {
		return "", false, nil
	}
	return stubConsoleLink, true, nil
}

// A link goes to the base the product or project names, then to the console
// for the developer project's accounts, then to the deployment's base, then
// to /auth/ on the app base.
func TestEmailLinkURL_Precedence(t *testing.T) {
	scoped := func(projectID, linkBase string) context.Context {
		return WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{
			Links:         ProjectLinksConfig{Source: IntegrationSourceHostDefault},
			EmailDelivery: testHostMail,
			ProjectID:     projectID, Branding: ProjectBrandingConfig{EmailLinkBaseURL: linkBase},
		}))
	}
	for _, tc := range []struct {
		name       string
		ctx        context.Context
		deployment string
		want       string
	}{
		{"developer account", scoped("developers", ""), "", stubConsoleLink},
		{"developer account, deployment base", scoped("developers", ""), "https://signin.example", stubConsoleLink},
		{"developer project names its own base", scoped("developers", "https://developers.example"), "https://signin.example", "https://developers.example/verify-email?token=" + consoleLinksTestToken},
		{"another project, deployment base", scoped("acme", ""), "https://signin.example", "https://signin.example/verify-email?token=" + consoleLinksTestToken},
		{"another project", scoped("acme", ""), "", "https://app.example/auth/verify-email?token=" + consoleLinksTestToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &AuthService{
				cfg:          &config.Config{AppBaseURL: "https://app.example", EmailLinkBaseURL: tc.deployment},
				consoleLinks: &stubConsoleLinks{projectID: "developers"},
			}
			got, err := s.emailLinkURL(tc.ctx, emailLinkPageVerifyEmail, consoleLinksTestToken, emailLink{})
			if err != nil || got != tc.want {
				t.Fatalf("emailLinkURL = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

// A server without a console, and a console that cannot say where its page
// is, send no link there: the first keeps the usual pages, the second fails
// the send rather than mail a link that works nowhere.
func TestEmailLinkURL_ConsoleAbsentOrFailing(t *testing.T) {
	ctx := WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{Links: hostLinksChoice, EmailDelivery: testHostMail, ProjectID: "developers"}))
	cfg := &config.Config{AppBaseURL: "https://app.example"}

	none := &AuthService{cfg: cfg}
	if got, err := none.emailLinkURL(ctx, emailLinkPageVerifyEmail, consoleLinksTestToken, emailLink{}); err != nil ||
		got != "https://app.example/auth/verify-email?token="+consoleLinksTestToken {
		t.Errorf("no console: %q, %v", got, err)
	}

	storeDown := errors.New("store down")
	failing := &AuthService{cfg: cfg, consoleLinks: &stubConsoleLinks{projectID: "developers", err: storeDown}}
	if got, err := failing.emailLinkURL(ctx, emailLinkPageVerifyEmail, consoleLinksTestToken, emailLink{}); !errors.Is(err, storeDown) || got != "" {
		t.Errorf("failing console: %q, %v; want its error", got, err)
	}
}

// A developer's verification email links to the console.
func TestSendEmailVerification_DeveloperAccountLinksToTheConsole(t *testing.T) {
	svc, repo, rec := newAuthSvcWithMailer(t)
	svc.cfg.EmailLinkBaseURL = "https://signin.example"
	links := &stubConsoleLinks{projectID: "developers"}
	svc.WithConsoleLinks(links)
	user := seedUser(repo, "dev@test.com", "x", "active")

	ctx := WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{Links: hostLinksChoice, EmailDelivery: testHostMail, ProjectID: "developers"}))
	if err := svc.SendEmailVerification(ctx, user.ID, EmailLinkParams{}); err != nil {
		t.Fatalf("SendEmailVerification: %v", err)
	}
	sent := rec.Sent()
	if len(sent) != 1 || !strings.Contains(sent[0].Text, stubConsoleLink) {
		t.Fatalf("sent = %+v, want one message linking to the console", sent)
	}
	if links.asked != 1 {
		t.Errorf("the console was asked %d times, want once", links.asked)
	}
}
