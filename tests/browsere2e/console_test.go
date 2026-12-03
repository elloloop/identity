//go:build browsere2e

package browsere2e

import (
	"context"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/chromedp/chromedp"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/app"
	"github.com/elloloop/identity/internal/app/ui"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/repo"
	"github.com/elloloop/identity/internal/repo/postgres"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/passkeys"
	"github.com/elloloop/identity/pkg/passwords"
)

const (
	consoleDeveloperKey = "pk_browsere2e_developers"
	consolePassword     = "Str0ng!Console#Pass"
	consoleAdminSecret  = "browsere2e-admin-secret"
	// consoleDevelopersConfig opens the developer project, lets its accounts
	// create projects, and sends its email (sign-up links, resets, owner
	// invitations) through the server's relay: a project shares nothing with
	// the host unless its source says so.
	consoleDevelopersConfig = `{"access":{"mode":"open"},"console":{"self_service_projects":true},"email_delivery":{"source":"host_default"}}`
)

// consoleServer is a server with the project console on, the browser's
// address for its page, and the stores a test seeds accounts through.
type consoleServer struct {
	pageURL  string
	projects *postgres.ProjectStore
	accounts service.Repository
	// developerProject is the project console accounts belong to, and
	// developerKey its publishable key.
	developerProject string
	developerKey     string
	// operator calls the server's RPCs (asOperator adds the admin secret),
	// and mail is what the server sent.
	operator identityv1connect.IdentityServiceClient
	mail     *recordedMail
}

// recordedMail is a mail transport that keeps what it is handed.
type recordedMail struct {
	mu   sync.Mutex
	sent []email.Message
}

func (m *recordedMail) Send(_ context.Context, msg email.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, msg)
	return nil
}

// linkTo returns the first link in the latest message sent to addr.
func (m *recordedMail) linkTo(t *testing.T, addr string) *url.URL {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.sent) - 1; i >= 0; i-- {
		if m.sent[i].To != addr {
			continue
		}
		for _, field := range strings.Fields(m.sent[i].Text) {
			if strings.HasPrefix(field, "http") {
				link, err := url.Parse(field)
				require.NoError(t, err)
				return link
			}
		}
	}
	t.Fatalf("no link mailed to %s", addr)
	return nil
}

// asOperator is msg as a request that carries the operator's secret.
func asOperator[T any](msg *T) *connect.Request[T] {
	req := connect.NewRequest(msg)
	req.Header().Set(middleware.AdminAPISecretHeader, consoleAdminSecret)
	return req
}

// startConsoleServer boots the real handler with the project console on,
// against a fresh postgres, with a developer project that is open and lets
// its accounts create projects.
func startConsoleServer(t *testing.T) *consoleServer {
	t.Helper()
	return startConsoleServerWith(t, nil)
}

// startConsoleServerWith is startConsoleServer with the server's
// configuration adjusted by configure (nil leaves it as it is) before it
// boots.
func startConsoleServerWith(t *testing.T, configure func(*config.Config)) *consoleServer {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	dsn := startPostgresContainer(ctx, t)
	suffix := strconv.FormatInt(time.Now().UnixNano(), 10)
	cfg := newUIConfig(true, "console-default-"+suffix)
	cfg.ConsoleEnabled = true
	cfg.DeveloperProjectID = "console-developers-" + suffix
	cfg.AdminAPISecret = consoleAdminSecret
	if configure != nil {
		configure(cfg)
	}

	built, err := repo.Build(ctx, repo.Config{
		Driver:              repo.DriverPostgres,
		PostgresDSN:         dsn,
		PostgresMaxConns:    5,
		PostgresAutoMigrate: true,
		ProjectID:           cfg.DefaultProjectID,
	}, zap.NewNop())
	require.NoError(t, err)
	if closer, ok := built.Repository.(interface{ Close() }); ok {
		t.Cleanup(closer.Close)
	}
	_, err = built.ProjectStore.EnsureDefaultProject(ctx, cfg.DefaultProjectID, cfg.DefaultTenantID, "browsere2e")
	require.NoError(t, err)
	_, err = built.ProjectStore.EnsureDeveloperProject(ctx, cfg.DeveloperProjectID, "Developers", consoleDeveloperKey+suffix)
	require.NoError(t, err)
	_, _, err = built.ProjectStore.UpdateProjectConfig(ctx, cfg.DeveloperProjectID, 0, consoleDevelopersConfig)
	require.NoError(t, err)

	pkSvc, err := passkeys.NewWebAuthnService(passkeys.Config{
		RPID: cfg.PasskeyRPID, RPName: cfg.PasskeyRPName, Origin: cfg.PasskeyOrigin,
	})
	require.NoError(t, err)
	mail := &recordedMail{}
	appBuilt, err := app.New(app.Deps{
		Config:               cfg,
		Logger:               zap.NewNop(),
		Signer:               jwttest.NewSigner(t, "browsere2e-console-kid"),
		Repo:                 built.Repository,
		DB:                   built.DB,
		Passkeys:             pkSvc,
		TOTPKey:              []byte(totpKey),
		TOTPRecoveryPepper:   []byte(totpRecoveryPepper),
		ProjectResolver:      built.ProjectResolver(),
		ControlPlaneStore:    built.ControlPlaneStore(),
		ActiveProjects:       built.ActiveProjects(),
		ProjectMemberStore:   built.ProjectMembers(),
		ProjectScopes:        built.ProjectScopes(),
		TenantStore:          built.TenantStoreIface(),
		MembershipStore:      built.MembershipStoreIface(),
		EmailTransport:       mail,
		SynchronousEmailSend: true,
	})
	require.NoError(t, err)
	appBuilt.Start()
	t.Cleanup(appBuilt.Stop)
	srv := httptest.NewServer(appBuilt.Handler)
	t.Cleanup(srv.Close)

	return &consoleServer{
		pageURL:          srv.URL + ui.ConsolePath + "?" + middleware.ProjectKeyParam + "=" + url.QueryEscape(consoleDeveloperKey+suffix),
		projects:         built.ProjectStore,
		accounts:         built.Repository,
		developerProject: cfg.DeveloperProjectID,
		developerKey:     consoleDeveloperKey + suffix,
		operator:         identityv1connect.NewIdentityServiceClient(srv.Client(), srv.URL),
		mail:             mail,
	}
}

// account creates an active account with a verified email and
// consolePassword in projectID, and returns its id.
func (s *consoleServer) account(t *testing.T, projectID, email string) string {
	t.Helper()
	hash, err := passwords.Hash(consolePassword)
	require.NoError(t, err)
	now := time.Now()
	id, err := s.accounts.WithProject(projectID).CreateUser(context.Background(), &service.User{
		Email: email, Name: email, Role: "member", Status: service.StatusActive,
		PasswordHash: hash, EmailVerified: true, EmailVerifiedAt: now.UnixMilli(),
		CreatedAt: now, UpdatedAt: now,
	})
	require.NoError(t, err)
	return id
}

// waitForText waits until the page shows text somewhere in selector.
func waitForText(selector, text string) chromedp.Action {
	return chromedp.Poll(fmt.Sprintf(
		`(() => { const el = document.querySelector(%q); return !!el && !el.hidden && el.textContent.includes(%q); })()`,
		selector, text,
	), nil)
}

// clickButton clicks the first button or link inside selector whose text is
// label.
func clickButton(selector, label string) chromedp.Action {
	return chromedp.Evaluate(fmt.Sprintf(
		`(() => { const el = [...document.querySelectorAll(%q)].find((b) => b.textContent.trim() === %q); if (!el) throw new Error('no ' + %q); el.click(); })()`,
		selector+" button, "+selector+" a", label, label,
	), nil)
}

// TestConsole_OwnerSignsInCreatesAProjectAndManagesItsUsers drives the console
// page as a project owner does: open it for the developer project, sign in,
// create a project, open its users, and deactivate one. Every call the page
// makes carries the developer project's key, which is the only thing that
// lets a developer account sign in on a host that resolves to the default
// project.
func TestConsole_OwnerSignsInCreatesAProjectAndManagesItsUsers(t *testing.T) {
	s := startConsoleServer(t)
	owner := uniqueEmail("console-owner")
	ownerID := s.account(t, s.developerProject, owner)
	ctx := newBrowser(t)

	require.NoError(t, chromedp.Run(ctx,
		chromedp.Navigate(s.pageURL),
		chromedp.WaitVisible("signin-form", chromedp.ByID),
		chromedp.SendKeys("signin-email", owner, chromedp.ByID),
		chromedp.SendKeys("signin-password", consolePassword, chromedp.ByID),
		chromedp.Click("signin-submit", chromedp.ByID),
		waitForText("#main", "No projects yet"),
	), "sign in and see the empty project list")

	require.NoError(t, chromedp.Run(ctx,
		clickButton("#main", "New project"),
		chromedp.WaitVisible("project-name", chromedp.ByID),
		chromedp.SendKeys("project-name", "Acme Files", chromedp.ByID),
		chromedp.Click("project-create", chromedp.ByID),
		waitForText("#main", "Publishable key"),
	), "create a project and land on its overview")

	created, err := s.projects.ListMemberProjects(context.Background(), ownerID)
	require.NoError(t, err)
	require.Len(t, created, 1, "the project the page created")
	userEmail := uniqueEmail("console-user")
	s.account(t, created[0].ID, userEmail)

	require.NoError(t, chromedp.Run(ctx,
		clickButton("#sidebar", "Users"),
		waitForText("#main", userEmail),
		waitForText("#main", "Invite someone"),
		clickButton("#main", "Deactivate"),
		waitForText("#main", "was deactivated and signed out"),
		waitForText("#main", "Deactivated"),
		waitForText("#main", "Reactivate"),
	), "open the project's users and deactivate one")

	stored, err := s.accounts.WithProject(created[0].ID).FindUserByEmail(context.Background(), userEmail)
	require.NoError(t, err)
	require.NotNil(t, stored)
	require.Equal(t, service.StatusDeactivated, stored.Status, "the page's action reached the project's own account")
}

// TestConsole_InvitedOwnerSetsUpTheirAccountOnThePage: the link an operator's
// invitation mails opens the console, where the invitee chooses a password
// and lands in the project they now own.
func TestConsole_InvitedOwnerSetsUpTheirAccountOnThePage(t *testing.T) {
	s := startConsoleServer(t)
	ctx := context.Background()
	project, err := s.operator.AdminCreateProject(ctx, asOperator(&identitypb.AdminCreateProjectRequest{
		Name: "Acme Invited", StorageScopeId: fmt.Sprintf("acme-invited-%d", time.Now().UnixNano()),
	}))
	require.NoError(t, err)
	invitee := uniqueEmail("console-invitee")
	appointed, err := s.operator.AdminAppointProjectOwner(ctx, asOperator(&identitypb.AdminAppointProjectOwnerRequest{
		ProjectId: project.Msg.GetProjectId(), Method: service.OwnerAdmissionInvitation, Email: invitee,
	}))
	require.NoError(t, err)
	require.True(t, appointed.Msg.GetEmailSent())

	// The mailed link is on the app's address; the page is this server's.
	mailed := s.mail.linkTo(t, invitee)
	require.Equal(t, ui.ConsolePath, mailed.Path)
	page, err := url.Parse(s.pageURL)
	require.NoError(t, err)
	page.RawQuery = mailed.RawQuery

	browser := newBrowser(t)
	var address string
	require.NoError(t, chromedp.Run(browser,
		chromedp.Navigate(page.String()),
		chromedp.WaitVisible("invite-form", chromedp.ByID),
		waitForText("#signin-title", "Accept your invitation"),
		chromedp.SendKeys("invite-name", "Ina Vited", chromedp.ByID),
		chromedp.SendKeys("invite-password", consolePassword, chromedp.ByID),
		chromedp.Click("invite-submit", chromedp.ByID),
		waitForText("#main", "Acme Invited"),
		waitForText("#main", "Owner"),
		chromedp.Location(&address),
	), "accept the invitation and see the project")
	require.NotContains(t, address, "token=", "the page must take the spent token out of its address")

	members, err := s.operator.AdminListProjectMembers(ctx, asOperator(&identitypb.AdminListProjectMembersRequest{ProjectId: project.Msg.GetProjectId()}))
	require.NoError(t, err)
	require.Len(t, members.Msg.GetMembers(), 1)
	require.Equal(t, invitee, members.Msg.GetMembers()[0].GetEmail())
	require.Empty(t, members.Msg.GetPending())
}

// TestConsole_IsNotServedOffTheDeveloperProject: the same address without the
// developer project's key resolves to the default project, where there is no
// console.
func TestConsole_IsNotServedOffTheDeveloperProject(t *testing.T) {
	s := startConsoleServer(t)
	parsed, err := url.Parse(s.pageURL)
	require.NoError(t, err)
	parsed.RawQuery = ""
	ctx := newBrowser(t)

	var title string
	require.NoError(t, chromedp.Run(ctx, chromedp.Navigate(parsed.String()), chromedp.Title(&title)))
	var hasConsole bool
	require.NoError(t, chromedp.Run(ctx, chromedp.Evaluate(`!!document.getElementById('signin-form')`, &hasConsole)))
	require.False(t, hasConsole, "the console page was served for the default project")
}

// openMailedLink opens, on the server, the console link last mailed to addr,
// after checking it is the console's link for page.
func (s *consoleServer) openMailedLink(t *testing.T, addr, page string) string {
	t.Helper()
	mailed := s.mail.linkTo(t, addr)
	require.Equal(t, ui.ConsolePath, mailed.Path, "the link goes to the console")
	require.Equal(t, page, mailed.Query().Get(service.ConsoleLinkPageParam), "the link names its page")
	// The mailed link is on the app's address; the page is this server's.
	opened, err := url.Parse(s.pageURL)
	require.NoError(t, err)
	opened.RawQuery = mailed.RawQuery
	return opened.String()
}

// TestConsole_DeveloperSignsUpVerifiesAndSignsIn: a new developer signs up on
// the page, follows the verification link the server mails to it, and signs
// in to an empty project list.
func TestConsole_DeveloperSignsUpVerifiesAndSignsIn(t *testing.T) {
	s := startConsoleServer(t)
	developer := uniqueEmail("console-signup")
	ctx := newBrowser(t)

	require.NoError(t, chromedp.Run(ctx,
		chromedp.Navigate(s.pageURL),
		chromedp.WaitVisible("signin-form", chromedp.ByID),
		chromedp.Click("signup-open", chromedp.ByID),
		chromedp.WaitVisible("signup-form", chromedp.ByID),
		chromedp.SendKeys("signup-email", developer, chromedp.ByID),
		chromedp.SendKeys("signup-password", consolePassword, chromedp.ByID),
		chromedp.Click("signup-submit", chromedp.ByID),
		waitForText("#signin-message", "Check your email"),
	), "sign up on the page")

	var address string
	require.NoError(t, chromedp.Run(ctx,
		chromedp.Navigate(s.openMailedLink(t, developer, "verify-email")),
		waitForText("#signin-message", "Your email address is verified"),
		chromedp.Location(&address),
		chromedp.SendKeys("signin-email", developer, chromedp.ByID),
		chromedp.SendKeys("signin-password", consolePassword, chromedp.ByID),
		chromedp.Click("signin-submit", chromedp.ByID),
		waitForText("#main", "No projects yet"),
	), "verify the address from the mailed link, then sign in")
	require.NotContains(t, address, "token=", "the page must take the spent token out of its address")
}

// TestConsole_DeveloperResetsAForgottenPassword: a developer asks the page for
// a reset link, chooses a new password on the page the link opens, and signs
// in with it.
func TestConsole_DeveloperResetsAForgottenPassword(t *testing.T) {
	s := startConsoleServer(t)
	developer := uniqueEmail("console-reset")
	s.account(t, s.developerProject, developer)
	const newPassword = "N3w!Console#Password"
	ctx := newBrowser(t)

	require.NoError(t, chromedp.Run(ctx,
		chromedp.Navigate(s.pageURL),
		chromedp.WaitVisible("signin-form", chromedp.ByID),
		chromedp.Click("forgot-open", chromedp.ByID),
		chromedp.WaitVisible("forgot-form", chromedp.ByID),
		chromedp.SendKeys("forgot-email", developer, chromedp.ByID),
		chromedp.Click("forgot-submit", chromedp.ByID),
		waitForText("#signin-message", "Check your email"),
	), "ask for a reset link")

	require.NoError(t, chromedp.Run(ctx,
		chromedp.Navigate(s.openMailedLink(t, developer, "reset-password")),
		chromedp.WaitVisible("reset-form", chromedp.ByID),
		chromedp.SendKeys("reset-password", newPassword, chromedp.ByID),
		chromedp.Click("reset-submit", chromedp.ByID),
		waitForText("#signin-message", "Your password is changed"),
		chromedp.SendKeys("signin-email", developer, chromedp.ByID),
		chromedp.SendKeys("signin-password", newPassword, chromedp.ByID),
		chromedp.Click("signin-submit", chromedp.ByID),
		waitForText("#main", "No projects yet"),
	), "choose a new password from the mailed link, then sign in with it")
}
