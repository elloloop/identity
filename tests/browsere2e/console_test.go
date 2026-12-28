//go:build browsere2e

package browsere2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/app/ui"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/pkg/email"
)

const consolePassword = "Str0ng!Console#Pass"

// consoleServer is a server whose console is open to anybody, who may make projects in it, and the browser's address
// for its page.
type consoleServer struct {
	*host
	pageURL string
	// developerKey is the public key of the project console accounts belong to.
	developerKey string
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

// find returns what is looked for in the latest message to addr that has it. A message may go out after the page that
// asked for it was answered, so it is waited for.
func (m *recordedMail) find(t *testing.T, addr, what string, in func(text string) string) (found string) {
	t.Helper()
	require.Eventually(t, func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		for _, msg := range slices.Backward(m.sent) {
			if msg.To == addr && in(msg.Text) != "" {
				found = in(msg.Text)
				return true
			}
		}
		return false
	}, mailWait, 20*time.Millisecond, "no %s mailed to %s", what, addr)
	return found
}

// mailWait is how long a message may take. It comes in a moment, and later on a machine with much else to do.
const mailWait = 10 * time.Second

// linkTo returns the first link in the latest message to addr that has one.
func (m *recordedMail) linkTo(t *testing.T, addr string) *url.URL {
	t.Helper()
	link, err := url.Parse(m.find(t, addr, "link", mailedLink.FindString))
	require.NoError(t, err)
	return link
}

var (
	// mailedLink is a link as it stands in a message.
	mailedLink = regexp.MustCompile(`\bhttps?://\S+`)
	// mailedCode is a code as it stands in a message.
	mailedCode = regexp.MustCompile(`\b[0-9]{6}\b`)
)

// codeTo returns the code in the latest message to addr that has one.
func (m *recordedMail) codeTo(t *testing.T, addr string) string {
	t.Helper()
	return m.find(t, addr, "code", mailedCode.FindString)
}

// startConsoleServer starts the server and sets its console up as the host's staff would: anybody may sign up there and
// make projects.
func startConsoleServer(t *testing.T) *consoleServer {
	t.Helper()
	requireChrome(t)
	h := boot(t)
	h.open(t, h.staff(t), consoleProject, "Console", map[string]any{
		"console.self_service_projects": true,
		"look.link_base":                "https://app." + domainOf("Console") + ui.ConsolePath,
	})
	developerKey := h.loggedKey(t, "developer_project_ensured")
	return &consoleServer{
		host:         h,
		pageURL:      h.origin + ui.ConsolePath + "?" + middleware.ProjectKeyParam + "=" + url.QueryEscape(developerKey),
		developerKey: developerKey,
	}
}

// account signs somebody up with consolePassword at the project publicKey names, with their address proved, and returns
// their id and the token of that sign-in.
func (s *consoleServer) account(t *testing.T, publicKey, address string) (id, token string) {
	t.Helper()
	return s.signsUp(t, publicKey, address, consolePassword)
}

// memberProjectID is the id of the one project the console account at address belongs to, as the staff read it.
func (s *consoleServer) memberProjectID(t *testing.T, address string) string {
	t.Helper()
	ctx := context.Background()
	staff := s.staff(t)
	projects, err := s.api.AdminListProjects(ctx, with(&identitypb.AdminListProjectsRequest{Limit: 100}, staff))
	require.NoError(t, err)
	require.Empty(t, projects.Msg.GetNextCursor())
	var theirs []string
	for _, one := range projects.Msg.GetProjects() {
		if one.GetProjectId() == consoleProject || one.GetProjectId() == staffProject {
			continue
		}
		members, err := s.api.AdminListProjectMembers(ctx, with(&identitypb.AdminListProjectMembersRequest{ProjectId: one.GetProjectId()}, staff))
		require.NoError(t, err)
		for _, member := range members.Msg.GetMembers() {
			if member.GetEmail() == address {
				theirs = append(theirs, one.GetProjectId())
			}
		}
	}
	require.Len(t, theirs, 1)
	return theirs[0]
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

// signsInWithTwoSteps opens the page and signs in there with consolePassword and a code of secret. It is the next
// period's code: the setup used this one, and a code works once.
func (s *consoleServer) signsInWithTwoSteps(t *testing.T, address, secret string) chromedp.Action {
	t.Helper()
	return chromedp.Tasks{
		chromedp.Navigate(s.pageURL),
		chromedp.WaitVisible("signin-form", chromedp.ByID),
		chromedp.SendKeys("signin-email", address, chromedp.ByID),
		chromedp.SendKeys("signin-password", consolePassword, chromedp.ByID),
		chromedp.Click("signin-submit", chromedp.ByID),
		chromedp.WaitVisible("code-form", chromedp.ByID),
		chromedp.SendKeys("code-input", totpCodeAt(t, secret, time.Now().Add(consoleTOTPPeriod)), chromedp.ByID),
		chromedp.Click("code-submit", chromedp.ByID),
		waitForText("#main", "No projects yet"),
	}
}

// makesProject makes a project on the page and lands on its overview.
func makesProject(name string) chromedp.Action {
	return chromedp.Tasks{
		clickButton("#main", "New project"),
		chromedp.WaitVisible("project-name", chromedp.ByID),
		chromedp.SendKeys("project-name", name, chromedp.ByID),
		chromedp.Click("project-create", chromedp.ByID),
		waitForText("#main", "Publishable key"),
	}
}

// The settings pages: a field beside its label, and a card's button to save it.
const inField = `/ancestor::div[contains(concat(" ", @class, " "), " field ")][1]//input`

func saveCard(title string) chromedp.Action {
	return chromedp.Click(`//form[.//h2[normalize-space()="`+title+`"]]//button[normalize-space()="Save"]`, chromedp.BySearch)
}

// TestConsole_OwnerSignsInCreatesAProjectAndManagesItsUsers drives the console
// page as a project owner does: open it for the developer project, sign in,
// create a project, open its users, and deactivate one. The first change asks
// for a second step, which the page adds without a new sign-in. Every call the page
// makes carries the developer project's key, which is the only thing that
// lets a developer account sign in on a host that resolves to the default
// project.
func TestConsole_OwnerSignsInCreatesAProjectAndManagesItsUsers(t *testing.T) {
	s := startConsoleServer(t)
	owner := uniqueEmail("console-owner")
	_, ownerToken := s.account(t, s.developerKey, owner)
	ctx := newBrowser(t)

	require.NoError(t, chromedp.Run(ctx,
		chromedp.Navigate(s.pageURL),
		chromedp.WaitVisible("signin-form", chromedp.ByID),
		chromedp.SendKeys("signin-email", owner, chromedp.ByID),
		chromedp.SendKeys("signin-password", consolePassword, chromedp.ByID),
		chromedp.Click("signin-submit", chromedp.ByID),
		waitForText("#main", "No projects yet"),
	), "sign in and see the empty project list")

	require.NoError(t, chromedp.Run(ctx, makesProject("Acme Files")), "create a project and land on its overview")

	projectID := s.memberProjectID(t, owner)
	s.open(t, s.staff(t), projectID, "Acme Files", nil)
	projectKey := s.publicKey(t, projectID)
	userEmail := uniqueEmail("console-user")
	s.account(t, projectKey, userEmail)

	var key string
	require.NoError(t, chromedp.Run(ctx,
		clickButton("#sidebar", "Users"),
		waitForText("#main", userEmail),
		waitForText("#main", "Invite someone"),
		clickButton("#main", "Deactivate"),
		chromedp.WaitVisible("second-form", chromedp.ByID),
		chromedp.Text("#second-values .code-value", &key, chromedp.ByQuery),
		chromedp.SendKeys("second-code", "000000", chromedp.ByID),
		chromedp.Click("second-submit", chromedp.ByID),
		waitForText("#second-message", "not the code the app shows"),
	), "open the project's users, and be asked for a second step before one is deactivated")
	used := totpCodeAt(t, key, time.Now())
	require.NoError(t, chromedp.Run(ctx,
		chromedp.SendKeys("second-code", used, chromedp.ByID),
		chromedp.Click("second-submit", chromedp.ByID),
		chromedp.WaitVisible("proof-code", chromedp.ByID),
		chromedp.SendKeys("proof-code", used, chromedp.ByID),
		chromedp.Click("proof-submit", chromedp.ByID),
		waitForText("#proof-message", "A code works once"),
		chromedp.SendKeys("proof-code", totpCodeAt(t, key, time.Now().Add(consoleTOTPPeriod)), chromedp.ByID),
		chromedp.Click("proof-submit", chromedp.ByID),
		waitForText("#main", "was deactivated and signed out"),
		waitForText("#main", "Deactivated"),
		waitForText("#main", "Reactivate"),
	), "add the second step, give its next code, and the change goes through")

	users, err := s.api.ListProjectUsers(context.Background(),
		with(&identitypb.ListProjectUsersRequest{ProjectId: projectID, Search: userEmail}, signedIn(s.developerKey, ownerToken)))
	require.NoError(t, err)
	require.Len(t, users.Msg.GetUsers(), 1)
	require.Equal(t, identitypb.UserStatus_USER_STATUS_DEACTIVATED, users.Msg.GetUsers()[0].GetStatus(),
		"the page's action reached the project's own account")
	_, err = s.api.PasswordLogin(context.Background(),
		with(&identitypb.PasswordLoginRequest{Email: userEmail, Password: consolePassword}, toProject(projectKey)))
	require.Error(t, err, "a deactivated account signs in nowhere")
}

// TestConsole_InvitedOwnerSetsUpTheirAccountOnThePage: the link an operator's
// invitation mails opens the console, where the invitee chooses a password,
// types the code of the mail that follows, and lands in the project they now
// own.
func TestConsole_InvitedOwnerSetsUpTheirAccountOnThePage(t *testing.T) {
	s := startConsoleServer(t)
	ctx := context.Background()
	project, err := s.api.AdminCreateProject(ctx, with(&identitypb.AdminCreateProjectRequest{
		Name: "Acme Invited", StorageScopeId: fmt.Sprintf("acme-invited-%d", time.Now().UnixNano()),
	}, s.staff(t)))
	require.NoError(t, err)
	invitee := uniqueEmail("console-invitee")
	appointed, err := s.api.AdminAppointProjectOwner(ctx, with(&identitypb.AdminAppointProjectOwnerRequest{
		ProjectId: project.Msg.GetProjectId(), Method: "invitation", Email: invitee,
	}, s.staff(t)))
	require.NoError(t, err)
	require.True(t, appointed.Msg.GetEmailSent())

	browser := newBrowser(t)
	var address string
	require.NoError(t, chromedp.Run(browser,
		chromedp.Navigate(s.openMailedLink(t, invitee, "accept-invitation")),
		chromedp.WaitVisible("invite-form", chromedp.ByID),
		waitForText("#signin-title", "Accept your invitation"),
		chromedp.SendKeys("invite-name", "Ina Vited", chromedp.ByID),
		chromedp.SendKeys("invite-password", consolePassword, chromedp.ByID),
		chromedp.Click("invite-submit", chromedp.ByID),
		chromedp.WaitVisible("code-form", chromedp.ByID),
	), "accept the invitation, and be asked for the code of the mail")
	require.NoError(t, chromedp.Run(browser,
		chromedp.SendKeys("code-input", s.mail.codeTo(t, invitee), chromedp.ByID),
		chromedp.Click("code-submit", chromedp.ByID),
		waitForText("#main", "Acme Invited"),
		waitForText("#main", "Owner"),
		chromedp.Location(&address),
	), "prove the address and see the project")
	require.NotContains(t, address, "token=", "the page must take the spent token out of its address")

	members, err := s.api.AdminListProjectMembers(ctx, with(&identitypb.AdminListProjectMembersRequest{ProjectId: project.Msg.GetProjectId()}, s.staff(t)))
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

// openMailedLink is where, on this server, the link last mailed to addr leads, once it is the console's link to page.
// The mail names the public address of the console. A proxy there knows the project by its host; here the key says it.
func (s *consoleServer) openMailedLink(t *testing.T, addr, page string) string {
	t.Helper()
	mailed := s.mail.linkTo(t, addr)
	require.Equal(t, ui.ConsolePath+page, mailed.Path, "the link goes to the console's page")
	query := mailed.Query()
	query.Set(middleware.ProjectKeyParam, s.developerKey)
	return s.origin + mailed.Path + "?" + query.Encode()
}

// TestConsole_DeveloperSignsUpVerifiesAndSignsIn: a new developer signs up on the page, signs in with the password they
// chose, enters the code the server mailed to them, and finds an empty project list.
func TestConsole_DeveloperSignsUpVerifiesAndSignsIn(t *testing.T) {
	s := startConsoleServer(t)
	developer := uniqueEmail("console-signup")
	ctx := newBrowser(t)

	s.signUpOnThePage(t, ctx, developer)
	require.NoError(t, chromedp.Run(ctx,
		chromedp.SendKeys("signin-password", consolePassword, chromedp.ByID),
		chromedp.Click("signin-submit", chromedp.ByID),
		chromedp.WaitVisible("code-form", chromedp.ByID),
		waitForText("#signin-message", "the one mailed to you"),
	), "sign in with the new password")
	require.NoError(t, chromedp.Run(ctx,
		chromedp.SendKeys("code-input", s.mail.codeTo(t, developer), chromedp.ByID),
		chromedp.Click("code-submit", chromedp.ByID),
		waitForText("#main", "No projects yet"),
	), "prove the address with the mailed code")
}

// signUpOnThePage makes an account with consolePassword on the console's page, which then waits for the password.
func (s *consoleServer) signUpOnThePage(t *testing.T, ctx context.Context, address string) {
	t.Helper()
	require.NoError(t, chromedp.Run(ctx,
		chromedp.Navigate(s.pageURL),
		chromedp.WaitVisible("signin-form", chromedp.ByID),
		chromedp.Click("signup-open", chromedp.ByID),
		chromedp.WaitVisible("signup-form", chromedp.ByID),
		chromedp.SendKeys("signup-email", address, chromedp.ByID),
		chromedp.SendKeys("signup-password", consolePassword, chromedp.ByID),
		chromedp.Click("signup-submit", chromedp.ByID),
		waitForText("#signin-message", "Check your email"),
		chromedp.WaitVisible("signin-form", chromedp.ByID),
	), "sign up on the page")
}

// TestConsole_AnAddressIsProvedByItsLink: where the host lets people in before their address is proved, the console
// still opens only once it is, and the link it mails does that.
func TestConsole_AnAddressIsProvedByItsLink(t *testing.T) {
	s := startConsoleServer(t)
	s.set(t, s.staff(t), consoleProject, map[string]any{"login.require_verified_email": "off"})
	developer := uniqueEmail("console-link")
	ctx := newBrowser(t)

	s.signUpOnThePage(t, ctx, developer)
	require.NoError(t, chromedp.Run(ctx,
		chromedp.SendKeys("signin-password", consolePassword, chromedp.ByID),
		chromedp.Click("signin-submit", chromedp.ByID),
		waitForText("#main", "Verify your email address"),
		clickButton("#main", "Send the message again"),
		waitForText("#main", "Follow the link in the message"),
	), "sign in, and ask for the message again")

	var address string
	require.NoError(t, chromedp.Run(ctx,
		chromedp.Navigate(s.openMailedLink(t, developer, "verify-email")),
		waitForText("#signin-message", "Sign in to verify your email address"),
		chromedp.Location(&address),
		chromedp.SendKeys("signin-email", developer, chromedp.ByID),
		chromedp.SendKeys("signin-password", consolePassword, chromedp.ByID),
		chromedp.Click("signin-submit", chromedp.ByID),
		waitForText("#main", "No projects yet"),
	), "open the mailed link and sign in, which proves the address")
	require.NotContains(t, address, "token=", "the page must take the spent token out of its address")
}

// TestConsole_OwnerChangesTheLookAndTheWaysIn: the sections the server describes are drawn and saved like the others.
// What the owner changed reaches the project, a zero included, and the rest of the section stays.
func TestConsole_OwnerChangesTheLookAndTheWaysIn(t *testing.T) {
	s := startConsoleServer(t)
	owner := uniqueEmail("console-settings")
	_, token := s.account(t, s.developerKey, owner)
	secret := s.enrollTOTP(t, owner)
	ctx := newBrowser(t)
	require.NoError(t, chromedp.Run(ctx, s.signsInWithTwoSteps(t, owner, secret), makesProject("Acme Files")), "sign in and create a project")
	projectID := s.memberProjectID(t, owner)
	before := s.settings(t, projectID, token)

	const members = `//details[summary[normalize-space()="Default rule › Members"]]`
	require.NoError(t, chromedp.Run(ctx,
		clickButton("#sidebar", "Branding"),
		chromedp.SendKeys(`//label[normalize-space()="Name"]`+inField, "Acme Papers", chromedp.BySearch),
		saveCard("Name, look and sender"),
		waitForText("#main", "Saved"),
	), "give the project the name people see")
	require.NoError(t, chromedp.Run(ctx,
		clickButton("#sidebar", "Accounts"),
		chromedp.SendKeys(`//label[normalize-space()="Tenant apps"]`+inField, "0", chromedp.BySearch),
		chromedp.Click(members+`/summary`, chromedp.BySearch),
		chromedp.Click(members+`//label[normalize-space()="Two steps"]`+inField, chromedp.BySearch),
		saveCard("Ways in"),
		waitForText("#main", "Saved"),
	), "let companies add no apps of their own, and ask members for two steps")

	after := s.settings(t, projectID, token)
	require.Equal(t, "Acme Papers", settingAt(after, "look.name"))
	require.NotZero(t, settingAt(before, "ways.tenant_apps"))
	require.EqualValues(t, 0, settingAt(after, "ways.tenant_apps"))
	require.Equal(t, true, settingAt(after, "ways.default_rule.members.two_steps"))
	for _, same := range []string{"look.color", "ways.allowed", "ways.max_emails", "ways.default_rule.guests", "ways.times"} {
		require.Equal(t, settingAt(before, same), settingAt(after, same), "%s was not touched", same)
	}
}

// TestConsole_AsksForAFreshProof: a change too long after the sign-in asks for the password and a code on the page. Told
// not now, or answered wrong, the page keeps what was typed, and after the right answers the change goes through.
func TestConsole_AsksForAFreshProof(t *testing.T) {
	s := startConsoleServer(t)
	owner := uniqueEmail("console-proof")
	_, token := s.account(t, s.developerKey, owner)
	secret := s.enrollTOTP(t, owner)
	ctx := newBrowser(t)
	require.NoError(t, chromedp.Run(ctx,
		s.signsInWithTwoSteps(t, owner, secret), makesProject("Acme Files"),
		clickButton("#sidebar", "Branding"),
		chromedp.SendKeys(`//label[normalize-space()="Name"]`+inField, "Acme Papers", chromedp.BySearch),
	), "sign in, create a project, and type a new name for it")
	projectID := s.memberProjectID(t, owner)

	recent, is := settingAt(s.settings(t, projectID, token), "ways.times.recent_seconds").(float64)
	require.True(t, is)
	s.clock.goOn(time.Duration(recent)*time.Second + time.Minute)
	require.NoError(t, chromedp.Run(ctx,
		saveCard("Name, look and sender"),
		chromedp.WaitVisible("proof-password", chromedp.ByID),
		chromedp.WaitVisible("proof-code", chromedp.ByID),
		chromedp.Click("proof-cancel", chromedp.ByID),
		waitForText("#main", "Confirm that it is you"),
		saveCard("Name, look and sender"),
		chromedp.WaitVisible("proof-password", chromedp.ByID),
		chromedp.SendKeys("proof-password", "not "+consolePassword, chromedp.ByID),
		chromedp.SendKeys("proof-code", totpCodeAt(t, secret, s.clock.now()), chromedp.ByID),
		chromedp.Click("proof-submit", chromedp.ByID),
		waitForText("#proof-message", "That did not work"),
	), "be asked for both, say not now, and give a wrong password")
	require.NoError(t, chromedp.Run(ctx,
		chromedp.SendKeys("proof-password", consolePassword, chromedp.ByID),
		chromedp.Click("proof-submit", chromedp.ByID),
		waitForText("#main", "Saved"),
	), "give the right password beside the code that was typed")
}

// settings are a project's settings as its owner reads them.
func (s *consoleServer) settings(t *testing.T, projectID, token string) map[string]any {
	t.Helper()
	read, err := s.api.GetProjectSettings(context.Background(),
		with(&identitypb.GetProjectSettingsRequest{ProjectId: projectID}, signedIn(s.developerKey, token)))
	require.NoError(t, err)
	settings := map[string]any{}
	require.NoError(t, json.Unmarshal([]byte(read.Msg.GetSettingsJson()), &settings))
	return settings
}

// settingAt is what stands at a dotted path, and nil where nothing does.
func settingAt(settings map[string]any, path string) any {
	var found any = settings
	for _, step := range strings.Split(path, ".") {
		section, is := found.(map[string]any)
		if !is {
			return nil
		}
		found = section[step]
	}
	return found
}

// TestConsole_DeveloperResetsAForgottenPassword: a developer asks the page for
// a reset link, chooses a new password on the page the link opens, and signs
// in with it.
func TestConsole_DeveloperResetsAForgottenPassword(t *testing.T) {
	s := startConsoleServer(t)
	developer := uniqueEmail("console-reset")
	s.account(t, s.developerKey, developer)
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
