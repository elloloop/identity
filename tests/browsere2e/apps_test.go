//go:build browsere2e

package browsere2e

import (
	"context"
	"testing"
	"time"

	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/chromedp/kb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/apps/apppages"
)

// What the sign-in says that it is for.
const (
	appsSignIn     = "account to open your app."
	appsListSignIn = "account to see your apps."
)

// TestThePagesInABrowser goes through the pages as a person does: at the width of a small phone, by keyboard alone, and
// with every screen looked over for what would keep somebody from reading or using it. The service behind them is
// pagesHost, which answers from a few facts. What the whole service answers, and to whom, is held by its own tests.
func TestThePagesInABrowser(t *testing.T) {
	browser := newBrowser(t)

	t.Run("the project's own mark is shown, and its letter where the mark does not load", func(t *testing.T) {
		for _, down := range []bool{false, true} {
			h := newPagesHost(t)
			h.mark = "https://marks.example.com/mark.svg"
			p := newPagesTab(t, browser, pagesPhone)
			p.marks(h.mark, down)
			p.goes(h.app.URL + "/start")
			p.screen("Sign in to Example")
			if down {
				p.until(`document.querySelector('.brand .badge')?.textContent === 'E' && !document.querySelector('.brand img')`)
			} else {
				p.until(`document.querySelector('.brand img.mark')?.naturalWidth > 0`)
			}
			p.looksRight("the project's mark")
		}
	})

	t.Run("an app opens after a code, a second step and a yes", func(t *testing.T) {
		h := newPagesHost(t)
		p := newPagesTab(t, browser, pagesPhone)
		p.goes(h.app.URL + "/start")
		p.asksWho(appsSignIn)
		assert.Equal(t, h.pages.URL+apps.SignInPath+"?request_id=request-1", p.reads(`location.href`))
		p.types("Email address", pagesMember+kb.Enter)
		p.screen("Look at your email")
		p.says("We sent a code to •••@acme.example.")

		p.types("Code", "000000"+kb.Enter)
		p.until(`document.getElementById('wrong')?.textContent === 'That code is not right.'`)
		p.looksRight("a code that is not right")
		p.types("Code", pagesMailCode+kb.Enter)

		p.showsSecondStep()
		p.screen("Allow Reports?")
		p.says(pagesMember, "Who you are", "Your email address", "Nothing is shared until you choose Allow.")
		assert.Empty(t, h.noted(&h.brought), "the app hears nothing before the yes")
		p.press("Allow")
		p.arrives("Welcome to Reports")

		assert.Len(t, h.noted(&h.brought), 1)
		assert.Equal(t, []string{
			"GetLook", "FindWays", "FindWays", "StartProof", "FinishProof", "FinishProof",
			"GetOIDCAuthorization", "StartProof", "FinishProof", "GetOIDCAuthorization", "DecideOIDCAuthorization",
		}, h.noted(&h.called), "one step is asked after the other")
	})

	t.Run("somebody who has no password sets one by a link and goes on", func(t *testing.T) {
		h := newPagesHost(t)
		p := newPagesTab(t, browser, pagesPhone)
		p.goes(h.app.URL + "/start")
		p.signsIn(appsSignIn, pagesNewcomer)
		p.screen("One more step")
		p.press("Set a password")
		p.screen("Set a password")
		p.types("Email address", pagesMailbox+kb.Enter)
		p.until(`document.getElementById('wrong')?.textContent.startsWith('No link goes to this address')`)
		p.looksRight("an address that gets no link")
		p.types("Email address", pagesNewcomer+kb.Enter)
		p.screen("Look at your email")
		p.says("If " + pagesNewcomer + " is an address of your account, a link is on its way to it.")
		p.press("Continue")

		p.screen("One more step")
		p.press("Use your password")
		p.screen("Enter your password")
		p.types("Password", "another"+kb.Enter)
		p.until(`document.getElementById('wrong')?.textContent === 'That password is not right.'`)
		p.types("Password", pagesPassword+kb.Enter)
		p.screen("Allow Reports?")
	})

	t.Run("a sign-in elsewhere leaves no word of it in the address", func(t *testing.T) {
		h := newPagesHost(t)
		p := newPagesTab(t, browser, pagesPhone)
		p.goes(h.app.URL + "/start")
		p.asksWho(appsSignIn)
		p.press("Continue with Example ID")
		p.screen("One more step")
		assert.Equal(t, h.pages.URL+apps.SignInPath+"?request_id=request-1", p.reads(`location.href`))
		assert.NotContains(t, p.reads(`document.documentElement.outerHTML`), pagesOneTime)
		assert.Equal(t, "0", p.reads(`sessionStorage.length`), "the note of what was asked for is read once")
	})

	t.Run("an answer that nobody here asked for signs nobody in", func(t *testing.T) {
		h := newPagesHost(t)
		p := newPagesTab(t, browser, pagesPhone)
		p.goes(h.pages.URL + h.asks() + "&code=" + pagesOneTime + "&state=planted")
		p.screen("This request is over")
		assert.Equal(t, h.pages.URL+apps.SignInPath, p.reads(`location.href`))
		assert.NotContains(t, h.noted(&h.called), "FinishProof")
	})

	t.Run("a stranger reads that they have no access, and never to what", func(t *testing.T) {
		h := newPagesHost(t)
		p := newPagesTab(t, browser, pagesPhone)
		p.goes(h.app.URL + "/start")
		p.signsIn(appsSignIn, pagesStranger)
		p.screen("You have no access to this app")
		p.says(pagesStranger)
		page := p.reads(`document.title + location.href + document.documentElement.outerHTML`)
		assert.NotContains(t, page, "Reports")
		assert.NotContains(t, page, "Acme")
		assert.Empty(t, h.noted(&h.brought), "the app is not told that they came")
	})

	t.Run("somebody else on the same page is judged anew", func(t *testing.T) {
		h := newPagesHost(t)
		p := newPagesTab(t, browser, pagesPhone)
		p.goes(h.app.URL + "/start")
		p.signsIn(appsSignIn, pagesStranger)
		p.screen("You have no access to this app")
		p.press(pagesAnother)
		p.signsIn(appsSignIn, pagesMember)
		p.showsSecondStep()
		p.screen("Allow Reports?")
		p.says(pagesMember)
		assert.Equal(t, []string{pagesStranger, pagesMember, pagesMember}, h.noted(&h.judged))
	})

	t.Run("a request that runs out while the page is open says so, and offers the app's start", func(t *testing.T) {
		h := newPagesHost(t)
		h.runsOutIn(time.Second)
		p := newPagesTab(t, browser, pagesPhone)
		p.goes(h.app.URL + "/start")
		p.signsIn(appsSignIn, pagesMember)
		p.screen("This request is over")
		p.says("Nothing was shared with the app.")

		h.runsOutIn(0)
		p.press("Open Reports again")
		p.signsIn(appsSignIn, pagesMember)
		p.screen("One more step")
	})

	t.Run("the list shows a tile for each app, and opens one", func(t *testing.T) {
		h := newPagesHost(t)
		p := newPagesTab(t, browser, pagesPhone)
		p.goes(h.pages.URL + apppages.AppsPath)
		p.signsIn(appsListSignIn, pagesStranger)
		p.screen("Your apps")
		p.says("There is no app for this account yet.")
		assert.Equal(t, "0", p.reads(`document.querySelectorAll('a.row').length`))

		p.press(pagesAnother)
		p.signsIn(appsListSignIn, pagesMember)
		p.screen("Your apps")
		assert.Equal(t, "2", p.reads(`document.querySelectorAll('a.row').length`))
		p.says("Status", "Acme", "Reports", "You are Editor", "Asks for your authenticator app")
		p.press("Reports You are Editor Asks for your authenticator app")
		p.until(`location.pathname === ` + pagesQuoted(apps.SignInPath))
		p.asksWho(appsSignIn)
	})

	t.Run("the pages that only say something, or ask one thing", func(t *testing.T) {
		h := newPagesHost(t)
		p := newPagesTab(t, browser, pagesPhone)
		for _, page := range []struct{ at, title, says string }{
			{apps.SignedOutPath, "You are signed out", "You can close this page."},
			// The page writes the first letter large, so it is left out here.
			{"/problem", "This did not work", "his request is over; start again from the app"},
			{"/asks", "Sign out?", "Reports asked to end your sign-in."},
		} {
			p.goes(h.pages.URL + page.at)
			p.arrives(page.title)
			p.says(page.says)
			p.looksRight(page.title)
		}
		p.press("Sign out")
		p.arrives("You left Reports")

		p.do("running no script", emulation.SetScriptExecutionDisabled(true))
		p.goes(h.pages.URL + "/posts")
		p.arrives("Opening the app")
		p.looksRight("Opening the app")
		p.press("Continue")
		p.arrives("Welcome to Reports")
		p.do("running scripts again", emulation.SetScriptExecutionDisabled(false))
		p.reads(`location.assign(` + pagesQuoted(h.pages.URL+"/posts") + `)`)
		require.Eventually(t, func() bool { return len(h.noted(&h.brought)) == 2 }, pagesPatience, pagesTick, "the page posts itself")
		p.arrives("Welcome to Reports")
		assert.Equal(t, []string{pagesOneTime, pagesOneTime}, h.noted(&h.brought), "by the button, and by itself")
	})
}

// TestAnAppIsSetUpInTheConsole adds an app to a project, says who opens it, and changes it, by keyboard alone, and
// finds each part of the form by the words that a person reads.
func TestAnAppIsSetUpInTheConsole(t *testing.T) {
	s := startConsoleServer(t)
	owner := uniqueEmail("console-app-owner")
	s.account(t, s.developerKey, owner)
	secret := s.enrollTOTP(t, owner)
	p := newPagesTab(t, newBrowser(t), pagesDesk)
	p.do("signing in and making a project", s.signsInWithTwoSteps(t, owner, secret), makesProject("Example"))
	projectID := s.memberProjectID(t, owner)
	pagesOpenApps(t, s, projectID)

	p.press("Apps")
	p.shows("Nobody opens this app until a line says who.")
	p.types("Name people see when they sign in", "Dashboards")
	p.types("Redirect URIs, one per line", "https://dash.example.com/login")

	const starts = "Where the app starts (optional)"
	p.types(starts, "http://dash.example.com/")
	p.press("Add application")
	p.until(`document.querySelector('[aria-invalid="true"]')`)
	assert.Equal(t, starts, p.reads(pagesNames+` return named(document.querySelector('[aria-invalid="true"]')); })()`))
	assert.Contains(t,
		p.reads(`document.querySelector('[aria-invalid="true"]').getAttribute('aria-describedby').split(' ').map((id) => document.getElementById(id).textContent).join(' ')`),
		"https address on a host, with its port, that a return address of the app names", "the service's own sentence is beside the field")
	p.types(starts, "https://dash.example.com/")

	p.press("Add a line")
	p.chooses("Line 1, who", "Everyone")
	p.types("Line 1, what they are there (optional)", "Viewer")
	p.press("Add a line")
	p.chooses("Line 2, who", "Admins and owners")
	p.types("Line 2, what they are there (optional)", "Admin")
	p.press("Move line 2 up")
	p.press("Add a line")
	p.press("Take line 3 away")
	p.press("Add application")

	p.until(`document.getElementById('secret-dialog').open`)
	shown := p.reads(`[...document.querySelectorAll('#secret-values code')].at(-1).textContent`)
	require.NotEmpty(t, shown)
	p.reads(`(navigator.clipboard.writeText = async (text) => { window.copied = text; })`)
	p.press("Copy secret")
	p.until(`window.copied`)
	assert.Equal(t, shown, p.reads(`window.copied`))
	p.press("I have copied it")
	p.until(`!document.getElementById('secret-dialog').open`)
	assert.NotContains(t, p.reads(`document.documentElement.outerHTML`), shown, "the secret is shown once")

	app := pagesOnlyApp(t, s, projectID)
	lines := app.GetSettings().GetApp().GetAccess()
	require.Len(t, lines, 2)
	assert.Equal(t, "admin", lines[0].GetLeastRole(), "the strongest line stands first")
	assert.Equal(t, "Admin", lines[0].GetAppRole())
	assert.True(t, lines[1].GetEveryone())
	assert.Equal(t, "Viewer", lines[1].GetAppRole())

	// The list says how each app learns that a session ended. One that nobody opened yet did nothing of the kind. Three
	// more stand in the next answer as the service writes those that did.
	p.shows("it would keep somebody who left")
	p.reads(pagesMoreApps)
	p.press("Edit")
	p.press("Save application")
	for name, how := range map[string]string{"First": "told", "Second": "asks", "Third": "renews"} {
		p.until(`[...document.querySelectorAll('#main li, #main tr')].some((row) => row.innerText.includes(` + pagesQuoted(name) + `) && row.innerText.toLowerCase().includes(` + pagesQuoted(how) + `))`)
	}
	assert.Equal(t, "1", p.reads(`document.getElementById('main').innerText.split('it would keep somebody who left').length - 1`))

	app = pagesOnlyApp(t, s, projectID)
	p.press("Edit")
	app.GetSettings().Name = "Dashboards of somebody else"
	_, err := s.api.AdminUpdateOIDCClient(context.Background(), with(&identitypb.AdminUpdateOIDCClientRequest{
		ProjectId: projectID, ClientId: app.GetClientId(), ExpectedRevision: app.GetRevision(), Settings: app.GetSettings(),
	}, s.staff(t)))
	require.NoError(t, err)
	p.types("Name people see when they sign in", "Dashboards of ours")
	p.press("Save application")
	p.shows("he app changed; read it again")
	assert.Equal(t, "true", p.reads(`[...document.querySelectorAll('input')].some((one) => one.value === 'Dashboards of ours')`), "what was typed is kept")
	assert.Equal(t, "Dashboards of somebody else", pagesOnlyApp(t, s, projectID).GetSettings().GetName())
}

// shows waits until the console's page has a text on it.
func (p *pagesTab) shows(text string) {
	p.t.Helper()
	p.until(`document.getElementById('main').innerText.includes(` + pagesQuoted(text) + `)`)
}

// pagesMoreApps adds three apps to every list that the page reads from here on.
const pagesMoreApps = `((real) => {
  window.fetch = async (...asked) => {
    const answer = await real(...asked);
    if (!String(asked[0]).endsWith('/ListProjectOIDCClients')) return answer;
    const said = await answer.json();
    const [app] = said.clients;
    for (const [name, closesBy] of [['First', 'told'], ['Second', 'asks'], ['Third', 'renews']]) {
      said.clients.push({ ...app, clientId: app.clientId + name, settings: { ...app.settings, name }, status: { closesBy } });
    }
    return new Response(JSON.stringify(said), { status: answer.status, headers: { 'Content-Type': 'application/json' } });
  };
})(window.fetch)`

// pagesOpenApps lets a project sign its people in to other apps.
func pagesOpenApps(t *testing.T, s *consoleServer, projectID string) {
	t.Helper()
	s.set(t, s.staff(t), projectID, map[string]any{"oidc_provider.enabled": true})
}

// pagesOnlyApp returns the one app of a project, as its operator reads it.
func pagesOnlyApp(t *testing.T, s *consoleServer, projectID string) *identitypb.OIDCClient {
	t.Helper()
	list, err := s.api.AdminListOIDCClients(context.Background(), with(&identitypb.AdminListOIDCClientsRequest{ProjectId: projectID}, s.staff(t)))
	require.NoError(t, err)
	require.Len(t, list.Msg.GetClients(), 1)
	return list.Msg.GetClients()[0]
}
