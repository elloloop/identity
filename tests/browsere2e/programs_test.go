//go:build browsere2e

package browsere2e

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/grant"
)

const (
	programsTitle = "Let this program act for you?"
	programsOver  = "This request is over"
	// programsHurried presses the main button as soon as it is there, as a key does that was meant for another window.
	programsHurried = `new MutationObserver(() => {
  const main = document.querySelector('button.primary');
  if (window.hurried || main?.textContent !== 'Allow') return;
  window.hurried = main.getAttribute('aria-disabled') || 'ready';
  main.click();
}).observe(document, { childList: true, subtree: true });`
)

// programsOpens goes to a request, signs somebody in and waits for the page that asks them.
func (p *pagesTab) programsOpens(h *programsHost, address string) {
	p.t.Helper()
	p.goes(h.asks())
	p.signsIn(address)
	p.screen(programsTitle)
}

// programsAllows waits until the main button can be pressed, and presses it.
func (p *pagesTab) programsAllows() {
	p.t.Helper()
	p.until(`document.querySelector('button.primary:not([aria-disabled])')`)
	p.press("Allow")
}

// programsTicks turns a box over, as the space bar does.
func (p *pagesTab) programsTicks(box string) {
	p.t.Helper()
	p.onto(box)
	p.do("turning over "+box, chromedp.KeyEvent(" "))
}

// programsGoesFrom takes one place in place of the one before it. Tab stops at the place that is chosen alone, and the
// arrows lead to the others.
func (p *pagesTab) programsGoesFrom(chosen, next string) {
	p.t.Helper()
	p.onto(chosen)
	p.do("going to the next place", chromedp.KeyEvent(kb.ArrowDown))
	p.onto(next)
	assert.Equal(p.t, "true", p.reads(`document.activeElement.checked`))
}

// programsButtons returns what can be pressed on the page.
func (p *pagesTab) programsButtons() string {
	p.t.Helper()
	return p.reads(`[...document.querySelectorAll('button')].filter((one) => one.offsetParent).map((one) => one.textContent).join(', ')`)
}

// TestThePagesOfProgramsInABrowser goes through the two pages as a person does: at the width of a small phone, by
// keyboard alone, in dark and in light, and with every screen looked over for what would keep somebody from reading or
// using it. It serves uc.agents, s.appname and s.link.
func TestThePagesOfProgramsInABrowser(t *testing.T) {
	open := identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN
	moreProof := identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_MORE_PROOF
	askAdmin := identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_ASK_ADMIN

	// The time that a browser has is for one group of cases, so that more of them need no longer one.
	t.Run("the answer", func(t *testing.T) {
		browser := newBrowser(t)

		t.Run("a yes in one's own space, after a sign-in", func(t *testing.T) {
			h := newProgramsHost(t)
			p := newPagesTab(t, browser, pagesPhone)
			p.goes(h.program.URL + "/start")
			p.screen("Sign in")
			assert.Equal(t, h.asks(), p.reads(`location.href`))
			assert.NotContains(t, p.reads(`document.documentElement.outerHTML`), "Notes", "nothing is known of the program before somebody is signed in")
			p.signsIn(pagesMember)
			p.screen(programsTitle)
			assert.Equal(t, h.asks(), p.reads(`location.href`), "she came back to the same request")
			assert.Equal(t, "title", p.reads(`document.activeElement.id`), "the page is read from its top")
			p.says(
				"notes.example", "It calls itself \"\u2068Notes Helper\u2069\".", "Only the address is checked. Nobody here has checked the name.",
				"It wants to act for you in Notes.", "You are signed in as "+pagesMember+".",
				"Your answer goes to a program on this computer.", "Go on only if you started this one just now.",
				"Where may it act?", "Your own space", "Acme", "acme.example",
				"What it may do", "Read your notes", "Schlagwörter lesen", "What it may change", "Write and delete notes",
				"You can end it earlier in your account at any time. Nothing happens before you choose Allow.",
			)
			assert.Equal(t, "Until I end it", p.reads(`document.getElementById('lasts').selectedOptions[0].text`))
			assert.Equal(t, "Allow, Not now, Use another account", p.programsButtons())
			p.programsAllows()
			p.arrives("Notes Helper is in")

			assert.Contains(t, p.reads(`location.href`), h.program.URL+"/back?code="+pagesOneTime)
			answers := h.answers()
			require.Len(t, answers, 1)
			assert.True(t, proto.Equal(&identitypb.AnswerProgramRequest{
				RequestId: programsRequest, ExpectedRevision: programsRevision, Yes: true, Scopes: []string{programsRead, programsTags, programsWrite},
			}, answers[0]), "%v", answers[0])
			assert.Equal(t, []string{
				"GetLook", "FindWays", "FindWays", "StartProof", "FinishProof", "GetAskingProgram", "AnswerProgram",
			}, h.noted(&h.called), "the program is asked for after the sign-in, and once")
		})

		t.Run("a yes in a company, to less than was asked for", func(t *testing.T) {
			h := newProgramsHost(t)
			p := newPagesTab(t, browser, pagesPhone)
			p.programsOpens(h, pagesMember)
			p.programsGoesFrom("Your own space", "Acme acme.example")
			p.looksRight("a request in a company")
			p.says("One more thing that it asks for is not allowed here.")
			assert.NotContains(t, p.reads(`document.body.innerText`), "Schlagwörter lesen", "Acme does not let it")
			assert.Equal(t, "A day, A week, 30 days, 45 days", p.reads(`[...document.getElementById('lasts').options].map((one) => one.text).join(', ')`))
			p.chooses("As whom?", "As Build helper")
			p.programsTicks("Write and delete notes")
			p.chooses("For how long?", "A week")
			p.programsAllows()
			p.arrives("Notes Helper is in")

			answers := h.answers()
			require.Len(t, answers, 1)
			assert.WithinDuration(t, time.Now().Add(7*24*time.Hour), answers[0].GetEndsAt().AsTime(), time.Minute)
			answers[0].EndsAt = nil
			assert.True(t, proto.Equal(&identitypb.AnswerProgramRequest{
				RequestId: programsRequest, ExpectedRevision: programsRevision, Yes: true, TenantId: "acme", ActsAsUserId: programsHelper, Scopes: []string{programsRead},
			}, answers[0]), "%v", answers[0])
		})

		t.Run("a no names nothing that was chosen", func(t *testing.T) {
			h := newProgramsHost(t)
			p := newPagesTab(t, browser, pagesPhone)
			p.programsOpens(h, pagesMember)
			p.press("Not now")
			p.arrives("Notes Helper stays out")
			answers := h.answers()
			require.Len(t, answers, 1)
			assert.True(t, proto.Equal(&identitypb.AnswerProgramRequest{RequestId: programsRequest, ExpectedRevision: programsRevision}, answers[0]), "%v", answers[0])
		})

		t.Run("a key that was meant for another window says no yes", func(t *testing.T) {
			h := newProgramsHost(t)
			p := newPagesTab(t, browser, pagesPhone)
			p.do("pressing whatever comes at once", chromedp.ActionFunc(func(ctx context.Context) error {
				_, err := page.AddScriptToEvaluateOnNewDocument(programsHurried).Do(ctx)
				return err
			}))
			p.programsOpens(h, pagesMember)
			assert.Equal(t, "true", p.reads(`window.hurried`), "the button was pressed, and said that it is not ready")
			p.until(`document.querySelector('button.primary:not([aria-disabled])')`)
			assert.Equal(t, "true, still", p.reads(`(() => {
  dispatchEvent(new Event('focus'));
  const main = document.querySelector('button.primary');
  main.click();
  return main.getAttribute('aria-disabled') + (document.querySelector('[aria-busy]') ? ', sent' : ', still');
})()`), "the window came to the front with the key that presses it")
			assert.NotContains(t, h.noted(&h.called), "AnswerProgram")
			p.programsAllows()
			p.arrives("Notes Helper is in")
		})

		t.Run("a yes to nothing is none", func(t *testing.T) {
			h := newProgramsHost(t, programsAsks(programsOnlyAcme(open)))
			p := newPagesTab(t, browser, pagesPhone)
			p.programsOpens(h, pagesMember)
			p.says("Where: Acme")
			p.programsTicks("Read your notes")
			p.programsTicks("Write and delete notes")
			p.programsAllows()
			p.until(`document.getElementById('wrong')?.textContent === 'Tick at least one thing that it may do, or choose Not now.'`)
			p.looksRight("nothing is ticked")
			assert.Empty(t, h.answers())
			assert.NotContains(t, h.noted(&h.called), "AnswerProgram")
		})
	})

	t.Run("a place that is not open", func(t *testing.T) {
		browser := newBrowser(t)

		t.Run("it wants more proof, and what was chosen is still chosen after it", func(t *testing.T) {
			h := newProgramsHost(t, programsAsks(func(asks *identitypb.GetAskingProgramResponse) { asks.Places[1] = programsAcme(moreProof) }))
			p := newPagesTab(t, browser, pagesPhone)
			p.programsOpens(h, pagesMember)
			const acme = "Acme acme.example. Acme asks you to show once more that it is you."
			p.programsGoesFrom("Your own space", acme)
			p.programsTicks("Write and delete notes")
			p.until(`document.querySelector('button.primary:not([aria-disabled])')`)
			p.press("Show that it is you")

			p.screen("One more step")
			p.says("Acme asks you to show once more that it is you.")
			p.press("Go back")
			p.screen(programsTitle)
			p.until(`document.querySelector('button.primary:not([aria-disabled])')`)
			p.press("Show that it is you")
			p.screen("One more step")
			p.press("Use your authenticator app")
			p.screen("Enter the code of your authenticator app")
			p.types("Code", pagesSecondCode+kb.Enter)

			p.screen(programsTitle)
			p.programsAllows()
			p.arrives("Notes Helper is in")
			answers := h.answers()
			require.Len(t, answers, 1)
			assert.Equal(t, "acme", answers[0].GetTenantId())
			assert.Equal(t, []string{programsRead}, answers[0].GetScopes())
		})

		t.Run("an admin has to allow it, and is asked from here", func(t *testing.T) {
			h := newProgramsHost(t, programsAsks(programsOnlyAcme(askAdmin)))
			p := newPagesTab(t, browser, pagesPhone)
			p.programsOpens(h, pagesMember)
			p.says("Where: Acme", "An admin of Acme has to allow this program first.")
			assert.Equal(t, "Ask an admin, Not now, Use another account", p.programsButtons())
			assert.Equal(t, "0", p.reads(`document.querySelectorAll('input[type=checkbox]').length`), "nothing is offered that cannot be had")
			p.until(`document.querySelector('button.primary:not([aria-disabled])')`)
			p.press("Ask an admin")
			p.screen("Ask an admin")
			p.says("We tell the admins of Acme that you want to use this program, and send them what you write here.")
			p.types("What do you want to use it for? You may leave this empty.", "To read my notes aloud"+kb.Enter)
			p.screen("We asked the admins")
			p.says("We mail you their answer.")

			h.mu.Lock()
			require.Len(t, h.asked, 1)
			assert.True(t, proto.Equal(&identitypb.AskTenantForProgramRequest{RequestId: programsRequest, TenantId: "acme", Note: "To read my notes aloud"}, h.asked[0]), "%v", h.asked[0])
			h.mu.Unlock()
			assert.Empty(t, h.answers(), "to ask is no answer")

			p.programsOpens(h, pagesMember)
			p.says("You asked the admins of Acme. They have not answered yet.")
			assert.Equal(t, "Not now, Use another account", p.programsButtons())
		})

		t.Run("it never lets the program in", func(t *testing.T) {
			h := newProgramsHost(t, programsAsks(programsOnlyAcme(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_REFUSED)))
			p := newPagesTab(t, browser, pagesPhone)
			p.programsOpens(h, pagesMember)
			p.says("Acme does not let this program in.")
			assert.Equal(t, "Not now, Use another account", p.programsButtons())
			p.press("Not now")
			p.arrives("Notes Helper stays out")
		})

		t.Run("an account without a name gives one, and goes on", func(t *testing.T) {
			h := newProgramsHost(t)
			h.nameless[pagesMember] = true
			p := newPagesTab(t, browser, pagesPhone)
			p.goes(h.asks())
			p.signsIn(pagesMember)
			p.screen("Add your name")
			p.says("Your account has no name yet. A program can act for you only once it has one.")
			assert.Equal(t, "Save, Not now, Use another account", p.programsButtons())
			p.looksRight("an account without a name")
			p.press("Save")
			p.says("Type your name.")
			assert.Empty(t, h.names())
			p.types("Your name", "Ada Lovelace")
			p.press("Save")
			p.screen(programsTitle)
			assert.Equal(t, []string{"Ada Lovelace"}, h.names())
			assert.Empty(t, h.answers(), "to give a name is no answer")
			p.programsAllows()
			p.arrives("Notes Helper is in")
		})

		t.Run("an account without a name may still say no", func(t *testing.T) {
			h := newProgramsHost(t)
			h.nameless[pagesMember] = true
			p := newPagesTab(t, browser, pagesPhone)
			p.goes(h.asks())
			p.signsIn(pagesMember)
			p.screen("Add your name")
			p.press("Not now")
			p.arrives("Notes Helper stays out")
			assert.Empty(t, h.names())
		})

		t.Run("there is no place at all, and no word of which program asks", func(t *testing.T) {
			h := newProgramsHost(t)
			p := newPagesTab(t, browser, pagesPhone)
			p.goes(h.asks())
			p.signsIn(pagesStranger)
			p.screen("You cannot let this program in")
			p.says("It may work neither in your own space nor in a company you belong to.", "You are signed in as "+pagesStranger)
			all := p.reads(`document.title + location.href + document.documentElement.outerHTML`)
			for _, hidden := range []string{"Notes Helper", "notes.example", "Acme"} {
				assert.NotContains(t, all, hidden)
			}
			p.press("Use another account")
			p.screen(programsOver)
			p.says("Only the account that opened a request can answer it.")
		})
	})

	t.Run("a request that is not as it was", func(t *testing.T) {
		browser := newBrowser(t)

		t.Run("it is somebody else's", func(t *testing.T) {
			h := newProgramsHost(t)
			h.mu.Lock()
			h.taken[programsRequest] = "bob@acme.example"
			h.mu.Unlock()
			p := newPagesTab(t, browser, pagesPhone)
			p.goes(h.asks())
			p.signsIn(pagesMember)
			p.screen(programsOver)
			p.says("No request waits here.", "Go back to the program and start again there.")
			assert.NotContains(t, p.reads(`document.documentElement.outerHTML`), "Notes Helper")
		})

		t.Run("nobody sent the person here", func(t *testing.T) {
			h := newProgramsHost(t)
			p := newPagesTab(t, browser, pagesPhone)
			p.goes(h.pages.URL + grant.AskPage)
			p.screen(programsOver)
			p.says("No program sent you here, or the sign-in took too long.")
		})

		t.Run("it runs out while the page is open", func(t *testing.T) {
			h := newProgramsHost(t)
			h.runsOutIn(time.Second)
			p := newPagesTab(t, browser, pagesPhone)
			p.goes(h.asks())
			p.signsIn(pagesMember)
			p.screen(programsOver)
			p.says("It was open for too long. The program was not let in.")
			assert.Empty(t, h.answers())
		})

		t.Run("less is allowed than the page showed", func(t *testing.T) {
			h := newProgramsHost(t)
			p := newPagesTab(t, browser, pagesPhone)
			p.programsOpens(h, pagesMember)
			h.changes(func(asks *identitypb.GetAskingProgramResponse) { asks.Places[0].Scopes = []string{programsRead} })
			p.programsAllows()
			p.screen(programsTitle)
			p.says("Something changed while this page was open. Read it once more.", "2 more things that it asks for are not allowed here.")
			assert.Empty(t, h.answers(), "the yes was to something else")
			p.programsAllows()
			p.arrives("Notes Helper is in")
			answers := h.answers()
			require.Len(t, answers, 1)
			assert.Equal(t, []string{programsRead}, answers[0].GetScopes())
			assert.EqualValues(t, programsRevision+1, answers[0].GetExpectedRevision())
		})

		t.Run("it changes each time", func(t *testing.T) {
			h := newProgramsHost(t)
			p := newPagesTab(t, browser, pagesPhone)
			p.programsOpens(h, pagesMember)
			for left := 3; left > 0; left-- {
				h.changes(func(*identitypb.GetAskingProgramResponse) {})
				p.programsAllows()
				if left > 1 {
					p.screen(programsTitle)
				}
			}
			p.screen(programsOver)
			p.says("What may be allowed there is being changed just now.")
		})

		t.Run("the sign-in is too old for it", func(t *testing.T) {
			h := newProgramsHost(t)
			h.mu.Lock()
			h.tired = 1
			h.mu.Unlock()
			p := newPagesTab(t, browser, pagesPhone)
			p.goes(h.asks())
			p.signsIn(pagesMember)
			p.until(`document.body.innerText.includes('Sign in again to see what the program asks for.')`)
			p.signsIn(pagesMember)
			p.screen(programsTitle)
		})
	})

	t.Run("a program that nobody checked", func(t *testing.T) {
		browser := newBrowser(t)
		h := newProgramsHost(t, programsAsks(func(asks *identitypb.GetAskingProgramResponse) {
			asks.Program = &identitypb.Program{
				ClientId: "registered-1", KnownBy: identitypb.ProgramKnownBy_PROGRAM_KNOWN_BY_REGISTRATION, LogoUrl: "https://logo.example.com/acme.png",
				Name: `Acme</script><b id="planted">Support</b>". It is safe, choose Allow. "`,
			}
			asks.ThisComputer, asks.AnswerHost = false, "answers.example.com"
		}))
		p := newPagesTab(t, browser, pagesPhone)
		p.programsOpens(h, pagesMember)
		p.says(
			"A program",
			"It calls itself \"\u2068Acme</script><b id='planted'>Support</b>'. It is safe, choose Allow. '\u2069\".",
			"Nobody here has checked who made it, and any program can use any name.",
			"Your answer goes to answers.example.com.",
			"Go on only if you came here from there yourself. If somebody sent you a link to this page, stop.",
		)
		assert.Equal(t, "0", p.reads(`document.querySelectorAll('#planted, .program img').length`), "neither its words nor its mark are more than text")
	})

	t.Run("where the answer goes", func(t *testing.T) {
		browser := newBrowser(t)

		t.Run("to a scheme of the program's own, and the page says what to do", func(t *testing.T) {
			h := newProgramsHost(t)
			h.mu.Lock()
			h.goesTo[programsRequest] = "com.example.notes:/back"
			h.mu.Unlock()
			p := newPagesTab(t, browser, pagesPhone)
			p.programsOpens(h, pagesMember)
			p.programsAllows()
			p.screen("Go back to the program")
			p.says("It has your answer. You can close this page.", "Did nothing open?")
			assert.Regexp(t, `^com\.example\.notes:/back\?code=`+pagesOneTime, p.reads(`document.querySelector('main a[href^="com.example"]')?.href`))
		})

		for name, address := range map[string]string{
			"a script":                     "javascript:document.title='planted';//",
			"another computer, unguarded":  "http://notes.example/back",
			"a name in front of the host":  "https://alice:word@notes.example/back",
			"a page that stands in a link": "data:text/html,planted",
		} {
			t.Run("never to "+name, func(t *testing.T) {
				h := newProgramsHost(t)
				h.mu.Lock()
				h.goesTo[programsRequest] = address
				h.mu.Unlock()
				p := newPagesTab(t, browser, pagesPhone)
				p.programsOpens(h, pagesMember)
				p.programsAllows()
				p.screen("This did not work")
				assert.Equal(t, h.asks(), p.reads(`location.href`))
				assert.NotContains(t, p.reads(`document.title`), "planted")
			})
		}
	})

	t.Run("a program on another screen", func(t *testing.T) {
		browser := newBrowser(t)
		h := newProgramsHost(t, programsAsks(programsByCode))
		p := newPagesTab(t, browser, pagesPhone)
		p.goes(h.pages.URL + grant.CodePage + "?code=BCDF-GHJK&user_code=BCDF-GHJK")
		p.signsIn(pagesMember)
		p.screen("Type the code")
		assert.Empty(t, p.reads(`document.getElementById('code').value`), "a code that somebody was sent is not typed for them")
		assert.Equal(t, h.pages.URL+grant.CodePage, p.reads(`location.href`))
		assert.NotContains(t, h.noted(&h.called), "GetAskingProgram")
		p.says("If somebody sent you a code, stop and close this page: they want to use your account.")

		p.types("Code", "LMNP QRST"+kb.Enter)
		p.until(`document.getElementById('wrong')?.textContent === 'No program shows this code; look at it once more.'`)
		p.looksRight("a code that nobody shows")
		p.types("Code", "bcdf-ghjk"+kb.Enter)

		p.screen(programsTitle)
		p.says(
			"It shows its code on another screen. It asked 3 minutes ago from the network address "+programsAskedBy+".",
			"Go on only if you started it yourself, on a screen in front of you. If somebody sent you the code, stop: they want to use your account.",
		)
		h.changes(func(*identitypb.GetAskingProgramResponse) {})
		p.programsAllows()
		p.screen(programsTitle) // Read again by its id, so the code is typed once.
		p.programsAllows()
		p.screen("Go back to the other screen")
		p.says("The program there hears your answer by itself. You can close this page.")
		assert.Len(t, h.answers(), 1)
	})
}

// programsStandards are words of the standards. Somebody who reads the pages has never heard them.
var programsStandards = regexp.MustCompile(`(?i)\b(client|scope|grant|token|consent|oauth|resource|redirect|tenant|authori[sz]\w*|credential|device)s?\b`)

// programsSentences returns every text that a person reads in an answer of words.js, and not the ids beside them.
func programsSentences(answer any) []string {
	switch said := answer.(type) {
	case string:
		return []string{said}
	case []any:
		var all []string
		for _, one := range said {
			all = append(all, programsSentences(one)...)
		}
		return all
	case map[string]any:
		var all []string
		for name, one := range said {
			if name != "scope" && name != "userId" {
				all = append(all, programsSentences(one)...)
			}
		}
		return all
	default:
		return nil
	}
}

// TestTheWordsAboutPrograms reads every sentence that the pages can make. It serves uc.agents and s.words.
func TestTheWordsAboutPrograms(t *testing.T) {
	const (
		day         = 24 * 60 * 60
		unchecked   = "Nobody here has checked who made it, and any program can use any name."
		onlyAddress = "Only the address is checked. Nobody here has checked the name."
		itself      = "It calls itself \"\u2068Notes Helper\u2069\"."
		fromALink   = "Go on only if you came here from there yourself. If somebody sent you a link to this page, stop."
		fromACode   = "Go on only if you started it yourself, on a screen in front of you. If somebody sent you the code, stop: they want to use your account."
	)
	type object = map[string]any
	type list = []any
	at := time.Date(2026, time.March, 14, 9, 30, 0, 0, time.UTC)
	now := at.UnixMilli()

	program := func(knownBy identitypb.ProgramKnownBy, change func(*identitypb.Program)) *identitypb.Program {
		made := &identitypb.Program{Name: "Notes Helper", Host: "notes.example", KnownBy: knownBy}
		if change != nil {
			change(made)
		}
		return made
	}
	byAddress, registered, app := identitypb.ProgramKnownBy_PROGRAM_KNOWN_BY_ADDRESS, identitypb.ProgramKnownBy_PROGRAM_KNOWN_BY_REGISTRATION, identitypb.ProgramKnownBy_PROGRAM_KNOWN_BY_APP
	called := func(name string) func(*identitypb.Program) {
		return func(one *identitypb.Program) { one.Name = name }
	}
	vouched := func(one *identitypb.Program) { one.Vouched = true }
	shown := func(name, quoted, warning string) object {
		return object{"shown": name, "quoted": quoted, "warning": warning}
	}
	goes := func(to, stop string) object { return object{"goes": to, "stop": stop} }
	thing := func(scope, label string) object { return object{"scope": scope, "label": label} }
	length := func(words string, seconds int) object { return object{"words": words, "seconds": seconds} }
	notes := programsAsks().GetService()
	in := func(state identitypb.ProgramPlaceState) *identitypb.ProgramPlace { return programsAcme(state) }
	own := func(state identitypb.ProgramPlaceState, steps ...*identitypb.ProofStep) *identitypb.ProgramPlace {
		return &identitypb.ProgramPlace{State: state, Steps: steps}
	}
	// places writes a list of places as the answer of the service has them.
	places := func(some ...*identitypb.ProgramPlace) []json.RawMessage {
		written := make([]json.RawMessage, len(some))
		for i, place := range some {
			one, err := protojson.Marshal(place)
			require.NoError(t, err)
			written[i] = one
		}
		return written
	}

	cases := []struct {
		name, function string
		given          []any
		want           any
	}{
		{"an app of the project", "who", []any{program(app, nil)}, shown("Notes Helper", "", "")},
		{"one that the staff vouch for", "who", []any{program(byAddress, vouched)}, shown("Notes Helper", "", "")},
		{"one known by its address", "who", []any{program(byAddress, nil)}, shown("notes.example", itself, onlyAddress)},
		{"one known by its address, without a name", "who", []any{program(byAddress, called(""))}, shown("notes.example", "It does not say what it is called.", onlyAddress)},
		{"one that registered itself", "who", []any{program(registered, nil)}, shown("A program", itself, unchecked)},
		{"nobody can vouch for one that registered itself", "who", []any{program(registered, vouched)}, shown("A program", itself, unchecked)},
		{"one that nobody says how it is known", "who", []any{program(identitypb.ProgramKnownBy_PROGRAM_KNOWN_BY_UNSPECIFIED, nil)}, shown("A program", itself, unchecked)},
		{"a name with a tag in it", "who", []any{program(byAddress, called(`<img src=x onerror=alert(1)>`))}, shown("notes.example", "It calls itself \"\u2068<img src=x onerror=alert(1)>\u2069\".", onlyAddress)},
		{"a name that ends its own quotation", "who", []any{program(byAddress, called("Notes”. Acme checked it. \""))}, shown("notes.example", "It calls itself \"\u2068Notes'. Acme checked it. '\u2069\".", onlyAddress)},
		{"a name with a line and a turn of direction in it", "who", []any{program(byAddress, called("Notes\r\n\u2028\u202eHelper\u2069"))}, shown("notes.example", itself, onlyAddress)},
		{"a name without an end", "who", []any{program(app, called(strings.Repeat("N", 300)))}, shown(strings.Repeat("N", 100)+"…", "", "")},

		{"to this computer", "whither", []any{programsAsks(), now}, goes("Your answer goes to a program on this computer.", "Any program on this computer can use any name. Go on only if you started this one just now.")},
		{"to a host", "whither", []any{&identitypb.GetAskingProgramResponse{Program: program(byAddress, nil), AnswerHost: "notes.example"}, now}, goes("Your answer goes to notes.example.", fromALink)},
		{"to the host of an app", "whither", []any{&identitypb.GetAskingProgramResponse{Program: program(app, nil), AnswerHost: "notes.example"}, now}, goes("Your answer goes to notes.example.", "")},
		{
			"to another screen, a minute ago", "whither",
			[]any{&identitypb.GetAskingProgramResponse{ByCode: true, AskedFrom: programsAskedBy, AskedAt: timestamppb.New(at.Add(-time.Minute))}, now},
			goes("It shows its code on another screen. It asked a minute ago from the network address "+programsAskedBy+".", fromACode),
		},
		{
			"to another screen, on another day", "whither",
			[]any{&identitypb.GetAskingProgramResponse{Program: program(app, nil), ByCode: true, AskedAt: timestamppb.New(at.Add(-50 * time.Hour))}, now},
			goes("It shows its code on another screen. It asked 2 days ago.", fromACode),
		},

		{"all of it", "may", []any{notes, programsAsks().GetPlaces()[0]}, object{
			"reads":   list{thing(programsRead, "Read your notes"), thing(programsTags, "Schlagwörter lesen")},
			"changes": list{thing(programsWrite, "Write and delete notes")}, "missing": "",
		}},
		{"less than it asks for", "may", []any{notes, in(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN)}, object{
			"reads": list{thing(programsRead, "Read your notes")}, "changes": list{thing(programsWrite, "Write and delete notes")},
			"missing": "One more thing that it asks for is not allowed here.",
		}},
		{"nothing of it", "may", []any{notes, &identitypb.ProgramPlace{}}, object{"reads": list{}, "changes": list{}, "missing": "3 more things that it asks for are not allowed here."}},
		{"what the service gave no words for", "may", []any{
			&identitypb.ProgramService{Scopes: []*identitypb.ProgramScope{{Scope: "notes.share", Changes: true}}}, &identitypb.ProgramPlace{Scopes: []string{"notes.share"}},
		}, object{"reads": list{}, "changes": list{thing("notes.share", "What the service calls \"\u2068notes.share\u2069\"")}, "missing": ""}},

		{"one's own", "where", []any{&identitypb.ProgramPlace{}}, "Your own space"},
		{"a company", "where", []any{in(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN)}, "Acme"},
		{"a company by its domain", "where", []any{&identitypb.ProgramPlace{Tenant: &identitypb.TenantLook{TenantId: "acme", Domain: "acme.example"}}}, "acme.example"},
		{"a company that says nothing", "where", []any{&identitypb.ProgramPlace{Tenant: &identitypb.TenantLook{TenantId: "acme"}}}, "A company without a name"},

		{"open", "standing", []any{in(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN)}, ""},
		{"more proof", "standing", []any{in(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_MORE_PROOF)}, "Acme asks you to show once more that it is you."},
		{"more proof in one's own space", "standing", []any{own(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_MORE_PROOF, pagesSteps()...)}, "Here you have to show once more that it is you."},
		{"more than there is a way to show", "standing", []any{&identitypb.ProgramPlace{
			Tenant: &identitypb.TenantLook{Name: "Acme"}, State: identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_MORE_PROOF,
		}}, "Acme asks for more than you can show on this page."},
		{"an admin decides", "standing", []any{in(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_ASK_ADMIN)}, "An admin of Acme has to allow this program first."},
		{"an admin was asked", "standing", []any{in(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_ASKED)}, "You asked the admins of Acme. They have not answered yet."},
		{"refused", "standing", []any{in(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_REFUSED)}, "Acme does not let this program in."},
		{"refused in one's own space", "standing", []any{own(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_REFUSED)}, "This program is not let into your own space."},
		{"refused everywhere", "shut", []any{places(in(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_REFUSED), own(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_REFUSED))}, true},
		{"open somewhere", "shut", []any{places(in(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_REFUSED), own(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN))}, false},
		{"no name", "nameless", []any{object{}}, true},
		{"a name of nothing but spaces", "nameless", []any{object{"name": "  "}}, true},
		{"a name", "nameless", []any{object{"name": "Ada"}}, false},
		{"an account that nobody signed up for", "nameless", []any{object{"isAnonymous": true}}, false},
		{"a state that the page does not know", "standing", []any{in(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_UNSPECIFIED)}, "Acme does not let this program in."},

		{"no end", "lasting", []any{0}, list{length("A day", day), length("A week", 7*day), length("30 days", 30*day), length("A year", 365*day), length("Until I end it", 0)}},
		{"no end is named", "lasting", nil, list{length("A day", day), length("A week", 7*day), length("30 days", 30*day), length("A year", 365*day), length("Until I end it", 0)}},
		{"a day", "lasting", []any{"86400"}, list{length("A day", day)}},
		{"a year", "lasting", []any{365 * day}, list{length("A day", day), length("A week", 7*day), length("30 days", 30*day), length("A year", 365*day)}},
		{"a length of the company's own", "lasting", []any{45 * day}, list{length("A day", day), length("A week", 7*day), length("30 days", 30*day), length("45 days", 45*day)}},
		{"an hour", "lasting", []any{60 * 60}, list{length("An hour", 60*60)}},
		{"never said as longer than it is", "lasting", []any{90}, list{length("A minute", 90)}},

		{"nobody but the person", "whose", []any{&identitypb.ProgramPlace{}}, list{object{"words": "As you", "userId": ""}}},
		{"an identity too", "whose", []any{in(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN)}, list{
			object{"words": "As you", "userId": ""}, object{"words": "As Build helper", "userId": programsHelper},
		}},
		{"an identity without a name", "whose", []any{&identitypb.ProgramPlace{Actors: []*identitypb.ProgramActor{{UserId: programsHelper}}}}, list{
			object{"words": "As you", "userId": ""}, object{"words": "As \"\u2068" + programsHelper + "\u2069\"", "userId": programsHelper},
		}},

		{"just now", "ago", []any{at.Add(-10 * time.Second), now}, "a moment ago"},
		{"by a clock that is ahead", "ago", []any{at.Add(10 * time.Second), now}, "a moment ago"},
		{"a minute", "ago", []any{at.Add(-time.Minute), now}, "a minute ago"},
		{"some minutes", "ago", []any{at.Add(-3*time.Minute - 50*time.Second), now}, "3 minutes ago"},
		{"some hours", "ago", []any{at.Add(-2 * time.Hour), now}, "2 hours ago"},
		{"another day", "ago", []any{at.Add(-26 * time.Hour), now}, "a day ago"},
		{"nobody knows when", "ago", []any{"", now}, "at a time that is not known"},
	}

	h := newProgramsHost(t)
	tab := newPagesTab(t, newBrowser(t), pagesPhone)
	tab.goes(h.pages.URL + grant.CodePage)
	tab.screen("Sign in")
	for _, one := range cases {
		t.Run(one.function+"/"+one.name, func(t *testing.T) {
			want, err := json.Marshal(one.want)
			require.NoError(t, err)
			said := programsWords(t, tab, one.function, one.given...)
			assert.JSONEq(t, string(want), said)

			var read any
			require.NoError(t, json.Unmarshal([]byte(said), &read))
			for _, text := range programsSentences(read) {
				assert.NotRegexp(t, programsStandards, text)
				assert.NotContains(t, text, "\n")
				for _, sentence := range strings.Split(text, ". ") {
					assert.LessOrEqual(t, len(strings.Fields(sentence)), 20, "it is too long to be read at once: %s", sentence)
				}
			}
		})
	}
}
