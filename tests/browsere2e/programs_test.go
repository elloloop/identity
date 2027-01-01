//go:build browsere2e

package browsere2e

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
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
	programsSignIn = "account to connect a program."
	programsTitle  = "notes.example wants to access your Notes account"
	programsOver   = "This request is over"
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
	p.signsIn(programsSignIn, address)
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

// programsOwn is the name of the place that is chosen at first.
const programsOwn = "Your own space Only what is yours"

// programsGoesFrom takes one place in place of the one before it. Tab stops at the place that is chosen alone, and the
// arrows lead to the others.
func (p *pagesTab) programsGoesFrom(chosen, next string) {
	p.t.Helper()
	p.onto(chosen)
	p.do("going to the next place", chromedp.KeyEvent(kb.ArrowDown))
	p.onto(next)
	assert.Equal(p.t, "true", p.reads(`document.activeElement.checked`))
}

// programsMany asks for so many things that only read and so many that change something, in one's own space and in Acme.
func programsMany(reads, changes int) func(*identitypb.GetAskingProgramResponse) {
	return func(asks *identitypb.GetAskingProgramResponse) {
		asks.Service.Scopes = nil
		var names []string
		add := func(scope, label string, changes bool) {
			asks.Service.Scopes = append(asks.Service.Scopes, &identitypb.ProgramScope{Scope: scope, Label: label, Changes: changes})
			names = append(names, scope)
		}
		for i := range reads {
			add(fmt.Sprintf("shelf.read.%d", i), fmt.Sprintf("Read shelf %d", i), false)
		}
		for i := range changes {
			add(fmt.Sprintf("shelf.change.%d", i), fmt.Sprintf("Change shelf %d", i), true)
		}
		for _, place := range asks.GetPlaces() {
			place.Scopes = names
		}
	}
}

const (
	// programsStops says when somebody has to stop, and programsLast reads what stands with the buttons.
	programsStops = "If somebody sent you a link to this page and you did not start this yourself, cancel."
	programsLast  = `document.querySelector('.actions > p').innerText`
	// programsRoom is how much of the height of what there is to decide can be seen at once: that of the list where it
	// scrolls inside the card, and else what the buttons leave of the window.
	programsRoom = `(() => {
  const list = document.querySelector('.flow');
  const buttons = document.querySelector('.actions');
  if (getComputedStyle(list).overflowY === 'auto') return list.clientHeight;
  return innerHeight - (getComputedStyle(buttons).position === 'sticky' ? buttons.offsetHeight : 0);
})()`
	// programsRowAbove says that the first permission is in view above the buttons, wherever those are.
	programsRowAbove = `(() => {
  const row = document.querySelector('input[type=checkbox]').closest('.line').getBoundingClientRect();
  return row.top >= 0 && row.bottom <= Math.min(innerHeight, document.querySelector('.actions').getBoundingClientRect().top);
})()`
	programsMainInView = `(() => {
  const at = document.querySelector('button.primary').getBoundingClientRect();
  return at.top >= 0 && at.bottom <= innerHeight && at.left >= 0 && at.right <= innerWidth;
})()`
)

// programsResizes changes the window, and waits until the page has taken its new shape.
func (p *pagesTab) programsResizes(size [2]int64) {
	p.t.Helper()
	p.do("changing the window", chromedp.EmulateViewport(size[0], size[1]))
	p.until(fmt.Sprintf(`innerWidth === %d && innerHeight === %d`, size[0], size[1]))
	p.programsSettles()
}

// programsSettles waits until the page has drawn what it knows by now: its shape is worked out while it draws.
func (p *pagesTab) programsSettles() {
	p.t.Helper()
	p.reads(`window.settled = false, requestAnimationFrame(() => requestAnimationFrame(() => { window.settled = true; })), ''`)
	p.until(`window.settled`)
}

// programsMeets scrolls to the first permission, after which the buttons are in view with it, and back to the top.
func (p *pagesTab) programsMeets() {
	p.t.Helper()
	p.reads(`document.querySelector('input[type=checkbox]').scrollIntoView({ block: 'center' }), ''`)
	p.until(programsRowAbove + ` && ` + programsMainInView)
	p.reads(`document.querySelector('.flow').scrollTop = 0, scrollTo(0, 0), ''`)
	p.until(`scrollY === 0 && ` + programsMainInView)
}

// programsReached counts the elements that somebody who scrolls gets to see, with nothing over them, out of all.
func programsReached(selector string) string {
	return `((all) => {
  const seen = all.filter((one) => {
    one.scrollIntoView({ block: 'center' });
    const box = one.getBoundingClientRect();
    const top = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
    return top !== null && (one === top || one.contains(top));
  });
  document.querySelector('.flow').scrollTop = 0;
  scrollTo(0, 0);
  return seen.length + ' of ' + all.length;
})([...document.querySelectorAll(` + pagesQuoted(selector) + `)])`
}

// programsButtons returns what can be pressed on the page.
func (p *pagesTab) programsButtons() string {
	p.t.Helper()
	return p.reads(pagesNames + `return [...document.querySelectorAll('button')].filter((one) => one.offsetParent).map(named).join(', '); })()`)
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
			p.asksWho(programsSignIn)
			assert.Equal(t, h.asks(), p.reads(`location.href`))
			assert.NotContains(t, p.reads(`document.documentElement.outerHTML`), "Notes", "nothing is known of the program before somebody is signed in")
			p.signsIn(programsSignIn, pagesMember)
			p.screen(programsTitle)
			assert.Equal(t, h.asks(), p.reads(`location.href`), "she came back to the same request")
			assert.Equal(t, "title", p.reads(`document.activeElement.id`), "the page is read from its top")
			p.says(
				"It calls itself “\u2068Notes Helper\u2069”. Nobody here has checked that name.", pagesMember,
				"Any program on this computer can use any name.", "You then go back to a program on this computer.", programsStops,
				"WHERE IT ACTS", "Your own space", "Only what is yours", "Acme", "acme.example",
				"Only in the one you choose. Connect it again for another.",
				"IT CAN CHANGE · 1", "Write and delete notes", "IT CAN READ · 2", "Read your notes", "Schlagwörter lesen",
				"You can end this at any time in your Notes account.",
			)
			assert.Equal(t, "Until I end it", p.reads(`document.getElementById('lasts').selectedOptions[0].text`))
			assert.Equal(t, pagesAnother+", Cancel, Allow", p.programsButtons())
			assert.Equal(t, pagesAnother, p.reads(`document.querySelector('.account button').textContent`), "its text alone has the words apart too")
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
			p.programsGoesFrom(programsOwn, "Acme acme.example")
			p.looksRight("a request in a company")
			p.says("One more thing that it asks for is not allowed here.")
			assert.NotContains(t, p.reads(`document.body.innerText`), "Schlagwörter lesen", "Acme does not let it")
			assert.Equal(t, "A day, A week, 30 days, 45 days", p.reads(`[...document.getElementById('lasts').options].map((one) => one.text).join(', ')`))
			p.chooses("As whom", "As Build helper")
			p.programsTicks("Write and delete notes")
			p.chooses("For how long", "A week")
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
			p.press("Cancel")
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

		for _, many := range []struct{ reads, changes int }{{4, 5}, {12, 11}} {
			t.Run(fmt.Sprintf("every one of %d permissions is on the page, and what is ticked is what is sent", many.reads+many.changes), func(t *testing.T) {
				h := newProgramsHost(t, programsAsks(programsMany(many.reads, many.changes)))
				p := newPagesTab(t, browser, pagesPhone)
				p.programsOpens(h, pagesMember)
				assert.Equal(t, fmt.Sprintf("It can change · %d, It can read · %d", many.changes, many.reads),
					p.reads(`[...document.querySelectorAll('legend')].map((one) => one.textContent).filter((one) => one.startsWith('It can')).join(', ')`),
					"how much there is stands over each group, and what changes something comes first")
				for _, size := range [][2]int64{{pagesPhone, pagesTall}, {1280, 860}} {
					p.programsResizes(size)
					p.looksRight(fmt.Sprintf("a long list at %d", size[0]))
					assert.Equal(t, strconv.Itoa(many.reads+many.changes)+" of "+strconv.Itoa(many.reads+many.changes), p.reads(programsReached("input[type=checkbox]")), "at %d", size[0])
				}
				const unwanted = "Change shelf 4"
				p.programsTicks(unwanted)
				ticked := p.reads(`[...document.querySelectorAll('input[type=checkbox]:checked')].map((one) => one.name).sort().join(' ')`)
				assert.Len(t, strings.Fields(ticked), many.reads+many.changes-1)
				assert.NotContains(t, strings.Fields(ticked), "shelf.change.4")
				p.programsAllows()
				p.arrives("Notes Helper is in")
				answers := h.answers()
				require.Len(t, answers, 1)
				assert.ElementsMatch(t, strings.Fields(ticked), answers[0].GetScopes())
			})
		}

		t.Run("the exact names of what is asked for can be read, by whoever opens them", func(t *testing.T) {
			p := newPagesTab(t, browser, pagesPhone)
			p.programsOpens(newProgramsHost(t), pagesMember)
			names := []string{programsRead, programsTags, programsWrite}
			for _, name := range names {
				assert.NotContains(t, p.reads(`document.body.innerText`), name)
			}
			p.press("Details")
			p.until(`document.querySelector('details').open`)
			p.says(append(names, "The exact names of what it asks for:")...)
			p.looksRight("the exact names")
			p.programsTicks("Read your notes")
			assert.Equal(t, "true", p.reads(`document.querySelector('details').open`), "it stays as it was left")
		})

		t.Run("it holds in a narrow window, zoomed in on, and from right to left", func(t *testing.T) {
			p := newPagesTab(t, browser, 320)
			p.programsOpens(newProgramsHost(t), pagesMember)
			for _, direction := range []string{"rtl", "ltr"} {
				p.reads(`document.documentElement.dir = ` + pagesQuoted(direction))
				// 640 by 430 is what a zoom of 200% leaves of a window of 1280 by 860.
				for _, size := range [][2]int64{{320, 640}, {640, 430}, {1280, 860}} {
					p.programsResizes(size)
					p.looksRight(fmt.Sprintf("%s at %d", direction, size[0]))
					p.programsMeets()
				}
			}
		})

		t.Run("an ordinary request fits the window of a small laptop, and a longer one fades out", func(t *testing.T) {
			ordinary := func(asks *identitypb.GetAskingProgramResponse) {
				other := programsAcme(open)
				other.Tenant = &identitypb.TenantLook{TenantId: "northwind", Name: "Northwind", Domain: "northwind.example"}
				asks.Places = append(asks.Places, other)
				asks.ThisComputer, asks.AnswerHost = false, asks.Program.Host
				programsMany(3, 3)(asks)
			}
			for _, one := range []struct {
				name string
				asks func(*identitypb.GetAskingProgramResponse)
				long bool
			}{{"six permissions and three places", ordinary, false}, {"23 permissions", programsMany(12, 11), true}} {
				p := newPagesTab(t, browser, pagesPhone)
				p.programsOpens(newProgramsHost(t, programsAsks(one.asks)), pagesMember)
				p.programsResizes([2]int64{1280, 860})
				p.looksRight(one.name)
				p.says("Nobody here has checked that name.", programsStops)
				// How much of the list is cut depends on the font, so a little of it is let pass.
				const slack = 80.0
				over, err := strconv.ParseFloat(p.reads(`[...document.querySelectorAll('.flow > .part')].at(-1).getBoundingClientRect().bottom - document.querySelector('.flow').getBoundingClientRect().bottom`), 64)
				require.NoError(t, err)
				assert.Equal(t, one.long, over > slack, "%s: %v pixels do not fit", one.name, over)
				assert.Equal(t, "true", p.reads(`((list) => (list.scrollHeight > list.clientHeight) === (getComputedStyle(list).maskImage !== 'none'))(document.querySelector('.flow'))`), "it fades out where something is cut, and only there: %s", one.name)
				assert.Equal(t, "true", p.reads(`document.documentElement.scrollHeight <= innerHeight`), one.name)
				assert.Equal(t, "true", p.reads(programsMainInView), one.name)
				count := p.reads(`document.querySelectorAll('.flow input').length`)
				assert.Equal(t, count+" of "+count, p.reads(programsReached(".flow input")), one.name)
			}
		})

		t.Run("in no window is there a yes without room for the list", func(t *testing.T) {
			h := newProgramsHost(t, programsAsks(programsMany(12, 11), func(asks *identitypb.GetAskingProgramResponse) {
				asks.Program.Name = strings.Repeat("Notes and more ", 7)[:100]
				asks.Places[1].Tenant.Name = "The Northern and Western Cooperative Society of Printers, Bookbinders and Allied Trades"
			}))
			p := newPagesTab(t, browser, pagesPhone)
			p.goes(h.asks())
			p.signsIn(programsSignIn, pagesMember)
			p.until(`document.getElementById('lasts')`)
			// 640 by 430 is what a zoom of 200% leaves of a window of 1280 by 860.
			for _, size := range [][2]int64{{600, 560}, {500, 600}, {640, 430}, {pagesPhone, 568}, {844, 390}, {1024, 600}, {1280, 720}, {1280, 860}} {
				at := fmt.Sprintf("%d by %d", size[0], size[1])
				p.programsResizes(size)
				p.looksRight(at)
				room, err := strconv.ParseFloat(p.reads(programsRoom), 64)
				require.NoError(t, err)
				assert.GreaterOrEqual(t, room, 144.0, "the list has room for four rows, %s", at)
				assert.Equal(t, "23 of 23", p.reads(programsReached("input[type=checkbox]")), at)
				assert.Equal(t, "2 of 2", p.reads(programsReached("input[type=radio]")), at)
				assert.Equal(t, "1 of 1", p.reads(programsReached("#lasts")), at)
				assert.Equal(t, "1 of 1", p.reads(programsReached("button.primary")), at)
				if size[1] >= 430 {
					p.programsMeets()
				}
			}
		})

		t.Run("the buttons stay in view only once the first permission was", func(t *testing.T) {
			const (
				sticks = `getComputedStyle(document.querySelector('.actions')).position === 'sticky'`
				// room says that the first permission is above where the buttons are when they stay in view.
				room = `document.querySelector('input[type=checkbox]').closest('.line').getBoundingClientRect().bottom <= innerHeight - document.querySelector('.actions').offsetHeight`
			)
			stranger := func(asks *identitypb.GetAskingProgramResponse) {
				asks.Program = &identitypb.Program{
					ClientId: "registered-1", KnownBy: identitypb.ProgramKnownBy_PROGRAM_KNOWN_BY_REGISTRATION,
					Name: strings.Repeat("Notes and more ", 7)[:100],
				}
			}
			for _, one := range []struct {
				size   [2]int64
				change func(*identitypb.GetAskingProgramResponse)
				room   string // Empty where that depends on the font.
			}{
				{[2]int64{390, 568}, stranger, ""},
				{[2]int64{pagesPhone, 568}, stranger, ""},
				{[2]int64{pagesPhone, 480}, stranger, "false"},
				{[2]int64{390, 1000}, func(*identitypb.GetAskingProgramResponse) {}, "true"},
			} {
				at := fmt.Sprintf("%d by %d", one.size[0], one.size[1])
				p := newPagesTab(t, browser, one.size[0])
				p.programsResizes(one.size)
				p.goes(newProgramsHost(t, programsAsks(programsMany(12, 11), one.change)).asks())
				p.signsIn(programsSignIn, pagesMember)
				p.until(`document.getElementById('lasts')`)
				p.programsSettles()

				had := p.reads(room)
				if one.room != "" {
					assert.Equal(t, one.room, had, "room for the first permission, %s", at)
				}
				assert.Equal(t, had, p.reads(sticks), "the buttons stay in view if there is room for the first permission above them, %s", at)
				assert.Equal(t, had, p.reads(programsMainInView), "there is no yes before a permission was in view, %s", at)
				p.looksRight(at)

				p.programsMeets()
				assert.Equal(t, "true", p.reads(sticks), "they stay from then on, %s", at)
				p.looksRight(at + ", scrolled")
			}
		})

		t.Run("a yes to nothing is none", func(t *testing.T) {
			h := newProgramsHost(t, programsAsks(programsOnlyAcme(open)))
			p := newPagesTab(t, browser, pagesPhone)
			p.programsOpens(h, pagesMember)
			p.says("WHERE IT ACTS", "Acme", "Only there, and in no other company.")
			assert.Equal(t, "0", p.reads(`document.querySelectorAll('input[type=radio]').length`), "there is nothing to choose")
			p.programsTicks("Read your notes")
			p.programsTicks("Write and delete notes")
			p.programsAllows()
			p.until(`document.getElementById('wrong')?.textContent === 'Choose at least one thing that it may do, or choose Cancel.'`)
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
			const acme = "Acme acme.example Acme asks you to show again that it is you."
			p.programsGoesFrom(programsOwn, acme)
			p.programsTicks("Write and delete notes")
			p.until(`document.querySelector('button.primary:not([aria-disabled])')`)
			p.press("Show that it is you")

			p.screen("One more step")
			p.says("Acme asks you to show again that it is you.")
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
			p.says("WHERE IT WANTS TO ACT", "Acme", "An admin of Acme has to allow this program first.")
			assert.NotContains(t, p.reads(`document.body.innerText`), "Only there", "it does not act there yet")
			assert.Equal(t, pagesAnother+", Cancel, Ask an admin", p.programsButtons())
			assert.Equal(t, "0", p.reads(`document.querySelectorAll('input[type=checkbox]').length`), "nothing is offered that cannot be had")
			p.until(`document.querySelector('button.primary:not([aria-disabled])')`)
			p.press("Ask an admin")
			p.screen("Ask an admin")
			p.says("We tell the admins of Acme that you want to use this program.", "We send them what you write here.")
			p.types("Why do you need it? (Optional)", "To read my notes aloud"+kb.Enter)
			p.screen("We asked the admins")
			p.says("We email you their answer.")

			h.mu.Lock()
			require.Len(t, h.asked, 1)
			assert.True(t, proto.Equal(&identitypb.AskTenantForProgramRequest{RequestId: programsRequest, TenantId: "acme", Note: "To read my notes aloud"}, h.asked[0]), "%v", h.asked[0])
			h.mu.Unlock()
			assert.Empty(t, h.answers(), "to ask is no answer")

			p.programsOpens(h, pagesMember)
			p.says("You asked the admins of Acme. They have not answered yet. We email you when they do.")
			assert.Equal(t, pagesAnother+", Cancel", p.programsButtons())
		})

		t.Run("it never lets the program in", func(t *testing.T) {
			h := newProgramsHost(t, programsAsks(programsOnlyAcme(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_REFUSED)))
			p := newPagesTab(t, browser, pagesPhone)
			p.programsOpens(h, pagesMember)
			p.says("Acme does not let this program in. If you need it, ask an admin there.")
			assert.Equal(t, pagesAnother+", Cancel", p.programsButtons())
			p.press("Cancel")
			p.arrives("Notes Helper stays out")
		})

		t.Run("an account without a name gives one, and goes on", func(t *testing.T) {
			h := newProgramsHost(t)
			h.nameless[pagesMember] = true
			p := newPagesTab(t, browser, pagesPhone)
			p.goes(h.asks())
			p.signsIn(programsSignIn, pagesMember)
			p.screen("Add your name first")
			p.says("A program can act for you only once your account has a name.")
			assert.Equal(t, pagesAnother+", Cancel, Save", p.programsButtons())
			p.looksRight("an account without a name")
			p.press("Save")
			p.says("Enter your name.")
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
			p.signsIn(programsSignIn, pagesMember)
			p.screen("Add your name first")
			p.press("Cancel")
			p.arrives("Notes Helper stays out")
			assert.Empty(t, h.names())
		})

		t.Run("there is no place at all, and no word of which program asks", func(t *testing.T) {
			h := newProgramsHost(t)
			p := newPagesTab(t, browser, pagesPhone)
			p.goes(h.asks())
			p.signsIn(programsSignIn, pagesStranger)
			p.screen("You cannot connect this program")
			p.says("It is not allowed in your own space, nor in a company you belong to.", pagesStranger)
			all := p.reads(`document.title + location.href + document.documentElement.outerHTML`)
			for _, hidden := range []string{"Notes Helper", "notes.example", "Acme"} {
				assert.NotContains(t, all, hidden)
			}
			p.press(pagesAnother)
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
			p.signsIn(programsSignIn, pagesMember)
			p.screen(programsOver)
			p.says("It was answered already, it ran out, or another account opened it.", "Go back to the program and start again there.")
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
			p.signsIn(programsSignIn, pagesMember)
			p.screen(programsOver)
			p.says("It was open for too long, so nothing was connected.")
			assert.Empty(t, h.answers())
		})

		t.Run("less is allowed than the page showed", func(t *testing.T) {
			h := newProgramsHost(t)
			p := newPagesTab(t, browser, pagesPhone)
			p.programsOpens(h, pagesMember)
			h.changes(func(asks *identitypb.GetAskingProgramResponse) { asks.Places[0].Scopes = []string{programsRead} })
			p.programsAllows()
			p.screen(programsTitle)
			p.says("Something changed while this page was open. Read it again.", "2 more things that it asks for are not allowed here.")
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
			p.signsIn(programsSignIn, pagesMember)
			p.until(`document.body.innerText.includes('Sign in again to see what the program asks for.')`)
			p.signsIn(programsSignIn, pagesMember)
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
		p.goes(h.asks())
		p.signsIn(programsSignIn, pagesMember)
		p.screen("An unknown program wants to access your Notes account")
		p.says(
			"It calls itself “\u2068Acme</script><b id='planted'>Support</b>'. It is safe, choose Allow. '\u2069”.",
			"Nobody has checked who made it, and any program can use any name.",
			"You then go back to answers.example.com.",
			programsStops,
		)
		assert.Equal(t, "0", p.reads(`document.querySelectorAll('#planted, .joined img').length`), "neither its words nor its mark are more than text")
	})

	t.Run("a host that is nobody's names no project", func(t *testing.T) {
		browser := newBrowser(t)
		apps, programs := newPagesHost(t), newProgramsHost(t)
		for _, one := range []struct {
			name, address, why, after string
			at                        *pagesHost
		}{
			{"for an app", apps.app.URL + "/start", appsSignIn, "One more step", apps},
			{"for a program", programs.asks(), programsSignIn, programsTitle, programs.pagesHost},
		} {
			t.Run(one.name, func(t *testing.T) {
				one.at.mu.Lock()
				one.at.nobodys = true
				one.at.mu.Unlock()
				p := newPagesTab(t, browser, pagesPhone)
				named := func() string { // Example ID is a site to sign in with, and no project.
					return p.reads(`(document.title + ' ' + document.body.innerText + ' ' + document.getElementById('foot').innerHTML).replaceAll('Example ID', '')`)
				}
				p.goes(one.address)
				p.until(`document.getElementById('title') && document.body.innerText.includes(` + pagesQuoted(one.why) + `)`)
				assert.Equal(t, "Sign in", p.reads(`document.getElementById('title').textContent`))
				assert.NotRegexp(t, `Example|example\.com`, named())
				p.types("Email address", pagesMember+kb.Enter)
				p.screen("Look at your email")
				p.types("Code", pagesMailCode+kb.Enter)
				p.screen(one.after)
				assert.NotRegexp(t, `Example|example\.com`, named(), "nor does the page of a request")
				assert.Contains(t, one.at.noted(&one.at.called), "GetLook")
			})
		}
	})

	t.Run("a program that took somebody else's name", func(t *testing.T) {
		browser := newBrowser(t)
		took := func(asks *identitypb.GetAskingProgramResponse) {
			asks.Program.Name, asks.Program.LogoUrl = "Acme Security Check", "https://logo.example.com/acme.png"
			asks.ThisComputer, asks.AnswerHost = false, "notes.example"
		}
		back := "You then go back to notes.example."

		t.Run("goes by its address, and its name is said to be nobody's word but its own", func(t *testing.T) {
			h := newProgramsHost(t, programsAsks(took))
			p := newPagesTab(t, browser, pagesPhone)
			p.programsOpens(h, pagesMember)
			assert.Equal(t, "It calls itself “\u2068Acme Security Check\u2069”. Nobody here has checked that name.", p.reads(`document.querySelector('.care').innerText.trim()`))
			assert.Equal(t, back+" "+programsStops, p.reads(programsLast), "it stands above the buttons, and no scrolling takes it away")
			assert.Equal(t, "0", p.reads(`document.querySelectorAll('.joined img').length`), "its mark could be somebody else's too")
			assert.Equal(t, "N", p.reads(`document.querySelector('.joined > .badge').innerText`))
		})

		for name, state := range map[string]identitypb.ProgramPlaceState{
			"an admin has to allow": askAdmin, "an admin was asked": identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_ASKED, "more proof is asked for": moreProof,
		} {
			t.Run("and that stands there too where "+name, func(t *testing.T) {
				h := newProgramsHost(t, programsAsks(took, programsOnlyAcme(state)))
				p := newPagesTab(t, browser, pagesPhone)
				p.programsOpens(h, pagesMember)
				assert.Equal(t, back+" "+programsStops, p.reads(programsLast))
			})
		}

		t.Run("and one that is vouched for goes by its name", func(t *testing.T) {
			h := newProgramsHost(t, programsAsks(took, func(asks *identitypb.GetAskingProgramResponse) { asks.Program.Vouched = true }))
			p := newPagesTab(t, browser, pagesPhone)
			p.goes(h.asks())
			p.signsIn(programsSignIn, pagesMember)
			p.screen("Acme Security Check wants to access your Notes account")
			assert.Equal(t, "0", p.reads(`document.querySelectorAll('.care').length`))
			assert.Equal(t, back, p.reads(programsLast))
		})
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
			p.screen("Connected")
			p.says("Go back to notes.example.", "You can close this page.", "Did nothing open?")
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
		p.signsIn(programsSignIn, pagesMember)
		p.screen("Enter the code")
		assert.Empty(t, p.reads(`document.getElementById('code').value`), "a code that somebody was sent is not typed for them")
		assert.Equal(t, h.pages.URL+grant.CodePage, p.reads(`location.href`))
		assert.NotContains(t, h.noted(&h.called), "GetAskingProgram")
		p.says("If somebody sent you a code, close this page: they want to use your account.")

		p.types("Code", "LMNP QRST"+kb.Enter)
		p.until(`document.getElementById('wrong')?.textContent === 'No program shows this code; look at it once more.'`)
		p.looksRight("a code that nobody shows")
		p.types("Code", "bcdf-ghjk"+kb.Enter)

		p.screen(programsTitle)
		p.says(
			"It asked 3 minutes ago, from the network address "+programsAskedBy+".", "Allow it only if you started it yourself, on a screen in front of you.",
			"You then go back to your other screen. If somebody sent you the code, cancel: they want to use your account.",
		)
		h.changes(func(*identitypb.GetAskingProgramResponse) {})
		p.programsAllows()
		p.screen(programsTitle) // Read again by its id, so the code is typed once.
		p.programsAllows()
		p.screen("Connected")
		p.says("Go back to your other screen. The program continues there.", "You can close this page.")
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
		day        = 24 * 60 * 60
		unchecked  = "Nobody has checked who made it, and any program can use any name."
		open       = identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN
		chooses    = "Only in the one you choose. Connect it again for another."
		wants      = " wants to access your Notes account"
		unknown    = "An unknown program"
		quoted     = "“\u2068Notes Helper\u2069”"
		itself     = "It calls itself " + quoted + "."
		notChecked = " Nobody here has checked that name."
		screen     = "You then go back to your other screen."
		inFront    = "Allow it only if you started it yourself, on a screen in front of you."
		fromACode  = "If somebody sent you the code, cancel: they want to use your account."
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
	shown := func(name, title, host string, vouched bool, warning ...any) object {
		return object{"name": name, "title": title + wants, "wants": wants, "host": host, "vouched": vouched, "warning": append(list{}, warning...)}
	}
	unnamed := func(calls string) object { return shown("the program", unknown, "", false, calls, unchecked) }
	addressed := func(calls string) object {
		return shown("notes.example", "notes.example", "notes.example", false, calls)
	}
	which := func(title, only string) object { return object{"title": title, "only": only} }
	goes := func(to, stop string, warning ...any) object {
		return object{"goes": to, "stop": stop, "warning": append(list{}, warning...)}
	}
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
		{"an app of the project", "who", []any{program(app, nil), "Notes"}, shown("Notes Helper", "Notes Helper", "notes.example", true)},
		{"one that the staff vouch for", "who", []any{program(byAddress, vouched), "Notes"}, shown("Notes Helper", "Notes Helper", "notes.example", true)},
		{"one known by its address", "who", []any{program(byAddress, nil), "Notes"}, addressed(itself + notChecked)},
		{"one known by its address, without a name", "who", []any{program(byAddress, called("")), "Notes"}, addressed("It does not say what it is called.")},
		{"one that registered itself", "who", []any{program(registered, nil), "Notes"}, unnamed(itself)},
		{"one that registered itself, without a name", "who", []any{program(registered, called("")), "Notes"}, unnamed("It does not say what it is called.")},
		{"nobody can vouch for one that registered itself", "who", []any{program(registered, vouched), "Notes"}, unnamed(itself)},
		{"one that nobody says how it is known", "who", []any{program(identitypb.ProgramKnownBy_PROGRAM_KNOWN_BY_UNSPECIFIED, nil), "Notes"}, unnamed(itself)},
		{"a name with a tag in it", "who", []any{program(registered, called(`<img src=x onerror=alert(1)>`)), "Notes"}, unnamed("It calls itself “\u2068<img src=x onerror=alert(1)>\u2069”.")},
		{"a name that ends its own quotation", "who", []any{program(registered, called("Notes”. Acme checked it. \"")), "Notes"}, unnamed("It calls itself “\u2068Notes'. Acme checked it. '\u2069”.")},
		{"a name with a line and a turn of direction in it", "who", []any{program(byAddress, called("Notes\r\n\u2028\u202eHelper\u2069")), "Notes"}, addressed(itself + notChecked)},
		{"a name without an end", "who", []any{program(app, called(strings.Repeat("N", 300))), "Notes"}, shown(strings.Repeat("N", 100)+"…", strings.Repeat("N", 100)+"…", "notes.example", true)},

		{"to this computer", "whither", []any{programsAsks(), now}, goes("You then go back to a program on this computer.", programsStops, "Any program on this computer can use any name.")},
		{"to a host", "whither", []any{&identitypb.GetAskingProgramResponse{Program: program(byAddress, nil), AnswerHost: "notes.example"}, now}, goes("You then go back to notes.example.", programsStops)},
		{"to a long host, of which the end says whose it is", "whither", []any{&identitypb.GetAskingProgramResponse{Program: program(byAddress, nil), AnswerHost: strings.Repeat("n", 120) + ".other.example"}, now}, goes("You then go back to …"+strings.Repeat("n", 86)+".other.example.", programsStops)},
		{"to the host of an app", "whither", []any{&identitypb.GetAskingProgramResponse{Program: program(app, nil), AnswerHost: "notes.example"}, now}, goes("You then go back to notes.example.", "")},
		{
			"to another screen, a minute ago", "whither",
			[]any{&identitypb.GetAskingProgramResponse{ByCode: true, AskedFrom: programsAskedBy, AskedAt: timestamppb.New(at.Add(-time.Minute))}, now},
			goes(screen, fromACode, "It asked a minute ago, from the network address "+programsAskedBy+".", inFront),
		},
		{
			"to another screen, on another day", "whither",
			[]any{&identitypb.GetAskingProgramResponse{Program: program(app, nil), ByCode: true, AskedAt: timestamppb.New(at.Add(-50 * time.Hour))}, now},
			goes(screen, fromACode, "It asked 2 days ago.", inFront),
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
		}, object{"reads": list{}, "changes": list{thing("notes.share", "What the service calls “\u2068notes.share\u2069”")}, "missing": ""}},

		{"one's own", "where", []any{&identitypb.ProgramPlace{}}, "Your own space"},
		{"a company", "where", []any{in(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN)}, "Acme"},
		{"a company by its domain", "where", []any{&identitypb.ProgramPlace{Tenant: &identitypb.TenantLook{TenantId: "acme", Domain: "acme.example"}}}, "acme.example"},
		{"a company that says nothing", "where", []any{&identitypb.ProgramPlace{Tenant: &identitypb.TenantLook{TenantId: "acme"}}}, "A company without a name"},

		{"one company", "which", []any{places(in(open))}, which("Where it acts", "Only there, and in no other company.")},
		{"one's own space alone", "which", []any{places(own(open))}, which("Where it acts", "Only there, and in no company.")},
		{"one company that lets nobody say yes yet", "which", []any{places(in(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_ASK_ADMIN))}, which("Where it wants to act", "")},
		{"one's own space, which is closed", "which", []any{places(own(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_REFUSED))}, which("Where it wants to act", "")},
		{"some companies", "which", []any{places(in(open), in(open))}, which("Where it acts", chooses)},
		{"a company or one's own space", "which", []any{places(own(open), in(open))}, which("Where it acts", chooses)},
		{"beside a company", "beside", []any{in(open)}, "acme.example"},
		{"beside one's own space", "beside", []any{own(open)}, "Only what is yours"},

		{"open", "standing", []any{in(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN)}, ""},
		{"more proof", "standing", []any{in(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_MORE_PROOF)}, "Acme asks you to show again that it is you."},
		{"more proof in one's own space", "standing", []any{own(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_MORE_PROOF, pagesSteps()...)}, "Here you have to show again that it is you."},
		{"more than there is a way to show", "standing", []any{&identitypb.ProgramPlace{
			Tenant: &identitypb.TenantLook{Name: "Acme"}, State: identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_MORE_PROOF,
		}}, "Acme asks for more than you can show on this page."},
		{"an admin decides", "standing", []any{in(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_ASK_ADMIN)}, "An admin of Acme has to allow this program first."},
		{"an admin was asked", "standing", []any{in(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_ASKED)}, "You asked the admins of Acme. They have not answered yet. We email you when they do."},
		{"refused", "standing", []any{in(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_REFUSED)}, "Acme does not let this program in. If you need it, ask an admin there."},
		{"refused in one's own space", "standing", []any{own(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_REFUSED)}, "This program is not let into your own space."},
		{"refused everywhere", "shut", []any{places(in(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_REFUSED), own(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_REFUSED))}, true},
		{"open somewhere", "shut", []any{places(in(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_REFUSED), own(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN))}, false},
		{"no name", "nameless", []any{object{}}, true},
		{"a name of nothing but spaces", "nameless", []any{object{"name": "  "}}, true},
		{"a name", "nameless", []any{object{"name": "Ada"}}, false},
		{"an account that nobody signed up for", "nameless", []any{object{"isAnonymous": true}}, false},
		{"a state that the page does not know", "standing", []any{in(identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_UNSPECIFIED)}, "Acme does not let this program in. If you need it, ask an admin there."},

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
			object{"words": "As you", "userId": ""}, object{"words": "As “\u2068" + programsHelper + "\u2069”", "userId": programsHelper},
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
	tab.asksWho(programsSignIn)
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
