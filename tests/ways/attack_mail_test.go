//go:build e2e

package ways

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// TestMailIsSentInAnotherName has the owner of a product send as an address that is not theirs.
func TestMailIsSentInAnotherName(t *testing.T) {
	t.Parallel()
	w := New(t, Host(func(c *identityserver.Config) { c.LookOwnersMayChooseHostDefault = true }))
	w.Company("Acme", w.Person("alice@acme.example"), "acme.example")
	quayside := w.Another("Quayside", Setting{"look.source", "host_default"})
	own := "login@" + quayside.Host
	attackMailLeaves(quayside, "with her own sender", own)

	// She chose a sender, and has none from here on. So what she is refused could only be seen in the host's place.
	quayside.SetSetting("look.sender_address", "")
	quayside.SetSetting("look.text_name", quayside.Name)
	attackMailLeaves(quayside, "without a sender", attackMailHost)
	waits := "news." + site(quayside.Name)
	Do(w, quayside.signedInOwner().AddProjectAuthDomain, &pb.AddProjectAuthDomainRequest{ProjectId: quayside.ID, Hostname: waits})

	const notHers, noLook = refusal.SenderDomainNotVerified, refusal.LookInvalid
	for _, tt := range []struct {
		name, setting, value string
		reason               refusal.Reason
	}{
		{"an address at a company", "look.sender_address", "security@acme.example", notHers},
		{"an address at another product", "look.sender_address", "login@" + w.Product.Host, notHers},
		{"one on a name below another product's", "look.sender_address", "login@mail." + w.Product.Host, notHers},
		{"the host's own", "look.sender_address", attackMailHost, notHers},
		{"one above the name she showed", "look.sender_address", "login@" + site(quayside.Name), notHers},
		{"one whose end is like hers", "look.sender_address", "login@not" + quayside.Host, notHers},
		{"one with a letter that looks like hers", "look.sender_address", "login@auth.qu\u0430yside.example", notHers},
		{"one she has not shown to be hers", "look.sender_address", "login@" + waits, notHers},
		{"two addresses", "look.sender_address", "security@acme.example, " + own, noLook},
		{"an address with a name", "look.sender_address", "Acme <" + own + ">", noLook},
		{"a header behind the address", "look.sender_address", "Bcc: eve@mallory.example\r\nlogin@" + quayside.Host, noLook},

		{"a mailbox as her name", "look.name", "security@acme.example", noLook},
		{"a mailbox behind her name", "look.name", "Acme <security@acme.example>", noLook},
		{"a header in her name", "look.name", "Quayside\r\nBcc: eve@mallory.example", noLook},
		{"her name on two lines", "look.name", "Quayside\u2028Acme", noLook},
		{"her name read backwards", "look.name", "Quayside \u202eemcA", noLook},
		{"a letter nobody sees in her name", "look.name", "Quay\u200bside", noLook},
		{"a mailbox as the sender's name", "look.sender_name", "security@acme.example", noLook},
		{"a mailbox behind the sender's name", "look.sender_name", "Acme <security@acme.example>", noLook},
		{"a header in the sender's name", "look.sender_name", "Quayside\nReply-To: eve@mallory.example", noLook},
		{"the sender's name read backwards", "look.sender_name", "\u2067emcA\u2069", noLook},

		{"a header behind the reply address", "look.reply_to", own + "\r\nBcc: eve@mallory.example", noLook},
		{"two reply addresses", "look.reply_to", own + ", eve@mallory.example", noLook},
		{"a name beside the reply address", "look.reply_to", "Acme <eve@mallory.example>", noLook},

		{"a number as the name of her texts", "look.text_name", "61016", noLook},
		{"an address as the name of her texts", "look.text_name", "acme.test", noLook},
		{"two lines as the name of her texts", "look.text_name", "Acme\nBank", noLook},
		{"letters like others as the name of her texts", "look.text_name", "\u0410\u0441me", noLook},
	} {
		code := connect.CodeInvalidArgument
		if tt.reason == notHers {
			code = connect.CodeFailedPrecondition
		}
		refused := quayside.RefusedSetting(tt.setting, tt.value)
		Equal(t, "how "+tt.name+" is refused", refused.Code, code)
		Equal(t, "why "+tt.name+" is refused", refused.Reason, tt.reason)
		if strings.Contains(refused.Says+inWords(refused.Detail), "mallory") {
			t.Errorf("%s is refused, and the refusal repeats it: %q", tt.name, refused.Says)
		}
	}
	attackMailLeaves(quayside, "after all that was refused", attackMailHost)
	attackMailTexts(quayside, "after all that was refused")

	attackMailSubjects(quayside)
	attackMailTaken(quayside, w.Product.Host)
	attackMailGivenUp(quayside)
	attackMailStops(quayside)
	attackMailLeaves(w.Product, "at the product beside her", "login@"+w.Product.Host)
}

// TestALinkIsSlippedIntoAMail tries to have the service mail a link of the attacker's.
func TestALinkIsSlippedIntoAMail(t *testing.T) {
	t.Parallel()
	w := New(t, raceRoom(), Set("accounts.username_signup", "self"))
	attackMailIntoWords(w.Product)

	mallory := w.Person("mallory@mallory.example")
	beta := w.Company("Beta", mallory, "mallory.example")
	attackMailIntoCompany(beta)
	attackMailIntoInvitation(beta)
	attackMailIntoNews(beta.Founder)

	// Only a company that the product's staff made may have a note in its invitations. This one's owner turned on them.
	gamma := lookVouched(w, "Gamma", "gamma.example", w.Person("mallory@gamma.example"))
	attackMailIntoNote(gamma, beta)
	attackMailReported(beta, gamma)
}

// TestNewsIsReadInAMailboxAnotherCompanyRuns collects all that reaches the mailboxes one company runs.
func TestNewsIsReadInAMailboxAnotherCompanyRuns(t *testing.T) {
	t.Parallel()
	alice := newAttackedMember(t, append(append(productFamilies(), attackedMayMakeAccounts()...),
		Set("ways.merge_accounts", true), Set("recovery_emails.enabled", true), Set("ways.max_emails", 9))...)
	hers := attackMailNews{alice, &mailKinds{w: alice.w, came: map[string]bool{}}}
	hers.ofHerPlaces()
	hers.ofABetaAdmin()
	hers.news.ofAKeptAddress(hers.acme, "help@acme.example")
	hers.ofBetasSignIn()
	hers.ofAChild()
	hers.ofHerAccount()
	hers.ofAnAttachedLogin()
	hers.ofAVisit()
	hers.ofWhatMoved()

	reached := slices.AppendSeq(slices.Clone(mailOfPrograms), maps.Keys(hers.news.came))
	Equal(t, "the kinds that came, beside those of programs",
		slices.Sorted(slices.Values(reached)), slices.Sorted(maps.Keys(identity.Kinds)))
	hers.readByOthers()
}

// TestACodeIsTalkedOutOfSomebody has the attacker start something and ask the victim for the code.
func TestACodeIsTalkedOutOfSomebody(t *testing.T) {
	t.Parallel()
	w := New(t, Set("ways.merge_accounts", true))
	attackMailSoothed(w.Product)
	attackMailUnsaid(w.Product)

	const mailbox, number = "alice@example.com", "+447700900123"
	alice, mallory := w.Person(mailbox, number), w.Person("mallory@mallory.example")
	phone, browser := alice.SignUp(), mallory.Device(attackMailBrowser)
	phone.Add(alice.Code(number))
	browser.SignUp(mallory.Code(mallory.Names[0]))
	Do(w, browser.UpdateProfile, &pb.UpdateProfileRequest{Name: attackMailLongName})

	attackMailReadOut(browser, "bob@example.com", "add_address_code")
	attackMailReadOut(browser, "+447700900125", "add_phone_code_text")
	attackMailReadOut(browser, mailbox, "merge_code")
	attackMailReadOut(browser, number, "merge_code_text")
	attackMailOlder(browser, mailbox)
	attackMailTested(w.Product, phone)
}

// TestSomebodyStopsAnothersCodes keeps codes from reaching somebody.
func TestSomebodyStopsAnothersCodes(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		uses func(w *World)
	}{
		{"by reports that mail does not reach her", attackMailReportsOnHer},
		{"by marks that she wants no mail", attackMailMarksForHer},
		{"by asking for one code after another", attackMailAsksForHer},
		{"by wrong passwords", attackMailLocksHer},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.uses(New(t))
		})
	}
}

// TestAMarkTellsWhoLooked has an admin try to learn who opens a page or a mail.
func TestAMarkTellsWhoLooked(t *testing.T) {
	t.Parallel()
	w := New(t,
		Set("look.logo_hosts", []string{lookMarks, attackMailOwnMarks}),
		Set("look.logo_url", "https://"+attackMailOwnMarks+"/harbour.png"))
	his := w.Company("Acme", w.Person("mallory@mallory.example"))
	nobodyLooked := attackMailWatched(his)

	attackMailDressesUp(his)
	attackMailDrawn(his)
	nobodyLooked()
}

// TestAnotherNameIsShownInFrontOfSomebody makes a page or a mail of one product show another's name or the host's.
func TestAnotherNameIsShownInFrontOfSomebody(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		uses func(p, other *Product)
	}{
		{"a call that says it came to another product", attackMailCallsElsewhere},
		{"a way back that leads to another product", attackMailLeadsElsewhere},
		{"a product that says nothing of itself", attackMailSaysNothing},
		{"an error, a cookie, a header and a page of nobody's", attackMailAnswers},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w := New(t, Host(func(c *identityserver.Config) {
				c.ProjectLookJSON, c.DefaultProjectAuthDomains = attackMailHostsLook, "identity.example"
			}))
			tt.uses(w.Product, w.Another("Meadow"))
		})
	}
}

// TestTheChangeIsMadeAndNobodyIsTold changes somebody's way in while mail does not go.
func TestTheChangeIsMadeAndNobodyIsTold(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		uses func(t *testing.T)
	}{
		{"the news cannot be written, or the relay takes none", attackMailUntold},
		{"covered up right after", attackMailCoversUp},
		{"behind a full queue", attackMailInAQueue},
		{"stopped while a passkey is added", func(t *testing.T) { raceStopsEverywhere(t, raceLong{scene: attackMailPasskeys}) }},
		{"stopped while another address becomes the main one", func(t *testing.T) { raceStopsEverywhere(t, raceLong{scene: attackMailMains}) }},
		{"stopped while the news is sent", attackMailStopsSending},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.uses(t)
		})
	}
}
