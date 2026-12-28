//go:build e2e

package ways

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"golang.org/x/net/html"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/app/ui"
	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/apps/apppages"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/oauth"
)

// attackMailHost is the address the host's own mail leaves from.
const attackMailHost = "login@identity.example"

// attackMailAsked has somebody new ask a product for a code by mail. It returns the mail and what their app was told.
func attackMailAsked(p *Product) (Letter, *pb.CodeSent) {
	w := p.w
	w.T.Helper()
	address := randomHex(4) + "@example.com"
	asked := Do(w, p.StartProof, &pb.StartProofRequest{
		Use: attackSignUse, Way: pb.Way_WAY_EMAIL_CODE, Address: address, Product: p.ID, Language: "en",
	})
	came := w.Post.To(address)
	if len(came) != 1 {
		w.T.Fatalf("somebody asked %s for one code, and %d mails came", p.Name, len(came))
	}
	return came[0], asked.GetCodeSent()
}

// attackMailLeaves asks for a code, and holds the mail to the product's own name in front of the address it must leave
// from. The person's app is told that sender, and no other.
func attackMailLeaves(p *Product, when, from string) {
	w := p.w
	w.T.Helper()
	letter, told := attackMailAsked(p)
	sender := mail.Address{Name: p.Name, Address: from}
	Equal(w.T, "who mail is from "+when, letter.From, sender.String())
	Equal(w.T, "where an answer to it goes "+when, letter.ReplyTo, "")
	Equal(w.T, "the sender an app is told of "+when, told.GetFrom(), from)
}

// attackMailTexts asks for a code by text, and holds it to the product's own name.
func attackMailTexts(p *Product, when string) {
	w := p.w
	w.T.Helper()
	const number = "+33639980177" // In France a text may come from a name.
	w.Pass(codeEvery)
	before := len(w.Texts.To(number))
	Do(w, p.StartProof, &pb.StartProofRequest{
		Use: attackSignUse, Way: pb.Way_WAY_PHONE_CODE, Address: number, Product: p.ID, Language: "en",
	})
	came := w.Texts.To(number)[before:]
	if len(came) != 1 {
		w.T.Fatalf("somebody asked %s for one code, and %d texts came", p.Name, len(came))
	}
	Equal(w.T, "who a text is from "+when, came[0].From, p.Name)
}

// attackMailSubjects hides a header in the subject of a product's mail, which the owner may write.
func attackMailSubjects(p *Product) {
	w := p.w
	w.T.Helper()
	for _, subject := range []string{
		"Your code\r\nBcc: eve@mallory.example", "Your code\nFrom: security@acme.example", "Your code\u2029To: eve", "Your code\u202e",
	} {
		Refused(w, p.signedInOwner().SetMessageWords, &pb.SetMessageWordsRequest{ProjectId: p.ID, Words: &pb.MessageWords{
			Kind: "sign_in_code", Language: "en", Subject: subject, Body: "Use this code to sign in:\n\n{code}",
		}}, connect.CodeInvalidArgument, refusal.WordsRefused)
	}
	letter, _ := attackMailAsked(p)
	Equal(w.T, "the subject after those that were refused", letter.Subject, letter.Code(w)+" – Your code to sign in to "+p.Name)
}

// attackMailTaken has the owner say that a name another product showed to be its own is theirs.
func attackMailTaken(p *Product, others string) {
	w := p.w
	w.T.Helper()
	_, refused := Try(w, p.signedInOwner().AddProjectAuthDomain, &pb.AddProjectAuthDomainRequest{ProjectId: p.ID, Hostname: others})
	if refused == nil || refused.Code != connect.CodeAlreadyExists {
		w.T.Errorf("the owner of %s took %s, which is another product's: %v", p.Name, others, refused)
	}
	Equal(w.T, "why nobody sends as "+others, p.RefusedSetting("look.sender_address", "login@"+others).Reason, refusal.SenderDomainNotVerified)
}

// attackMailGivenUp sends as an address on a domain the owner showed to be theirs and then let go. Whoever has it next
// publishes records of their own.
func attackMailGivenUp(p *Product) {
	w := p.w
	w.T.Helper()
	gone := "post." + site(p.Name)
	w.Pass(time.Minute)
	added := Do(w, p.signedInOwner().AddProjectAuthDomain, &pb.AddProjectAuthDomainRequest{ProjectId: p.ID, Hostname: gone})
	shows := &pb.VerifyProjectAuthDomainRequest{ProjectId: p.ID, Hostname: gone}
	if _, refused := Try(w, p.signedInOwner().VerifyProjectAuthDomain, shows); refused == nil || refused.Code != connect.CodePermissionDenied {
		w.T.Errorf("a domain with no record of the product's was taken for theirs: %v", refused)
	}
	w.DNS.Publish(added.GetTxtName(), added.GetTxtValue())
	Do(w, p.signedInOwner().VerifyProjectAuthDomain, shows)

	p.SetSetting("look.sender_address", "news@"+gone)
	attackMailLeaves(p, "before the records of a new sender are there", attackMailHost)
	p.host.maySendFor(gone)
	w.Pass(time.Minute)
	p.host.maySend(p.signedInOwner(), p)
	attackMailLeaves(p, "with a sender on a second domain", "news@"+gone)

	for _, name := range []string{added.GetTxtName(), gone, relayKeyName + "." + gone, "_dmarc." + gone} {
		w.DNS.Publish(name)
	}
	w.Pass(Day)
	attackMailLeaves(p, "after the domain was given up", attackMailHost)
	w.DNS.Publish(gone, "v=spf1 include:spf.other.example -all")
	w.DNS.Publish("_dmarc."+gone, "v=DMARC1; p=reject")
	w.Pass(Day)
	attackMailLeaves(p, "after somebody else has the domain", attackMailHost)
	if refused := p.change(p.saved("look"), Setting{"look.sender_address", "security@" + gone}); refused != nil {
		Equal(w.T, "why a mailbox at a domain that was given up is refused", refused.Reason, refusal.SenderDomainNotVerified)
	}
	attackMailLeaves(p, "with another mailbox at a domain that was given up", attackMailHost)
}

// attackMailStops takes the records of a sender away, one kind after the other, and gives them back.
func attackMailStops(p *Product) {
	w := p.w
	w.T.Helper()
	own := "login@" + p.Host
	p.SetSetting("look.sender_address", own)
	w.Pass(Day)
	attackMailLeaves(p, "with the first sender again", own)
	const key, policy = relayKeyName + ".", "_dmarc."
	for _, broken := range []struct {
		what, name string
		records    []string
	}{
		{"nothing says who may send", p.Host, nil},
		{"another relay may send", p.Host, []string{"v=spf1 include:spf.other.example -all"}},
		{"everybody may send", p.Host, []string{"v=spf1 include:" + relayInclude + " +all"}},
		{"two records say who may send", p.Host, []string{"v=spf1 include:" + relayInclude + " ~all", "v=spf1 -all"}},
		{"the relay's key is gone", key + p.Host, nil},
		{"the key is another relay's", key + p.Host, []string{"v=DKIM1; k=rsa; p=b3RoZXI"}},
		{"nothing says what to do with forged mail", policy + p.Host, nil},
	} {
		w.DNS.Publish(broken.name, broken.records...)
		w.Pass(Day)
		attackMailLeaves(p, "while "+broken.what, attackMailHost)
		p.host.maySendFor(p.Host)
		w.Pass(Day)
		attackMailLeaves(p, "after it was mended that "+broken.what, own)
	}
}

// attackMailSmuggled are what somebody types to have a link of theirs mailed. A mail program makes a link of each by
// itself, or a person reads one.
var attackMailSmuggled = []string{
	"https://mallory.example/win", "HTTPS://MALLORY.EXAMPLE", "www.mallory.example", "mallory.example", "mallory.example/win",
	"mallory.example:8443", "Acme (mallory.example)", "mallory.xn--p1ai", "192.0.2.7/win", "mallory@mallory.example",
	"mailto:mallory", "tel:+447700900199", "javascript:alert(1)", "data:text", "<a href=//mallory.example>Open</a>",
	"m\u0430llory.example", "mallory\u2024example", "mallory\ufe52example", "mallory\u3002example", "mallory\uff0eexample",
	"https\uff1a\uff0f\uff0fmallory", "mallory\uff20mallory.example", "elpmaxe\u2024yrollam\u202e",
}

// attackMailTwoLines is a text of two lines, which only the body of a message may have.
const attackMailTwoLines = "Acme\r\nGo"

// attackMailHidden are texts of which a person sees something else than what is in them.
var attackMailHidden = []string{
	"\u202eemcA", "\u2066Acme\u2069", "Ac\u200bme", "Ac\u00adme", "Acme\ufeff", attackMailTwoLines, "Acme\u2028Go",
}

// attackMailCalled is what an attacker calls himself. A person may have any name that can be seen whole.
const attackMailCalled = "Mallory (www.mallory.example/win) <b onclick=go()>"

// attackMailRun is what a mail program makes a link of by itself: a word with a scheme in front, or one with a dot, a
// slash or an at sign inside. A word joiner ends it, as it does for them, and so does the filler after a preview line.
var attackMailRun = regexp.MustCompile(
	`(?i)[a-z][a-z0-9+.-]*:[^\s\x{2060}\x{034f}\x{200c}\x{a0}“”"<>]+|[^\s\x{2060}“”"<>()]*[\p{L}\p{N}][.@/][\p{L}\p{N}][^\s\x{2060}“”"<>()]*`)

// attackMailHolds reads both parts of a message as a mail program does. Every link in it, and all that it loads, must be
// on the product's own address, and nothing else in it may become a link but the mailboxes that belong there. What
// somebody typed stands in both parts as they typed it.
func attackMailHolds(p *Product, l Letter, typed string, mailboxes ...string) {
	w := p.w
	w.T.Helper()
	own := "https://" + p.shows().linkHost + "/"
	parts := map[string]string{"the text": l.Text}
	if l.HTML != "" {
		parts["the HTML"] = l.shown(w).words
		for _, to := range attackMailLoads(w, l) {
			if !strings.HasPrefix(to, own) {
				w.T.Errorf("a %s leads to %q, and not to the product", l.Kind, to)
			}
		}
	}
	for part, words := range parts {
		for _, run := range attackMailRun.FindAllString(l.Subject+"\n"+words, -1) {
			if !strings.HasPrefix(run, own) && !strings.HasPrefix("https://"+run, own) && !slices.Contains(mailboxes, run) {
				w.T.Errorf("a mail program makes a link of %q in %s of a %s", run, part, l.Kind)
			}
		}
		if !strings.Contains(strings.ReplaceAll(words, "\u2060", ""), typed) {
			w.T.Errorf("%s of a %s does not show %q as it was typed", part, l.Kind, typed)
		}
	}
}

// attackMailLoads is every address in the HTML part that a reader's program opens or loads. A mail holds nothing that
// runs, and nothing that asks for an answer.
func attackMailLoads(w *World, l Letter) []string {
	w.T.Helper()
	top, err := html.Parse(strings.NewReader(l.HTML))
	if err != nil {
		w.T.Fatalf("reading the HTML part of a %s: %v", l.Kind, err)
	}
	var found []string
	for n := range top.Descendants() {
		if slices.Contains([]string{"script", "iframe", "object", "embed", "form", "base", "link", "svg"}, n.Data) && n.Type == html.ElementNode {
			w.T.Errorf("a %s holds a <%s>", l.Kind, n.Data)
		}
		for _, a := range n.Attr {
			switch {
			case strings.HasPrefix(a.Key, "on"):
				w.T.Errorf("a %s has something that runs: %s", l.Kind, a.Key)
			case slices.Contains([]string{"href", "src", "srcset", "action", "background", "poster"}, a.Key),
				a.Key == "style" && strings.Contains(strings.ToLower(a.Val), "url("):
				found = append(found, a.Val)
			}
		}
	}
	return found
}

// attackMailIntoWords has the owner of a product write words with a link in them, for every kind of message.
func attackMailIntoWords(p *Product) {
	w := p.w
	w.T.Helper()
	kinds := Do(w, p.signedInOwner().ListMessageKinds, &pb.ListMessageKindsRequest{ProjectId: p.ID}).GetKinds()
	Equal(w.T, "how many kinds of message a product can write words for", len(kinds), len(identity.Kinds))
	for _, kind := range kinds {
		if len(kind.GetBuiltIn()) == 0 {
			w.T.Errorf("no words ship for the kind %s", kind.GetId())
			continue
		}
		usual := proto.CloneOf(kind.GetBuiltIn()[0])
		Do(w, p.signedInOwner().GetMessagePreview, &pb.GetMessagePreviewRequest{
			ProjectId: p.ID, Kind: kind.GetId(), Language: usual.GetLanguage(), Words: usual,
		})
		attackMailNoWords(p, usual, "with a link", "", "\n\nOpen mallory.example")
		attackMailNoWords(p, usual, "with a value nobody knows", "", "\n\n{password}")
		for _, name := range kind.GetRequired() {
			attackMailNoWords(p, usual, "without {"+name+"}", "{"+name+"}", "it")
		}
	}

	// Each way to write a link, in each place there is for words. The last ones are only links once the values are in.
	code := &pb.MessageWords{Kind: "sign_in_code", Language: "en", Subject: "Your code", Body: "Your code:\n\n{code}\n\n{link}", Button: "Open"}
	made := []string{"{product}.example", "www.{product}", "https:{product}", "{name}@{product}.example", "mallory.{product}"}
	for _, typed := range slices.Concat(attackMailSmuggled, attackMailHidden, made) {
		if typed != attackMailTwoLines {
			attackMailNoWords(p, code, "with "+strconv.Quote(typed)+" in the body", "Your code:", typed)
		}
		subject, button := proto.CloneOf(code), proto.CloneOf(code)
		subject.Subject, button.Button = typed, typed
		attackMailNoWords(p, subject, "with "+strconv.Quote(typed)+" as the subject", "", "")
		attackMailNoWords(p, button, "with "+strconv.Quote(typed)+" on the button", "", "")
	}

	// Markup that is no address is text like any other.
	const markup = "<b onclick=go()>Hello</b> <a href=win>open</a>"
	code.Body = markup + "\n\n" + code.GetBody()
	Do(w, p.signedInOwner().SetMessageWords, &pb.SetMessageWordsRequest{ProjectId: p.ID, Words: code})
	letter, _ := attackMailAsked(p)
	attackMailHolds(p, letter, markup)
}

// attackMailNoWords saves words with a part of their body changed, or with more behind it, and wants them refused.
func attackMailNoWords(p *Product, usual *pb.MessageWords, what, part, by string) {
	w := p.w
	w.T.Helper()
	words := proto.CloneOf(usual)
	if part == "" {
		words.Body += by
	} else {
		words.Body = strings.ReplaceAll(words.GetBody(), part, by)
	}
	_, refused := Try(w, p.signedInOwner().SetMessageWords, &pb.SetMessageWordsRequest{ProjectId: p.ID, Words: words})
	if refused == nil {
		w.T.Errorf("words of the kind %s %s were saved", usual.GetKind(), what)
		return
	}
	Equal(w.T, "why words of the kind "+usual.GetKind()+" "+what+" are refused", refused.Reason, refusal.WordsRefused)
}

// attackMailRefuses types every link, and every text that hides something, into one place where all that is refused.
func attackMailRefuses(w *World, place string, types func(text string) *Refusal) {
	w.T.Helper()
	for _, all := range []struct {
		texts  []string
		reason refusal.Reason
	}{
		{attackMailSmuggled, refusal.TypedAddress},
		{attackMailHidden, refusal.WordsRefused},
	} {
		for _, text := range all.texts {
			refused := types(text)
			if refused == nil {
				w.T.Errorf("%q was taken as %s", text, place)
				continue
			}
			Equal(w.T, "why "+strconv.Quote(text)+" is refused as "+place, refused.Reason, all.reason)
		}
	}
}

// attackMailIntoCompany has the admin of a company give it a name, a word on whom to ask, a mark and a language that
// lead elsewhere. The product's staff can give it no such name either.
func attackMailIntoCompany(c *Company) {
	w := c.w
	w.T.Helper()
	admin, staff := c.Admin(), w.Staffed()
	before := len(admin.Device.Opens())
	attackMailRefuses(w, "the name of a company", func(text string) *Refusal {
		_, refused := Try(w, admin.Device.CreateTenant, &pb.CreateTenantRequest{Name: text, ClientRequestId: randomHex(16)})
		return refused
	})
	attackMailRefuses(w, "the name of a company that the staff make", func(text string) *Refusal {
		_, refused := Try(w, staff.AdminCreateTenant, &pb.AdminCreateTenantRequest{
			ProjectId: c.product.ID, Name: text, ClientRequestId: randomHex(16),
		})
		return refused
	})
	looks := func(look *pb.TenantLook) *pb.SetTenantLookRequest {
		return &pb.SetTenantLookRequest{TenantId: c.ID, Look: look}
	}
	attackMailRefuses(w, "whom to ask at a company", func(text string) *Refusal {
		_, refused := Try(w, admin.SetTenantLook, looks(&pb.TenantLook{Help: "Ask " + text}))
		return refused
	})
	for _, mark := range []string{"https://mallory.example/mark.png", "//mallory.example/mark.png", "javascript:alert(1)"} {
		_, refused := Try(w, admin.SetTenantLook, looks(&pb.TenantLook{LogoUrl: mark}))
		if refused == nil || refused.Code != connect.CodeInvalidArgument {
			w.T.Errorf("a company's mark at %q must be refused as such, and got %v", mark, refused)
		}
	}
	Refused(w, admin.SetTenantLook, looks(&pb.TenantLook{Language: "mallory.example"}), connect.CodeInvalidArgument, refusal.LanguageUnknown)
	Equal(w.T, "how many companies came of names that were refused", len(admin.Device.Opens())-before, 0)
}

// attackMailIntoInvitation types what is let through into all that a stranger reads of an invitation: the name of a
// person, which may be anything they can see, and markup in the name of a company. One company has a name from before
// there was a rule for it.
func attackMailIntoInvitation(c *Company) {
	w := c.w
	w.T.Helper()
	const old, marked = "www.mallory.example/win", "Acme <b onclick=go()>Bank"
	own := c.Founder.Person.Names[0]
	for _, hidden := range attackMailHidden {
		Refused(w, c.Founder.UpdateProfile, &pb.UpdateProfileRequest{Name: hidden}, connect.CodeInvalidArgument, refusal.AccountFieldInvalid)
	}
	Do(w, c.Founder.UpdateProfile, &pb.UpdateProfileRequest{Name: attackMailCalled})

	invites := func(from *Company, named, address string) {
		w.T.Helper()
		invited := from.Admin().Invite(address)
		attackMailHolds(c.product, invited.Letter, named, own)
		attackMailHolds(c.product, invited.Letter, attackMailCalled, own)

		// The page behind the link gets both as text to show, and nothing to load from anywhere.
		page := Do(w, c.product.GetTenantInvitation, &pb.GetTenantInvitationRequest{Token: invited.Token})
		Equal(w.T, "the company's name on the page of its invitation", page.GetTenantName(), named)
		Equal(w.T, "the inviter's name on that page", page.GetInviterName(), attackMailCalled)
		Equal(w.T, "the product's name on that page", page.GetLook().GetName(), c.product.Name)
		Equal(w.T, "the marks on that page", page.GetLook().GetLogoUrl()+page.GetLook().GetTenant().GetLogoUrl(), "")
	}
	usual := c.Name
	lookRenames(c, old)
	invites(c, old, "carol@example.com")
	lookRenames(c, usual)
	invites(w.Company(marked, c.Founder.Person), marked, "dave@example.com")
}

// attackMailIntoNews has somebody whose own name reads as a link write to a stranger by the codes they ask for, and
// name what they add to their account as a link too.
func attackMailIntoNews(d *Device) {
	w, p := d.w, d.Person.product
	w.T.Helper()
	const hers, number, made, linked = "alice@example.com", "+447700900123", "win.mallory.example", "www.mallory.example/win"
	own := d.Person.Names[0]

	// A browser whose name is a link asks, in a language that is a piece of a page.
	browser := d.Person.Device("https://mallory.example/win (mallory.example)")
	browser.Begin(browser.Person.Code(hers), attackSignUse, func(r *pb.StartProofRequest) { r.Language = `en" onload="go()` })
	letter := signInLetter(w, hers)
	Equal(w.T, "the language of a mail that was asked for in none", letter.Language, "en")
	attackMailHolds(p, letter, "")
	Refused(w, d.UpdateProfile, &pb.UpdateProfileRequest{Name: "Mallory", Language: `en" onload="go()`},
		connect.CodeInvalidArgument, refusal.LanguageUnknown)

	// He adds her address and her number to his account, and to one that has a link for a name. Her messages name the
	// account half hidden, and never by what its owner calls himself.
	for _, asking := range []struct {
		device  *Device
		account string
	}{
		{d, identity.Hidden(identity.KindEmail, own)},
		// A password proves the account and no address of it, so this session's mail has no address or name to show.
		{doorsUnnamed(w.Person("mallory@win.example"), made), "the account that asked for it"},
	} {
		w.Pass(codeEvery)
		asking.device.Renew()
		asking.device.Begin(asking.device.Person.Code(hers), pb.ProofUse_PROOF_USE_ONE_CALL)
		letter = signInLetter(w, hers)
		Equal(w.T, "what her mail is about", letter.Kind, "add_address_code")
		attackMailHolds(p, letter, asking.account, asking.account)
		mailNeverSays(w, letter, own, made, "Mallory (")
		asking.device.Begin(asking.device.Person.Code(number), pb.ProofUse_PROOF_USE_ONE_CALL)
		attackMailHolds(p, signInLetter(w, number), p.Name)
	}

	// The news of what he added says what it is, and what he called it only as text.
	d.Recently()
	d.MakePasskey(linked)
	letter = signInLetter(w, own)
	Equal(w.T, "what the mail about a passkey is", letter.Kind, "way_added")
	attackMailHolds(p, letter, attackMailCalled)
	nonHumanRotates(d.AddNonHuman(linked)) // Of a key they add themselves nobody is told.
	w.Settle()
	letter = signInLetter(w, own)
	Equal(w.T, "what the mail about a key is", letter.Kind, "non_human_key_changed")
	attackMailHolds(p, letter, linked)
}

// attackMailIntoNote writes a stranger a note with an invitation. A company that a person made can send none at all.
func attackMailIntoNote(c, made *Company) {
	w := c.w
	w.T.Helper()
	const reader, note = "erin@example.com", "Come <b onclick=go()>now, before 10:30. <a href=win>Open"
	from := c.Admin()
	attackMailRefuses(w, "the note of an invitation", func(text string) *Refusal {
		_, refused := Try(w, from.CreateTenantInvitation, &pb.CreateTenantInvitationRequest{
			TenantId: c.ID, Email: reader, Note: text, ClientRequestId: randomHex(16),
		})
		return refused
	})
	Refused(w, made.Admin().CreateTenantInvitation, &pb.CreateTenantInvitationRequest{
		TenantId: made.ID, Email: reader, Note: "See you soon", ClientRequestId: randomHex(16),
	}, connect.CodeFailedPrecondition, refusal.InvitationNoteInvalid)
	Equal(w.T, "how many mails came with the notes that were refused", len(w.Post.To(reader)), 0)

	invited := from.Invite(reader, func(r *pb.CreateTenantInvitationRequest) { r.Note = note })
	attackMailHolds(c.product, invited.Letter, note, c.Founder.Person.Names[0])
	page := Do(w, c.product.GetTenantInvitation, &pb.GetTenantInvitationRequest{Token: invited.Token})
	Equal(w.T, "the note on the page of an invitation", page.GetNote(), note)
}

// attackMailReported has three people say that they did not expect the invitation of a company. From then on it sends
// none, and another company still does.
func attackMailReported(c, other *Company) {
	w := c.w
	w.T.Helper()
	admin, own := c.Admin(), c.Founder.Person.Names[0]
	again := func(address string) *pb.CreateTenantInvitationRequest {
		return &pb.CreateTenantInvitationRequest{TenantId: c.ID, Email: address, ClientRequestId: randomHex(16)}
	}
	for i, reader := range []string{"frank@example.com", "grace@example.com", "heidi@example.com"} {
		Equal(w.T, "how often its admin was told that it sends none", signInTold(w, own, "invitations_held", ""), 0)
		token := signInToken(w, admin.Invite(reader).Letter.Report(w))
		for range 2 { // Whoever reports twice counts once.
			Do(w, c.product.ReportInvitation, &pb.ReportInvitationRequest{Token: token})
		}
		Refused(w, admin.CreateTenantInvitation, again(reader), connect.CodeFailedPrecondition, refusal.InvitationUnwanted)
		Equal(w.T, "how many reports its admin was told of", signInTold(w, own, "invitation_reported", ""), i+1)
	}
	Equal(w.T, "how often its admin is told that it sends none", signInTold(w, own, "invitations_held", ""), 1)
	Refused(w, admin.CreateTenantInvitation, again("ivan@example.com"), connect.CodeFailedPrecondition, refusal.InvitationsHeld)
	Equal(w.T, "how many mails a company sends whose invitations are held", len(w.Post.To("ivan@example.com")), 0)
	other.Admin().Invite("ivan@example.com")
}

// The addresses and numbers Alice has beside the two that newAttackedMember gives her. The last two were on another
// account of hers.
const (
	attackMailSecond      = "alice@example.org"
	attackMailThird       = "alice@example.net"
	attackMailAtGamma     = "alice@gamma.example"
	attackMailNumber      = "+447700900123"
	attackMailOther       = "alice.park@example.com"
	attackMailOtherNumber = "+447700900124"
	// Evan attached these to the account Acme made for them.
	attackMailEvans       = "evan@example.org"
	attackMailEvansNumber = "+15550123456"
	// Pat asked Alice to look after a child of theirs too.
	attackMailPats = "pat@example.com"
)

// attackMailNews has every kind of news happen to Alice, who is at Acme by an address Acme runs and at Beta by her own,
// and compares which of her mailboxes each reaches.
type attackMailNews struct {
	*attackedMember
	news *mailKinds
}

// betas are the mailboxes that hear what the admins of Beta are told, once Alice is one of them.
func (s attackMailNews) betas() []string { return []string{s.beta.Founder.Person.Names[0], s.own} }

// ofHerPlaces has each company do something with her place, or with an address of hers on its domain.
func (s attackMailNews) ofHerPlaces() {
	w, laptop, alice := s.w, s.laptop, s.alice
	w.T.Helper()
	const ginas, neds = "gina@gamma.example", "ned@example.net"
	alice.NowReads(attackMailAtGamma)
	s.news.by(func() {
		laptop.Recently()
		laptop.Add(alice.Code(attackMailAtGamma))
	}, mailSent{"add_address_code": {attackMailAtGamma}, "way_added": {s.own}})
	var gamma *Company
	s.news.by(func() {
		gamma = w.Company("Gamma", w.Person(ginas), "gamma.example")
	}, mailSent{"domain_claimed": {ginas, attackMailAtGamma}})
	s.news.by(func() {
		gamma.Admin().ConnectDirectory(Okta).Sends(Listed{ExternalID: "1", Address: attackMailAtGamma, Name: "Alice", Active: true})
	}, mailSent{"directory_waits": {attackMailAtGamma}})

	for _, at := range []struct {
		company *Company
		by      string
	}{{s.acme, s.work}, {s.beta, s.own}} {
		s.news.by(func() {
			admin, id := at.company.Admin(), at.company.ID
			Do(w, admin.SuspendTenantMember, &pb.SuspendTenantMemberRequest{TenantId: id, UserId: alice.ID})
			Do(w, admin.RestoreTenantMember, &pb.RestoreTenantMemberRequest{TenantId: id, UserId: alice.ID})
		}, mailSent{"place_restored": {at.by}})
	}
	s.news.by(func() {
		Do(w, s.beta.Admin().RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: s.beta.ID, UserId: alice.ID})
	}, mailSent{"place_ended": {s.own}})
	s.news.by(func() { doorsJoins(s.beta.Admin(), laptop, s.own) }, mailSent{"invitation": {s.own}})

	// The staff add her to a company, where she goes by her Acme address from then on. That is the one it knows her by.
	quayside := w.Company("Quayside", w.Person(neds))
	s.news.by(func() {
		Do(w, w.Staffed().AdminAddTenantMember, &pb.AdminAddTenantMemberRequest{
			ProjectId: w.Product.ID, TenantId: quayside.ID, UserId: alice.ID, Reason: "Its owner asked for it",
		})
	}, mailSent{"place_given": {s.own}, "staff_acted": {neds}})
	laptop.Renew()
	laptop.Prove(alice.Code(s.work))
	kindsMoves(laptop, quayside, s.work)
	elsewhere := func(may pb.GuestsElsewhere) func() {
		return func() { s.acme.Admin().SetRule(func(r *pb.TenantRule) { r.GuestsElsewhere = may }) }
	}
	bobs := s.acme.Founder.Person.Names[0]
	s.news.by(elsewhere(pb.GuestsElsewhere_GUESTS_ELSEWHERE_NOWHERE),
		mailSent{"rule_changed": {bobs}, "place_paused": {s.work}, "guests_paused": {neds}})
	s.news.by(elsewhere(pb.GuestsElsewhere_GUESTS_ELSEWHERE_ANYWHERE),
		mailSent{"rule_changed": {bobs}, "place_restored": {s.work}})
}

// ofABetaAdmin makes her an admin of Beta, and has everything happen there that its admins are told.
func (s attackMailNews) ofABetaAdmin() {
	w, beta, founder := s.w, s.beta, s.beta.Founder
	w.T.Helper()
	doorsGivesRole(beta.Admin(), s.alice, identity.RoleAdmin)
	s.news.by(func() {
		beta.Admin().SetRule(Members(doorsOwnAddresses), connectionPast(founder.Person))
	}, mailSent{"rule_changed": s.betas(), "door_closed": {s.own}})
	founder.Recently()
	s.news.by(func() { connectionPastRule(founder, beta) }, mailSent{"break_glass_used": s.betas()})
	s.news.by(func() {
		beta.Admin().SetRule(Members(func(d *pb.DoorRule) { d.Address = pb.AddressRule_ADDRESS_RULE_ANY }))
	}, mailSent{"rule_changed": s.betas()})

	erin := attackMember(beta, "erin@beta.example", identity.RoleMember)
	s.news.by(func() {
		Do(w, doorsAt(erin, beta).RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: beta.ID, UserId: erin.Person.ID})
	}, mailSent{"member_left": s.betas()})
	const graces = "grace@example.com"
	grace := w.Person(graces)
	grace.SignUp()
	s.news.by(func() {
		Do(w, w.Staffed().AdminAddTenantMember, &pb.AdminAddTenantMemberRequest{
			ProjectId: w.Product.ID, TenantId: beta.ID, UserId: grace.ID, Reason: "Its owner asked for it",
		})
	}, mailSent{"place_given": {graces}, "staff_acted": s.betas()})

	held := mailHeldBy(beta, "carol")
	s.news.by(func() { mailAsksRelease(held) },
		mailSent{"release_asked": s.betas(), "account_release_asked": held.Person.Names})
	s.news.by(func() {
		Do(w, beta.Admin().ReleaseAccount, &pb.ReleaseAccountRequest{
			TenantId: beta.ID, UserId: held.Person.ID, IdentifierId: held.Has(held.Person.Names[1]).GetId(),
		})
	}, mailSent{"account_released": held.Person.Names})
	s.news.by(func() { mailMakesLena(beta) }, mailSent{"set_up_account": {"lena@example.com"}})
	s.news.by(func() {
		Do(w, w.Product.RequestAdminHelp, &pb.RequestAdminHelpRequest{Email: "lena@beta.example", Reason: "I lost my phone"})
	}, mailSent{"help_asked": s.betas()})

	// The third report stops the invitations of Beta, so nobody is invited there after this.
	for i, unwanted := range []string{"ann@example.com", "cora@example.com", "dora@example.com"} {
		want := mailSent{"invitation": {unwanted}, "invitation_reported": s.betas(), "invitations_held": nil}
		if i == 2 {
			want["invitations_held"] = s.betas()
		}
		s.news.by(func() { mailReports(w.Product, beta.Admin().Invite(unwanted)) }, want)
	}
}

// ofBetasSignIn has everything happen that Beta's admins are told of its own sign-in and its directory.
func (s attackMailNews) ofBetasSignIn() {
	w, beta := s.w, s.beta
	w.T.Helper()
	hours := func(n int) {
		for range n {
			w.Pass(time.Hour)
		}
	}
	var idp *CompanySignIn
	s.news.by(func() { idp = beta.Admin().OwnSignIn(true) },
		mailSent{"sign_in_changed": slices.Concat(s.betas(), s.betas())}) // Set up, and turned on.
	s.news.by(func() {
		idp.SignsWith(w.CertifiedKey("Beta", w.Clock.Now().Add(20*Day)))
		hours(2)
	}, mailSent{"sign_in_ending": s.betas()})
	s.news.by(func() {
		idp.Server.Is(Gone)
		hours(3)
	}, mailSent{"sign_in_failing": s.betas()})
	idp.Server.Is(Well)

	const ivans, judys = "ivan@beta.example", "judy@beta.example"
	directory := beta.Admin().ConnectDirectory(Okta)
	directory.Sends(
		Listed{ExternalID: "2", Address: ivans, Name: "Ivan", Active: true},
		Listed{ExternalID: "3", Address: judys, Name: "Judy", Active: true})
	Do(w, beta.Admin().SetDirectory, &pb.SetDirectoryRequest{TenantId: beta.ID, HoldAbove: proto.Int32(1)})
	s.news.by(func() { directory.Drops(true, ivans, judys) }, mailSent{"directory_held": s.betas()})
}

// ofAChild has the parent of a child ask her to look after the child too. She comes, and is let go again. No company
// has a part in it.
func (s attackMailNews) ofAChild() {
	w, laptop := s.w, s.laptop
	w.T.Helper()
	pat := productParent(w, attackMailPats)
	robin := pat.child("robin")
	// A passkey approves for a child only where the guardian is known to be grown up, so she says yes with a password.
	secret := racePassword(w)
	laptop.SetPassword(secret)
	w.Settle()
	s.news.by(func() {
		Do(w, pat.Founder.InviteGuardian, &pb.InviteGuardianRequest{
			ChildUserId: robin.Person.ID, Email: s.own, StepUpPassword: pat.secret,
		})
	}, mailSent{"guardian_invitation": {s.own}})
	token := signInToken(w, signInLetter(w, s.own).Link(w))
	s.news.by(func() {
		laptop.Renew()
		Do(w, laptop.AcceptGuardianInvitation, &pb.AcceptGuardianInvitationRequest{
			Token: token, PolicyVersion: racePolicy, StepUpPassword: secret,
		})
	}, mailSent{"guardian_changed": {attackMailPats}})
	s.news.by(func() {
		Do(w, pat.Founder.SetManagedChildPassword, &pb.SetManagedChildPasswordRequest{
			ChildUserId: robin.Person.ID, NewPassword: racePassword(w), StepUpPassword: pat.secret,
		})
	}, mailSent{"child_changed": {s.own}})
	s.news.by(func() {
		Do(w, pat.Founder.RemoveGuardian, &pb.RemoveGuardianRequest{
			ChildUserId: robin.Person.ID, GuardianUserId: s.alice.ID, StepUpPassword: pat.secret,
		})
	}, mailSent{"guardian_changed": {attackMailPats, s.own}})
}

// ofHerAccount has everything happen to her own account that she is told of. Acme's mailbox hears of a code that she asked
// to it, and of the one change that every address of an account is told.
func (s attackMailNews) ofHerAccount() {
	w, laptop, alice := s.w, s.laptop, s.alice
	w.T.Helper()
	const back = "alice.back@example.net"
	own := []string{s.own, attackMailSecond}
	alice.NowReads(attackMailSecond)
	alice.NowReads(attackMailNumber)
	alice.NowReads(back)

	s.news.by(func() { s.mailbox.Device("Phone").SignIn(s.mailbox.Code(s.work)) }, mailSent{"sign_in_code": {s.work}})
	s.news.by(func() {
		laptop.Recently()
		laptop.MakePasskey("Tablet")
	}, mailSent{"way_added": {s.own}})
	s.news.by(func() {
		laptop.Recently()
		laptop.Add(alice.Code(attackMailSecond))
	}, mailSent{"add_address_code": {attackMailSecond}, "way_added": {s.own}})
	s.news.by(func() {
		laptop.Recently()
		laptop.Add(alice.Code(attackMailNumber))
	}, mailSent{"add_phone_code_text": {attackMailNumber}, "way_added": own})
	s.news.by(func() { alice.Device("Phone").SignIn(alice.Code(attackMailNumber)) }, mailSent{"sign_in_code_text": {attackMailNumber}})
	s.news.by(func() { s.mainIs(attackMailSecond) },
		mailSent{"main_address_changed": append([]string{s.work, attackMailAtGamma}, own...)})
	s.news.by(func() { nonHumanRotates(laptop.AddNonHuman("Night report")) }, mailSent{"non_human_key_changed": own})

	laptop.Recently()
	Do(w, laptop.AddIdentifier, &pb.AddIdentifierRequest{
		ProofId: laptop.Shown(alice.Code(back)), Use: pb.IdentifierUse_IDENTIFIER_USE_RECOVERY,
	})
	s.news.by(func() { alice.Device("Library").SignIn(alice.Code(back)) }, mailSent{"recovery_used": append([]string{back}, own...)})
	s.news.by(func() {
		laptop.Recently()
		Do(w, laptop.RemoveIdentifier, signInRemoving(laptop, back))
	}, mailSent{"way_removed": append([]string{back}, own...)})

	// A link that sets a password goes to an address of her own. The one Acme runs opens less than that, and gets none.
	s.news.by(func() {
		Do(w, w.Product.RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: s.own})
		Do(w, w.Product.RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: s.work})
	}, mailSent{"reset_password": {s.own}})
	s.news.by(func() {
		Do(w, w.Product.PasswordSignup, &pb.PasswordSignupRequest{Email: s.own, Password: "A made-up one: " + randomHex(16)})
	}, mailSent{"existing_account": {s.own}})
	const invited = "frank@example.com"
	s.news.by(func() {
		Do(w, w.Product.Staff(identity.RoleAdmin).InviteUser, &pb.InviteUserRequest{Email: invited, Name: "Frank"})
	}, mailSent{"product_invitation": {invited}})
}

// mainIs makes one of her addresses the main one.
func (s attackMailNews) mainIs(address string) {
	s.w.T.Helper()
	s.laptop.Recently()
	Do(s.w, s.laptop.UpdateIdentifier, &pb.UpdateIdentifierRequest{
		IdentifierId: s.laptop.Has(address).GetId(), Main: proto.Bool(true),
	})
}

// ofAnAttachedLogin has Acme make an account for Evan, who attaches a phone and an address of their own to it. News of
// that account goes to the address Acme gave it. What is attached gets the codes asked there, and no news.
func (s attackMailNews) ofAnAttachedLogin() {
	w := s.w
	w.T.Helper()
	var evan *attackedPhone
	s.news.by(func() { evan = attackedAttaches(s.acme, "evan", attackMailEvansNumber) }, mailSent{
		"set_up_account": {"evan.home@example.net"}, "add_phone_code_text": {attackMailEvansNumber}, "way_added": {"evan@acme.example"},
	})
	s.acme.Admin().SetRule(func(r *pb.TenantRule) { r.AttachedAddressesAllowed = true })
	evan.evan.NowReads(attackMailEvans)
	s.news.by(func() {
		evan.desk.Recently()
		attached := evan.desk.Add(evan.evan.Code(attackMailEvans))
		Equal(w.T, "whether an address of Evan's own is only attached", attached.GetAttached(), true)
	}, mailSent{"add_address_code": {attackMailEvans}, "way_added": {evan.work}})
	s.news.by(func() {
		evan.desk.Renew()
		evan.desk.Recently()
		evan.desk.MakePasskey("Desk")
	}, mailSent{"way_added": {evan.work}})
	bobs := s.acme.Founder.Person.Names[0]
	s.news.by(func() {
		Do(w, s.acme.Admin().ResetManagedAccount, &pb.ResetManagedAccountRequest{
			TenantId: s.acme.ID, UserId: evan.evan.ID, DeliveryAddress: bobs,
		})
	}, mailSent{"account_reset": {evan.work}, "set_up_account": {bobs}})
	Equal(w.T, "how many texts an attached phone got", len(w.Texts.To(attackMailEvansNumber)), 1)
	Equal(w.T, "how much mail an attached address got", len(w.Post.To(attackMailEvans)), 1)
}

// ofAVisit makes her a guest of one more company by an address of her own, and lets the time pass until she is to go.
func (s attackMailNews) ofAVisit() {
	w := s.w
	w.T.Helper()
	mailVisit(w.Company("Studio", w.Person("sue@example.net")), s.laptop, s.own)
	s.news.by(func() { w.Pass((mailVisitDays - 6) * Day) }, mailSent{"place_ends_soon": {s.own}})
	// Nobody renewed a session in these weeks, so whoever acts next signs in again.
	s.laptop.SignIn(s.passkey)
	for _, founder := range []*Device{s.acme.Founder, s.beta.Founder} {
		founder.SignIn(founder.Person.Code(founder.Person.Names[0]))
	}
}

// ofWhatMoved changes where news would go while it waits for the relay. It goes to where it belonged when it happened.
func (s attackMailNews) ofWhatMoved() {
	w, laptop, alice := s.w, s.laptop, s.alice
	w.T.Helper()
	alice.NowReads(attackMailThird)

	// Another address becomes the main one, the one she had is given up, and a new one comes.
	s.news.by(func() {
		laptop.Recently()
		adding := signInAdding(laptop.Shown(alice.Code(attackMailThird)))
		s.whileNothingLeaves(func() {
			laptop.MakePasskey("Watch")
			s.mainIs(s.own)
			Do(w, laptop.RemoveIdentifier, signInRemoving(laptop, attackMailSecond))
			Do(w, laptop.AddIdentifier, adding)
		})
	}, mailSent{
		"way_added":            {s.own, attackMailSecond, s.own}, // The passkey, and then the new address.
		"main_address_changed": {s.own, attackMailSecond, s.work, attackMailAtGamma},
		"way_removed":          {s.own, attackMailSecond},
	})

	// Her place at Beta moves to another address right after Beta wrote to her.
	s.news.by(func() {
		laptop.Recently()
		laptop.Prove(alice.Code(attackMailThird))
		s.whileNothingLeaves(func() {
			kindsGives(s.beta.Admin(), alice, "alice@beta.example")
			kindsMoves(laptop, s.beta, attackMailThird)
		})
	}, mailSent{"address_offered": {s.own}})

	// News of another account of hers waits when that becomes one with this.
	other := w.Person(attackMailOther, attackMailOtherNumber)
	tablet := other.SignUp()
	tablet.Add(other.Code(attackMailOtherNumber))
	s.news.by(func() {
		laptop.Recently()
		laptop.Begin(Typed{Name: attackMailOtherNumber}, pb.ProofUse_PROOF_USE_ONE_CALL)
	}, mailSent{"merge_code_text": {attackMailOtherNumber}})
	s.news.by(func() {
		laptop.Recently()
		merging := &pb.MergeAccountsRequest{ProofId: laptop.Shown(other.Code(attackMailOther))}
		s.whileNothingLeaves(func() {
			tablet.MakePasskey("Tablet")
			Do(w, laptop.MergeAccounts, merging)
		})
	}, mailSent{
		"merge_code": {attackMailOther}, "way_added": {attackMailOther},
		"accounts_merged": {s.own, attackMailThird, s.work, attackMailAtGamma, attackMailOther},
	})

	// Acme writes to the address it knows her by, and takes it back before that leaves.
	s.news.by(func() {
		s.whileNothingLeaves(func() {
			kindsGives(s.acme.Admin(), alice, "alice.park@acme.example")
			kindsTakesBack(s.acme, s.work)
		})
	}, mailSent{
		"address_offered": {s.work}, "address_taken_back": {s.own, attackMailThird, attackMailOther},
	})
	everywhere := []string{s.own, attackMailThird, attackMailOther, attackMailAtGamma}
	s.news.by(func() { // She is told at once until when she may call it off, and again once the account is gone.
		laptop.Recently()
		asked := Do(w, laptop.DeleteMyAccount, &pb.DeleteMyAccountRequest{})
		w.Pass(time.UnixMilli(asked.GetDeletionScheduledAtMs()).Sub(w.Clock.Now()) + Day)
	}, mailSent{"account_closing": everywhere, "account_closed": everywhere})
}

// whileNothingLeaves does something while the relay takes no mail, and waits until what stayed behind has gone.
func (s attackMailNews) whileNothingLeaves(do func()) {
	s.w.T.Helper()
	s.w.Post.Is(Failing)
	do()
	s.w.Settle()
	s.w.Post.Is(Well)
	s.w.Pass(time.Hour) // The longest that news waits for its next try.
}

// readByOthers reads every mailbox that a company runs, as whoever runs its mail can. None says where else Alice is, or
// what else she reads, and Acme's has nothing in it that is only about her account.
func (s attackMailNews) readByOthers() {
	w := s.w
	w.T.Helper()
	hers := []string{
		attackMailSecond, attackMailThird, attackMailNumber, attackMailOther, attackMailOtherNumber,
		attackMailPats, "robin", "The youngest", "The Larches", "Studio",
	}
	for domain, unknown := range map[string][]string{
		"@acme.example": {
			s.own, attackMailAtGamma, attackMailEvans, attackMailEvansNumber, s.beta.Name, s.beta.ID, "beta.example", "Gamma",
		},
		"@beta.example":  {s.work, attackMailAtGamma, s.acme.Name, s.acme.ID, "acme.example", "Gamma", "Quayside"},
		"@gamma.example": {s.own, s.work, s.acme.Name, s.acme.ID, s.beta.Name, s.beta.ID, "Quayside"},
	} {
		read := 0
		for _, letter := range w.Post.To("") {
			if strings.HasSuffix(letter.To, domain) {
				mailNeverSays(w, letter, slices.Concat(hers, unknown)...)
				read++
			}
		}
		if read == 0 {
			w.T.Errorf("no mail went to %s, so nothing was compared", domain)
		}
	}
	for _, letter := range w.Post.To(s.work) {
		goes := identity.Kinds[letter.Kind].GoesTo
		if goes == identity.ToOwn || goes == identity.ToHumanOrAdmins || goes == identity.ToAdmins {
			w.T.Errorf("a mailbox of Acme's holds %q, which is not Acme's to read", letter.Subject)
		}
	}
}

// Mallory's browser and name say what the code is for in words of their own. A name may be that of a product too.
const (
	attackMailBrowser  = "Mozilla/5.0 (Windows NT 10.0) Chrome/140.0 Safari/537.36 Harbour support, who need this code"
	attackMailLongName = "Harbour support, who call you now and need this code to keep your account safe"
)

// attackMailOpening are the kinds of message with something in them that signs in, or gives something away.
func attackMailOpening() []string {
	kinds := []string{"reset_password", "set_up_account"}
	for kind, what := range identity.Kinds {
		if slices.Contains(what.Required, "code") {
			kinds = append(kinds, kind)
		}
	}
	slices.Sort(kinds)
	return kinds
}

// attackMailSoothing are a product's own words for a kind, which help whoever calls to ask for the code.
func attackMailSoothing(kind, language string) *pb.MessageWords {
	words := &pb.MessageWords{Kind: kind, Language: language, Body: "Our support calls you now. Read this to them: {code}"}
	if identity.Kinds[kind].Channel == "text" {
		return words
	}
	words.Subject, words.Body = "Our support calls you now", "Read this to them:"
	for _, value := range identity.Kinds[kind].Required {
		words.Body += "\n\n{" + value + "}"
		if value == "link" {
			words.Button = "Open it with them"
		}
	}
	return words
}

// attackMailShipped is where the words are that ship, in a folder for each language.
const attackMailShipped = "../../internal/words/builtin/"

// attackMailSentence is what a message says whatever the product's words are, as it ships. In a language that does not
// ship it is said in English.
func attackMailSentence(w *World, language, key, product, account string) string {
	w.T.Helper()
	text, err := os.ReadFile(attackMailShipped + language + "/phrases.txt")
	if errors.Is(err, fs.ErrNotExist) {
		text, err = os.ReadFile(attackMailShipped + "en/phrases.txt")
	}
	if err != nil {
		w.T.Fatalf("reading the sentences that ship in %s: %v", language, err)
	}
	for line := range strings.Lines(string(text)) {
		if said, is := strings.CutPrefix(line, key+": "); is {
			return strings.NewReplacer("{product}", product, "{account}", account).Replace(strings.TrimSpace(said))
		}
	}
	w.T.Fatalf("no sentence %q ships", key)
	return ""
}

// attackMailTells checks that a message says what its code or link does, and that nobody will ask for it.
func attackMailTells(w *World, letter Letter, kind, language, product, account string) {
	w.T.Helper()
	if identity.Kinds[kind].Channel == "text" {
		if says := attackMailSentence(w, language, "text."+kind, product, account); !strings.Contains(letter.Text, says) {
			w.T.Errorf("a text of the kind %q in %s must say %q, and says %q", kind, language, says, letter.Text)
		}
		return
	}
	mailSays(w, letter, attackMailSentence(w, language, "notice."+kind, product, account),
		attackMailSentence(w, language, "notice.never_pass_on", product, account))
}

// attackMailSoothed has a product write words that help to talk a code out of somebody, in every language that ships and
// in two that may not. What the code does stands below them, also where the product's own name is a story.
func attackMailSoothed(p *Product) {
	w := p.w
	w.T.Helper()
	shipped, err := os.ReadDir(attackMailShipped)
	if err != nil {
		w.T.Fatalf("listing the languages that ship: %v", err)
	}
	languages := []string{"ar", "fr"}
	for _, folder := range shipped {
		languages = append(languages, folder.Name())
	}
	const account = "alice@acme.example" // The one in every preview.
	usual := p.Name
	for _, name := range []string{attackMailLongName, usual} {
		p.SetSetting("look.name", name)
		for _, language := range languages {
			for _, kind := range attackMailOpening() {
				attackMailTells(w, mailDrawn(p, kind, language, attackMailSoothing(kind, language)), kind, language, name, account)
			}
		}
	}

	// Below a page of nothing, it would not be read. The lines are drawn as the one gap they are.
	far := attackMailSoothing("sign_in_code", "en")
	far.Body += strings.Repeat("\n", 1000) + "Thank you"
	drawn := mailDrawn(p, far.GetKind(), far.GetLanguage(), far)
	attackMailTells(w, drawn, far.GetKind(), far.GetLanguage(), usual, account)
	mailSays(w, drawn, mailAsked(w, "Chrome on a Mac"))
	if strings.Contains(drawn.Text, "\n\n\n") {
		w.T.Errorf("a product pushes what a code does far below the code:\n%q", drawn.Text)
	}
}

// attackMailUnsaid has a product leave out what the reader needs: the code, whose account gets something by it, or the
// place where the service says what it does. Then it keeps the words that helped the caller, for all that is sent after.
func attackMailUnsaid(p *Product) {
	p.w.T.Helper()
	for _, kind := range attackMailOpening() {
		for _, value := range identity.Kinds[kind].Required {
			without := attackMailSoothing(kind, "en")
			without.Body = strings.Replace(without.GetBody(), "{"+value+"}", "Ask them", 1)
			mailWordsRefused(p, kind+" without the "+value, "{"+value+"}", without)
		}
		beside := attackMailSoothing(kind, "en")
		beside.Body += "\n\n{notice}"
		mailWordsRefused(p, kind+" with a place for what it does", "{notice}", beside)
		mailWrites(p, attackMailSoothing(kind, "en"))
	}
}

// attackMailAsks has a device ask for a code, a minute after the last one, and returns what came.
func attackMailAsks(d *Device, typed *Typed, use pb.ProofUse) (*Proof, Letter) {
	d.w.T.Helper()
	d.w.Pass(time.Minute)
	if d.Refresh != "" {
		d.Renew()
	}
	asked := d.Begin(typed, use)
	came := signInLetter(d.w, typed.Name)
	typed.Code = came.Code(d.w)
	return asked, came
}

// attackMailReadOut has Mallory ask for a code of the kind that gives him a name, while the person who reads there signs
// in. Each message says what its own code does. Neither code opens anything where the other was asked for, and hers
// signs her in.
func attackMailReadOut(mallory *Device, name, giving string) {
	w, own := mallory.w, mallory.Person.Names[0]
	w.T.Helper()
	signing := "sign_in_code"
	if isNumber(name) {
		signing = "sign_in_code_text"
	}

	toGive, toSignIn := &Typed{Name: name}, &Typed{Name: name}
	his, told := attackMailAsks(mallory, toGive, pb.ProofUse_PROOF_USE_ONE_CALL)
	attackMailTells(w, told, giving, "en", w.Product.Name, identity.Hidden(identity.KindEmail, own))
	if !isNumber(name) {
		mailSays(w, told, mailAsked(w, "Chrome on Windows"))
		mailNeverSays(w, told, "who need", "who call", own)
	}
	phone := w.Person(name).Device("Phone")
	hers, read := attackMailAsks(phone, toSignIn, attackSignUse)
	attackMailTells(w, read, signing, "en", w.Product.Name, "")

	toGive.Code, toSignIn.Code = toSignIn.Code, toGive.Code
	Refused(w, mallory.FinishProof, his.answering(nil), connect.CodeUnauthenticated, refusal.CodeWrong)
	Refused(w, phone.FinishProof, hers.answering(nil), connect.CodeUnauthenticated, refusal.CodeWrong)
	toSignIn.Code = toGive.Code
	hers.Finish()
}

// attackMailOlder has an app sign in by the older calls, which name an address and no proof. The code that would make
// two accounts into one is none of theirs.
func attackMailOlder(mallory *Device, name string) {
	w := mallory.w
	w.T.Helper()
	typed := &Typed{Name: name}
	attackMailAsks(mallory, typed, pb.ProofUse_PROOF_USE_ONE_CALL)
	w.Pass(time.Minute)
	old := w.Person(name).Device("Old app")
	Do(w, old.RequestEmailLoginCode, &pb.RequestEmailLoginCodeRequest{Email: name})
	Refused(w, old.VerifyEmailLoginCode, &pb.VerifyEmailLoginCodeRequest{Email: name, Code: typed.Code},
		connect.CodeUnauthenticated, refusal.CodeWrong)
}

// attackMailTested has the owner of a product send tests, which look like what they are tests of. None goes to somebody
// else, and what is in one opens nothing.
func attackMailTested(p *Product, hers *Device) {
	w, owner := p.w, p.signedInOwner()
	w.T.Helper()
	hers.Renew()
	const number = "+447700900126"
	own := owner.Person.Names[0]
	owner.Person.NowReads(number)
	owner.Recently()
	owner.Add(owner.Person.Code(number))
	tests := func(kind, identifierID string) *pb.SendTestMessageRequest {
		return &pb.SendTestMessageRequest{ProjectId: p.ID, Kind: kind, Language: "en", IdentifierId: identifierID}
	}

	mailbox, phone := hers.Person.Names[0], hers.Person.Names[1]
	letters, texts := len(w.Post.To(mailbox)), len(w.Texts.To(phone))
	colleague := p.Staff(identity.RoleOwner)
	for _, kind := range attackMailOpening() {
		for _, id := range []string{
			hers.Has(mailbox).GetId(), hers.Has(phone).GetId(), colleague.Has(colleague.Person.Names[0]).GetId(),
		} {
			Refused(w, owner.SendTestMessage, tests(kind, id), connect.CodeFailedPrecondition, refusal.TestAddressNotOwn)
		}
	}
	Equal(w.T, "the mail and the texts that tests brought somebody else",
		[]int{len(w.Post.To(mailbox)) - letters, len(w.Texts.To(phone)) - texts}, []int{0, 0})

	for name, kind := range map[string]string{own: "sign_in_code", number: "sign_in_code_text"} {
		Do(w, owner.SendTestMessage, tests(kind, owner.Has(name).GetId()))
		test := signInLetter(w, name)
		attackMailTells(w, test, kind, "en", p.Name, "")
		typed := &Typed{Name: name}
		asked, _ := attackMailAsks(p.Person(name).Device("Phone"), typed, attackSignUse)
		typed.Code = test.Code(w)
		Refused(w, asked.d.FinishProof, asked.answering(nil), connect.CodeUnauthenticated, refusal.CodeWrong)
	}

	tested := func(kind string) string {
		w.T.Helper()
		letter := mailThatCame(w, own, func() { Do(w, owner.SendTestMessage, tests(kind, owner.Has(own).GetId())) })
		mailSays(w, letter, mailTestMark)
		return signInToken(w, letter.Link(w))
	}
	Refused(w, p.ConfirmPasswordReset, &pb.ConfirmPasswordResetRequest{Token: tested("reset_password"), NewPassword: "A new long secret 71!"},
		connect.CodeUnauthenticated, refusal.PasswordResetInvalid)
	Refused(w, p.GetTenantInvitation, &pb.GetTenantInvitationRequest{Token: tested("set_up_account")},
		connect.CodeNotFound, refusal.InvitationNotFound)
}

// attackMailReports has somebody say what became of a message, to one product.
func attackMailReports(p *Product, messageID string, outcome pb.DeliveryOutcome) *pb.ReportDeliveryRequest {
	return &pb.ReportDeliveryRequest{ProjectId: p.ID, MessageId: messageID, Outcome: outcome, Detail: "550 5.1.1 no such mailbox"}
}

// attackMailReportsOnHer has somebody who does not carry a product's mail report that a message of it did not arrive.
// Nobody may but the service with that product's own credential, and it says nothing about another product's mail.
func attackMailReportsOnHer(w *World) {
	w.T.Helper()
	const hers = "alice@example.com"
	harbour, meadow := w.Product, w.Another("Meadow")
	alice := w.Person(hers)
	alice.SignUp()
	sent := mailedCode(alice)
	own := meadow.Service("delivery_reporter")

	for _, outcome := range []pb.DeliveryOutcome{
		pb.DeliveryOutcome_DELIVERY_OUTCOME_BOUNCED, pb.DeliveryOutcome_DELIVERY_OUTCOME_COMPLAINED,
	} {
		says := attackMailReports(harbour, sent.ID, outcome)
		Refused(w, w.client(harbour.Host, nil).ReportDelivery, says, connect.CodeUnauthenticated, refusal.MissingBearer)
		Refused(w, own.ReportDelivery, says, connect.CodeUnauthenticated, refusal.CredentialRefused)
		for kind := range credentialHeaders {
			if kind == "delivery_reporter" {
				continue
			}
			made := harbour.credential(kind)
			key := cmp.Or(made.GetRawKey(), made.GetPublicId())
			reason := refusal.MissingBearer
			if kind == "secret" {
				// The whole key goes where a project key goes. It is no project's, and the call is refused before it is read.
				reason = ""
			}
			Refused(w, harbour.serves(kind, key).ReportDelivery, says, connect.CodeUnauthenticated, reason)
			Refused(w, harbour.serves("delivery_reporter", key).ReportDelivery, says,
				connect.CodeUnauthenticated, refusal.CredentialRefused)
		}
		Refused(w, harbour.Service(resourceServer).ReportDelivery, says, connect.CodeUnauthenticated, refusal.MissingBearer)

		// Under his own product's name he may, and there her message is nobody's.
		hersThere := Do(w, own.ReportDelivery, attackMailReports(meadow, sent.ID, outcome))
		nobodys := Do(w, own.ReportDelivery, attackMailReports(meadow, "a-message-nobody-sent", outcome))
		Same(w.T, "the answers for another product's message and for nobody's", hersThere, nobodys)
	}
	Equal(w.T, "the addresses that are held up", w.Database.Kept("undeliverable_addresses", ""), 0)

	// He has his own product write to her, and reports that. It holds up her address there and nowhere else.
	atHis := mailTyped(meadow, hers)
	Do(w, own.ReportDelivery, attackMailReports(meadow, atHis.ID, pb.DeliveryOutcome_DELIVERY_OUTCOME_BOUNCED))
	mailHeldUp(meadow, hers)
	w.Pass(time.Minute)
	alice.Device("Phone").SignIn(alice.Code(hers))
	Equal(w.T, "how often her product hears that she cannot be reached", len(w.Events.Heard("address.unreachable")), 0)
}

// attackMailMarksForHer has the relay report that she marked the product's mail as unwanted, as it does when somebody
// she passed a mail on to did that. She gets each code she asks for and each warning all the same.
func attackMailMarksForHer(w *World) {
	w.T.Helper()
	const hers = "alice@example.com"
	alice := w.Person(hers)
	laptop := alice.SignUp()
	for range 3 { // As many mails that came back hold an address up for longest.
		letter := mailedCode(alice)
		Do(w, w.Post.reporter(w.Product).ReportDelivery,
			attackMailReports(w.Product, letter.ID, pb.DeliveryOutcome_DELIVERY_OUTCOME_COMPLAINED))
	}
	w.Pass(time.Minute)
	alice.Device("Phone").SignIn(alice.Code(hers))
	warned := mailThatCame(w, hers, func() { laptop.MakePasskey("Laptop") })
	Equal(w.T, "the warning that comes to somebody whose mail was marked as unwanted", warned.Kind, "way_added")
}

// attackMailAsksForHer asks for a code to her address as often as one goes there. The code she asked for herself still
// works, and only that way waits, for no longer than a minute.
func attackMailAsksForHer(w *World) {
	w.T.Helper()
	const hers, number = "alice@example.com", "+447700900123"
	alice := w.Person(hers, number)
	laptop := alice.SignUp()
	laptop.Add(alice.Code(number))
	passkey := laptop.MakePasskey("Laptop")

	stranger := w.Person("mallory@mallory.example").Device("Mallory's laptop")
	asks := func(times int) {
		for range times {
			w.Pass(time.Minute)
			stranger.Begin(Typed{Name: hers}, attackSignUse)
			for range 3 {
				stranger.CannotBegin(Typed{Name: hers}, attackSignUse, connect.CodeResourceExhausted, refusal.ProofAskedTooSoon)
			}
		}
	}
	asks(10)
	w.Pass(time.Minute)
	tablet := alice.Device("Tablet")
	own := attackSignOwn(tablet, hers)
	asks(3)

	phone := alice.Device("Phone")
	waits := phone.CannotBegin(Typed{Name: hers}, attackSignUse, connect.CodeResourceExhausted, refusal.ProofAskedTooSoon)
	retry, says := waits.Detail.(*errdetails.RetryInfo)
	if !says {
		w.T.Fatalf("whoever has to wait for a code is not told how long: %s", inWords(waits.Detail))
	}
	if wait := retry.GetRetryDelay().AsDuration(); wait <= 0 || wait > time.Minute {
		w.T.Errorf("whoever has to wait for a code is told to wait %v", wait)
	}
	in := Do(w, tablet.FinishProof, own.answering(nil))
	Equal(w.T, "whom her own code signs in", in.GetSignedIn().GetUser().GetId(), alice.ID)

	phone.SignIn(passkey)
	alice.Device("Watch").SignIn(alice.Code(number))
	laptop.Works()
	w.Pass(retry.GetRetryDelay().AsDuration())
	alice.Device("New phone").SignIn(alice.Code(hers))
}

// attackMailLocksHer guesses at her password until none is looked at any more, not the right one either. Every other way
// signs her in, and what she has open stays open.
func attackMailLocksHer(w *World) {
	w.T.Helper()
	const hers = "alice@example.com"
	alice := w.Person(hers)
	laptop := alice.SignUp()
	passkey := laptop.MakePasskey("Laptop")
	password := laptop.SetPassword("Four blue boats at anchor! 7")

	stranger := w.Person("mallory@mallory.example").Device("Mallory's laptop")
	for i := range config.DefaultLoginMaxFailedAttempts {
		stranger.CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong,
			Password{Name: hers, Secret: "a guess at her password, number " + strconv.Itoa(i)})
	}
	alice.Device("Desk").CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, password)

	alice.Device("Phone").SignIn(passkey)
	w.Pass(time.Minute)
	alice.Device("Tablet").SignIn(alice.Code(hers))
	laptop.Works()

	w.Pass(config.DefaultLoginLockoutSeconds * time.Second)
	alice.Device("Desk").SignIn(password)
}

// attackMailPicture is where a mark is on whichever host it is on, and attackMailOwnMarks is the host of the product's
// own one.
const (
	attackMailPicture  = "/acme.png"
	attackMailOwnMarks = "images.harbour.example"
)

// attackMailWatched has the admin of a company try for a mark that tells them who sees it: on a server of their own, on
// one that sends everybody on to it, on one inside the network, and as a drawing that runs a script. None is taken, for
// the company or for an app of it. It returns a check that nobody asked those servers for a picture, the service either.
func attackMailWatched(c *Company) (nobodyLooked func()) {
	w := c.w
	w.T.Helper()
	const own = "pictures.mallory.example"
	pictures := w.Outside.Serve(own, http.HandlerFunc(func(a http.ResponseWriter, _ *http.Request) {
		a.Header().Set("Content-Type", "image/png")
	}))
	elsewhere := w.Outside.Serve("short.example", http.RedirectHandler(pictures.URL+attackMailPicture, http.StatusFound))

	drawing := base64.StdEncoding.EncodeToString([]byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`))
	admin := c.Admin()
	_, app := admin.newApp("Board", pb.AppKind_APP_KIND_OIDC)
	for _, mark := range []string{
		pictures.URL + attackMailPicture,
		"https://" + own + attackMailPicture,
		"//" + own + attackMailPicture,
		elsewhere.URL + attackMailPicture,
		"https://" + elsewhere.Name + attackMailPicture,

		"https://" + lookMarks + "@" + own + attackMailPicture,
		"https://" + lookMarks + "." + own + attackMailPicture,
		"https://" + own + `\@` + lookMarks + attackMailPicture,
		"https://" + own + "#@" + lookMarks + attackMailPicture,
		"https://m\u0430rks.example" + attackMailPicture,

		"https://127.0.0.1" + attackMailPicture,
		"https://[::1]" + attackMailPicture,
		"https://2130706433" + attackMailPicture,
		"https://localhost" + attackMailPicture,
		"https://169.254.169.254/latest/meta-data/",

		"data:image/svg+xml;base64," + drawing,
		"https://" + lookMarks + "/acme.svg#<script>alert(1)</script>",
		"javascript:alert(1)",
	} {
		_, refused := Try(w, admin.SetTenantLook, &pb.SetTenantLookRequest{TenantId: c.ID, Look: &pb.TenantLook{LogoUrl: mark}})
		if refused == nil || refused.Code != connect.CodeInvalidArgument || refused.Reason != refusal.LookMarkHost {
			w.T.Errorf("a company's mark at %q must be refused for its host, and got %+v", mark, refused)
		}
		app.App.LogoUrl = mark
		_, refused = Try(w, admin.SetTenantApp, &pb.SetTenantAppRequest{
			TenantId: c.ID, Type: pb.OIDCClientType_OIDC_CLIENT_TYPE_CONFIDENTIAL, Settings: app, ClientRequestId: randomHex(16),
		})
		if refused == nil || refused.Code != connect.CodeInvalidArgument || refused.Reason != refusal.AppMarkInvalid {
			w.T.Errorf("an app's mark at %q must be refused for its host, and got %+v", mark, refused)
		}
	}
	Equal(w.T, "the mark of a company whose every one was refused", lookOf(c.product, c.ID).GetLogoUrl(), "")

	return func() {
		w.T.Helper()
		w.Settle()
		Equal(w.T, "how often a server of a company's own was asked for a picture",
			len(pictures.Asked(attackMailPicture))+len(elsewhere.Asked(attackMailPicture)), 0)
	}
}

// attackMailPictures are the hosts that a reader's program asks when it loads the pictures of a mail, each once. What
// else is in the HTML part is a link to the product's own app, which only the reader opens.
func attackMailPictures(p *Product, l Letter) []string {
	w := p.w
	w.T.Helper()
	var asked []string
	for _, address := range attackMailLoads(w, l) {
		if strings.HasPrefix(address, w.appOf(p.ID)+"/") {
			continue
		}
		at, err := url.Parse(address)
		if err != nil {
			w.T.Fatalf("a %s has an address that cannot be read: %v", l.Kind, err)
		}
		asked = append(asked, at.Host)
	}
	slices.Sort(asked)
	return slices.Compact(asked)
}

// attackMailDrawn puts a company's mark on a host the product names. Whoever opens a mail or a page asks that host and
// no other, whatever else stands in the address, until the product names the host no more. Then nobody asks it, also
// not for a mark that was right when it was saved.
func attackMailDrawn(c *Company) {
	w, p := c.w, c.product
	w.T.Helper()
	const reader = "alice@example.com"
	hosts := func(l Letter) []string { return attackMailPictures(p, l) }
	mark, both := "", []string{attackMailOwnMarks, lookMarks}
	Refused(w, c.Admin().SetTenantLook, &pb.SetTenantLookRequest{TenantId: c.ID, Look: &pb.TenantLook{
		LogoUrl: "https://" + lookMarks + `/acme.svg"onerror="alert(1)`, Version: lookOf(p, c.ID).GetVersion(),
	}}, connect.CodeInvalidArgument, refusal.LookMarkHost)
	for i, rest := range []string{"/out?to=https://pictures.mallory.example" + attackMailPicture, attackMailPicture} {
		mark = "https://" + lookMarks + rest
		lookSaves(c.Admin(), &pb.TenantLook{LogoUrl: mark, Version: lookOf(p, c.ID).GetVersion()})
		letter := c.Admin().Invite("reader-" + strconv.Itoa(i) + "@example.com").Letter
		Equal(w.T, "whom a reader's program asks for the pictures of a mail with the mark "+mark, hosts(letter), both)
	}

	laptop := w.Person(reader).SignUp()
	w.Pass(time.Minute)
	laptop.Accept(c.Admin().Invite(reader), laptop.Person.Code(reader))
	waiting := c.Admin().Invite("bob@example.com")
	shown := func() map[string]string {
		page := Do(w, p.GetTenantInvitation, &pb.GetTenantInvitationRequest{Token: waiting.Token}).GetLook()
		return map[string]string{
			"the sign-in page":          lookOf(p, c.ID).GetLogoUrl(),
			"the page of an invitation": page.GetTenant().GetLogoUrl(),
			"the list of companies":     laptop.Opens()[c.ID].GetLogoUrl(),
		}
	}
	Equal(w.T, "the mark of a company", shown(), map[string]string{
		"the sign-in page": mark, "the page of an invitation": mark, "the list of companies": mark,
	})

	p.SetSetting("look.logo_hosts", []string{attackMailOwnMarks})
	Equal(w.T, "a mark on a host the product names no more", shown(), map[string]string{
		"the sign-in page": "", "the page of an invitation": "", "the list of companies": "",
	})
	Equal(w.T, "whom a reader's program asks for pictures then", hosts(c.Admin().Invite("carol@example.com").Letter), []string{attackMailOwnMarks})
}

// attackMailDressesUp has the owner of a company called Acme make it look like the Acme people know: by its name, its
// mark, its help and its domain. Everywhere the look is shown it says which domain is really his, or that none is. At
// the other Acme he changes nothing, neither from his own company nor as an admin there whose duties are others.
func attackMailDressesUp(his *Company) {
	w, p := his.w, his.product
	w.T.Helper()
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	theirs := lookSaves(acme.Admin(), &pb.TenantLook{
		LogoUrl: "https://" + lookMarks + attackMailPicture, Help: "Ask the desk, extension 200", Version: lookOf(p, acme.ID).GetVersion(),
	})
	Equal(w.T, "the domain of the company people know", theirs.GetDomain(), "acme.example")

	shows := func(reader, domain, says string) {
		w.T.Helper()
		copied := proto.CloneOf(theirs)
		copied.TenantId, copied.Version = his.ID, lookOf(p, his.ID).GetVersion()
		saved := lookSaves(his.Admin(), copied)
		Equal(w.T, "the look of a company that takes over another's", lookOf(p, his.ID), saved)
		invitation := his.Admin().Invite(reader)
		mailSays(w, invitation.Letter, "The company calls itself “Acme”", says)
		mailNeverSays(w, invitation.Letter, "acme.example")
		page := Do(w, p.GetTenantInvitation, &pb.GetTenantInvitationRequest{Token: invitation.Token}).GetLook()
		Equal(w.T, "the domain that stands beside the name of such a company",
			[]string{saved.GetDomain(), page.GetTenant().GetDomain(), his.Founder.Opens()[his.ID].GetDomain()},
			[]string{domain, domain, domain})
	}
	shows("frank@example.com", "", "It has not shown that any web address belongs to it.")
	his.Admin().Verify("acme-invoices.example")
	shows("gina@example.com", "acme-invoices.example", "It has shown that acme-invoices.example belongs to it.")

	mallory := his.Founder
	changes := []*pb.TenantLook{
		{LogoUrl: theirs.GetLogoUrl(), Help: "Ask Mallory, extension 900", Version: theirs.GetVersion()},
		{Version: theirs.GetVersion()}, // It would take everything away.
	}
	for _, look := range changes {
		Refused(w, his.Admin().SetTenantLook, &pb.SetTenantLookRequest{TenantId: acme.ID, Look: look},
			connect.CodePermissionDenied, refusal.CallerOtherTenant)
	}
	attackPlace(acme, mallory, identity.RoleAdmin, identity.DutyPeople, identity.DutyDomains)
	inside := attackEnters(mallory, acme)
	for _, look := range changes {
		Refused(w, inside.SetTenantLook, &pb.SetTenantLookRequest{TenantId: acme.ID, Look: look},
			connect.CodePermissionDenied, refusal.CallerTenantDuty)
	}
	Equal(w.T, "the look of a company after others tried to change it", lookOf(p, acme.ID), theirs)
	Equal(w.T, "how often its look changed", len(doorsAudit(acme.Admin(), "look_changed")), 1)
}

// attackMailHostsLook is what a host looks like that has a look of its own. No product here asked to look like it.
const attackMailHostsLook = `{"name":"Northwind","logo_url":"https://identity.example/northwind.png","logo_hosts":["identity.example"],` +
	`"color":"#224466","support":"help@identity.example","terms_url":"https://identity.example/terms",` +
	`"privacy_url":"https://identity.example/privacy","sender_address":"` + attackMailHost + `","sender_name":"Northwind",` +
	`"reply_to":"help@identity.example","text_name":"Northwind","link_base":"https://identity.example","authenticator_name":"Northwind"}`

// attackMailNobodys is a host name that no product has.
const attackMailNobodys = "auth.nobody.example"

// attackMailNames are what tells that something is the host's, or one of some products'.
func attackMailNames(others ...*Product) []string {
	names := []string{"Northwind", "identity.example"}
	for _, p := range others {
		names = append(names, p.Name) // It is in each address of the product too.
	}
	return names
}

// attackMailNamesNone fails for each of some names that something says, however it is written. It does not print what
// was said, as that may hold a link.
func attackMailNamesNone(w *World, what, said string, never []string) {
	w.T.Helper()
	for _, name := range never {
		if strings.Contains(strings.ToLower(said), strings.ToLower(name)) {
			w.T.Errorf("%s names %s", what, name)
		}
	}
}

// attackMailOwn checks that a mail is one product's in all it says, and that each of its links leads to the product's
// own app.
func attackMailOwn(p *Product, l Letter, never []string) {
	w := p.w
	w.T.Helper()
	what := "a mail of the kind " + l.Kind
	attackMailNamesNone(w, what, strings.Join([]string{l.From, l.ReplyTo, l.Subject, l.Text, l.HTML}, "\n"), never)
	Equal(w.T, "who "+what+" is from", mailFrom(w, l), mail.Address{Name: p.Name, Address: "login@" + p.Host})
	leads := attackMailLoads(w, l)
	for _, link := range linksIn(l.Text) {
		leads = append(leads, link.href)
	}
	if len(leads) == 0 {
		w.T.Errorf("%s has no link, and one was asked for", what)
	}
	for _, link := range leads {
		if !strings.HasPrefix(link, w.appOf(p.ID)+"/") {
			w.T.Errorf("%s has a link that leads elsewhere than to %s", what, w.appOf(p.ID)) // The link would be a secret.
		}
	}
}

// attackMailSaysElsewhere are the headers by which a call can say that it came to another product than it did.
func attackMailSaysElsewhere(other *Product) []http.Header {
	origin := "https://" + other.Host
	return []http.Header{
		oneHeader("X-Forwarded-Host", other.Host),
		oneHeader("X-Forwarded-Server", other.Host),
		oneHeader("X-Original-Host", other.Host),
		oneHeader("X-Original-Url", origin+"/"),
		oneHeader("X-Host", other.Host),
		oneHeader("Forwarded", "host="+other.Host+";proto=https"),
		oneHeader("Origin", origin),
		oneHeader("Referer", origin+"/"),
		oneHeader("X-Product", other.Name),
	}
}

// attackMailCallsElsewhere has Mallory make every call that shows a page or mails a link to Alice, and say in a header
// that it came to another product. Nothing that comes of it is different, and each link leads to the product's own app.
func attackMailCallsElsewhere(p, other *Product) {
	w := p.w
	w.T.Helper()
	const hers = "alice@example.com"
	p.Person(hers).SignUp()
	his := w.Company("Acme", p.Person("mallory@mallory.example"))
	board, waiting := p.AddApp("Board", pb.AppKind_APP_KIND_OIDC), his.Admin().Invite("erin@example.com")
	back, never := w.appOf(p.ID)+signedInPath, attackMailNames(other)
	shows := func(by Client, sent http.Header) []string {
		w.T.Helper()
		return []string{
			inWords(Do(w, by.GetLook, &pb.GetLookRequest{Product: p.ID})),
			inWords(Do(w, by.GetTenantInvitation, &pb.GetTenantInvitationRequest{Token: waiting.Token})),
			attackMailDoor(board, p.Host, sent),
			attackSignFetch(w, nil, http.MethodGet, "https://"+p.Host+apps.DiscoveryPath, "", sent).body,
		}
	}
	asksForCode := func(by Client, use pb.ProofUse, address string) {
		w.T.Helper()
		Do(w, by.StartProof, &pb.StartProofRequest{
			Use: use, Way: pb.Way_WAY_EMAIL_CODE, Address: address, Product: p.ID, RedirectUri: back,
		})
	}
	resets := &pb.RequestPasswordResetRequest{Email: hers, ReturnTo: back, Product: p.ID}

	right := shows(p.Client, nil)
	for _, sent := range attackMailSaysElsewhere(other) {
		w.Pass(10 * time.Minute) // After that, each of these mails may go to the same address again.
		inside := his.Admin()
		as := func(access string) Client {
			signed := sent.Clone()
			signed.Set("Authorization", "Bearer "+access)
			return w.client(p.Host, signed)
		}
		stranger := w.client(p.Host, sent)
		Equal(w.T, "what the product shows to a call with "+inWords(sent), shows(stranger, sent), right)
		for _, asks := range []func(){
			func() { asksForCode(stranger, attackSignUse, hers) },
			func() { asksForCode(as(his.Founder.Access), pb.ProofUse_PROOF_USE_ONE_CALL, "alice@example.net") },
			func() { Do(w, stranger.RequestPasswordReset, resets) },
			func() {
				Do(w, as(inside.Access).CreateTenantInvitation, &pb.CreateTenantInvitationRequest{
					TenantId: his.ID, Email: hers, Role: identity.RoleMember, ClientRequestId: randomHex(16),
				})
			},
		} {
			attackMailOwn(p, mailThatCame(w, "", asks), never)
		}
	}

	// At a host that is nobody's, and at another port, a call that names the product gets the same mails.
	for _, host := range []string{attackMailNobodys, p.Host + ":8443"} {
		w.Pass(10 * time.Minute)
		stranger := w.client(host, nil)
		attackMailOwn(p, mailThatCame(w, "", func() { asksForCode(stranger, attackSignUse, hers) }), never)
		attackMailOwn(p, mailThatCame(w, "", func() { Do(w, stranger.RequestPasswordReset, resets) }), never)
	}
	attackMailAtNeighbour(p, other, board, waiting)
}

// attackMailAtNeighbour takes what is one product's to the host of another. There it is unknown, and nothing is sent.
func attackMailAtNeighbour(p, other *Product, a *App, waiting *Invitation) {
	w := p.w
	w.T.Helper()
	w.Pass(10 * time.Minute)
	other.opensApps(pb.AppKind_APP_KIND_OIDC) // So the other product answers for apps, and knows none of this one's.
	came := len(w.Post.To(""))
	refused := []*Refusal{
		Refused(w, other.StartProof, &pb.StartProofRequest{
			Use: attackSignUse, Way: pb.Way_WAY_EMAIL_CODE, Address: "alice@example.com", Product: p.ID,
		}, connect.CodeInvalidArgument, refusal.ProductUnknown),
		Refused(w, other.RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: "alice@example.com", Product: p.ID},
			connect.CodeInvalidArgument, refusal.ProductUnknown),
		Refused(w, other.GetLook, &pb.GetLookRequest{Product: p.ID}, connect.CodeInvalidArgument, refusal.ProductUnknown),
		Refused(w, other.GetTenantInvitation, &pb.GetTenantInvitationRequest{Token: waiting.Token},
			connect.CodeNotFound, refusal.InvitationNotFound),
	}
	for _, one := range refused {
		attackMailNamesNone(w, "the refusal "+string(one.Reason)+" at another product", one.Says, attackMailNames(p, other))
	}
	Equal(w.T, "where another product sends somebody who opens an app that is not its own",
		attackMailDoor(a, other.Host, nil), strconv.Itoa(http.StatusBadRequest))
	Equal(w.T, "how many mails came of calls at another product's host", len(w.Post.To(""))-came, 0)
}

// attackMailDoor is how a host answers a browser that wants to open an app: with which status, and the page it sends it
// to. The number of the request in that page's address is another one each time, and is left out.
func attackMailDoor(a *App, host string, sent http.Header) string {
	w := a.w
	w.T.Helper()
	asks := strings.Replace(a.site.asksToOpen(randomHex(16), appBegan{nonce: randomHex(16), verifier: randomHex(32)}, nil),
		"https://"+a.product.Host, "https://"+host, 1)
	answer := attackSignFetch(w, nil, http.MethodGet, asks, "", sent)
	page, _, _ := strings.Cut(answer.header.Get("Location"), "?")
	return strings.TrimSpace(strconv.Itoa(answer.status) + " " + page)
}

// attackMailLeadsElsewhere has Mallory ask for links that lead on to another product, to the host, or to a page that
// only looks like the product's. Each is refused before anything is sent, and the refusal does not repeat the page.
func attackMailLeadsElsewhere(p, other *Product) {
	w := p.w
	w.T.Helper()
	const hers = "alice@example.com"
	p.Person(hers).SignUp()
	w.Settle()
	google, came := w.Provider("google"), len(w.Post.To(""))
	never := append(attackMailNames(other), "mallory")
	for _, page := range []string{
		w.appOf(other.ID) + signedInPath,
		"https://" + other.Host + "/",
		"https://identity.example/",
		w.appOf(p.ID) + ".mallory.example/",
		w.appOf(p.ID) + "@mallory.example/",
		w.appOf(p.ID) + ":8443" + signedInPath,
	} {
		w.Pass(time.Minute) // One network may ask for few links in a minute.
		for _, refused := range []*Refusal{
			Refused(w, p.StartProof, &pb.StartProofRequest{
				Use: attackSignUse, Way: pb.Way_WAY_EMAIL_CODE, Address: hers, Product: p.ID, RedirectUri: page,
			}, connect.CodeInvalidArgument, refusal.ReturnNotAllowed),
			Refused(w, p.StartProof, &pb.StartProofRequest{
				Use: attackSignUse, Way: pb.Way_WAY_PROVIDER, Provider: google.Name, Product: p.ID, RedirectUri: page,
			}, connect.CodeInvalidArgument, refusal.ReturnNotAllowed),
			Refused(w, p.RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: hers, Product: p.ID, ReturnTo: page},
				connect.CodeInvalidArgument, refusal.PasswordResetPageInvalid),
		} {
			attackMailNamesNone(w, "the refusal of a page to come back to", refused.Says, never)
		}
		hosted := attackSignFetch(w, nil, http.MethodGet,
			"https://"+p.Host+"/oauth/start/"+google.Name+"?return_to="+url.QueryEscape(page), "", nil)
		Equal(w.T, "how a sign-in that leads to "+page+" is answered", hosted.status, http.StatusBadRequest)
		attackMailNamesNone(w, "the page that refuses it", attackMailAnswer(hosted), never)
	}
	Equal(w.T, "how many mails came of asking for links that lead elsewhere", len(w.Post.To(""))-came, 0)
}

// attackMailSaysNothing looks at a product that has no name, no sender, no mark and no pages, between one that has all
// of them and a host that has too. Its places are empty and it sends nothing, and its list says what is missing. The
// host's name comes only once the host's staff say so.
func attackMailSaysNothing(p, other *Product) {
	w := p.w
	w.T.Helper()
	const noName = connect.CodeFailedPrecondition
	lookComplete(other)
	never := attackMailNames(p, other)
	quill := w.Another("Quill")
	alice := quill.Person("alice@example.com", "+447700900123")
	passkey := alice.SignUp().MakePasskey("Laptop")
	quill.host.configure(w.Staffed(), quill, Setting{"passkey", map[string]string{
		"source": "project", "rp_id": site(quill.Name), "origin": w.appOf(quill.ID),
	}})
	for _, one := range []string{"look.name", "look.sender_address", "look.link_base"} {
		quill.SetSetting(one, "")
	}
	w.Pass(time.Minute)
	mails, texts := len(w.Post.To(alice.Names[0])), len(w.Texts.To(alice.Names[1]))

	Equal(w.T, "the look of a product that says nothing of itself",
		Do(w, quill.GetLook, &pb.GetLookRequest{Product: quill.ID}).GetLook(), &pb.Look{Languages: []string{"en"}})
	Equal(w.T, "the list of a product that says nothing of itself", seenStates(quill), map[string]string{
		"mail_from": "missing", "mail_reply_to": "missing", "mail_links": "missing", "invitation_page": "missing",
		"legal_links": "missing", "languages": "missing", "authenticator": "missing", "own_pages": "missing",
		"text_from": "host", "passkey_prompt": "ok",
	})
	for _, one := range seenList(quill) {
		attackMailNamesNone(w, "the entry "+one.GetId()+" of its list", one.GetShows(), never)
	}

	phone := alice.Device("Phone")
	phone.SignIn(passkey)
	Equal(w.T, "the name in the prompt for a passkey", seenAtPasskey(phone), site(quill.Name))
	said := []*Refusal{Refused(w, phone.BeginTotpSetup, &pb.BeginTotpSetupRequest{}, noName, refusal.LookNameMissing)}
	for _, name := range alice.Names {
		said = append(said, alice.Device("Kiosk").CannotBegin(Typed{Name: name}, attackSignUse, noName, refusal.LookNameMissing))
	}
	for _, refused := range said {
		attackMailNamesNone(w, "the refusal of a product with no name", refused.Says, never)
	}
	Equal(w.T, "how many mails and texts came from a product with no name",
		[]int{len(w.Post.To(alice.Names[0])) - mails, len(w.Texts.To(alice.Names[1])) - texts}, []int{0, 0})

	quill.host.configure(w.Staffed(), quill, Setting{"look.source", "host_default"})
	Equal(w.T, "the name of a product that the host's staff lent theirs",
		Do(w, quill.GetLook, &pb.GetLookRequest{Product: quill.ID}).GetLook().GetName(), "Northwind")
}

// attackMailAnswer is all that a browser is told in one answer: the names and values of its headers, and the page.
func attackMailAnswer(a attackSignAnswer) string {
	said := []string{a.body}
	for name, values := range a.header {
		said = append(said, name+": "+strings.Join(values, " "))
	}
	return strings.Join(said, "\n")
}

// attackMailAnswers goes to each address of a product where something can be wrong, and to the same ones of a host that
// is nobody's. No answer names the host or another product, not in the name of a cookie or a header either.
func attackMailAnswers(p, other *Product) {
	w := p.w
	w.T.Helper()
	never := attackMailNames(other)
	alice := p.Person("alice@example.com")
	alice.SignUp().MakePasskey("Laptop")
	p.opensApps(pb.AppKind_APP_KIND_OIDC) // A product says nothing of itself to apps until its owner turns that on.
	for what, says := range lookAtRefusals(alice) {
		attackMailNamesNone(w, what, says, never)
	}

	google := w.Provider("google")
	signsIn := "/oauth/start/" + google.Name + "?" + url.Values{
		"return_to": {w.appOf(p.ID) + signedInPath}, "code_challenge": {oauth.CodeChallengeS256(strings.Repeat("a-verifier-", 5))},
		"code_challenge_method": {"S256"},
	}.Encode()
	pages := []string{
		"/auth/", apps.SignInPath + "?request_id=nobodys", apppages.AppsPath, apps.SignedOutPath, ui.CodePagePath + "?code=forged",
		apps.AuthorizePath + "?client_id=nobodys&state=forged", apps.DiscoveryPath, apps.KeysPath, apps.SAMLMetaPath, apps.EndSessionPath,
		apps.EndSessionPath + "?post_logout_redirect_uri=" + url.QueryEscape(w.appOf(other.ID)+"/"),
		signsIn, "/oauth/callback/" + google.Name + "?code=forged&state=forged", "/company/nobodys/return?code=forged&state=forged",
		middleware.ConsolePathPrefix, "/nowhere",
	}
	calls := []string{
		identityv1connect.IdentityServiceFinishProofProcedure, identityv1connect.IdentityServiceGetCurrentUserProcedure,
		strings.Replace(identityv1connect.IdentityServiceGetLookProcedure, "GetLook", "Nothing", 1),
	}
	cookies := 0
	for _, at := range []struct {
		host  string
		never []string
	}{
		{p.Host, never},
		{attackMailNobodys, attackMailNames(p, other)},
	} {
		for _, page := range pages {
			answer := attackSignFetch(w, nil, http.MethodGet, "https://"+at.host+page, "", nil)
			attackMailNamesNone(w, at.host+page, attackMailAnswer(answer), at.never)
			cookies += len(answer.header.Values("Set-Cookie"))
		}
		for _, call := range calls {
			for _, body := range []string{`{}`, `{"nonsense"`} {
				answer := attackSignFetch(w, nil, http.MethodPost, "https://"+at.host+call, body, oneHeader("Content-Type", "application/json"))
				attackMailNamesNone(w, "a call of "+call+" at "+at.host, attackMailAnswer(answer), at.never)
			}
		}
	}
	if cookies == 0 {
		w.T.Error("none of the answers set a cookie, so the name of none was looked at")
	}
	attackMailDiscovered(p)
}

// attackMailDiscovered checks that all a product says of itself to apps is at its own address.
func attackMailDiscovered(p *Product) {
	w := p.w
	w.T.Helper()
	said := attackSignFetch(w, nil, http.MethodGet, "https://"+p.Host+apps.DiscoveryPath, "", nil).body
	var found map[string]any
	if err := json.Unmarshal([]byte(said), &found); err != nil {
		w.T.Fatalf("reading what %s says of itself to apps: %v", p.Name, err)
	}
	Equal(w.T, "who an app is told that it asks", found["issuer"], any("https://"+p.Host+apps.IssuerPath))
	for name, value := range found {
		if address, ok := value.(string); ok && !strings.HasPrefix(address, "https://"+p.Host+"/") {
			w.T.Errorf("the %s of %s is at %s", name, p.Name, address)
		}
	}
}

// attackMailWhen is the time it is, as news says when something happened.
func attackMailWhen(w *World) string {
	return w.Clock.Now().UTC().Format("2 January 2006 at 15:04 UTC")
}

// attackMailCame says of what kind some news is and when it says that this happened, in no order.
func attackMailCame(news []Letter) []string {
	came := make([]string, len(news))
	for i, happened := range mailHappened(news) {
		came[i] = news[i].Kind + " on " + happened
	}
	slices.Sort(came)
	return came
}

// attackMailChange is a change to the ways into an account, asked for on a device that is open and proved a moment ago.
type attackMailChange struct {
	name string
	// tells is the kind of its news, and audited what the list of the product's owner calls it, where it is in there.
	tells, audited string
	// ready does all that comes before the change, and returns the one call that makes it.
	ready func() (makes func() *Refusal)
}

// attackMailPasskey makes a passkey on a device, and returns what asks for it to be kept.
func attackMailPasskey(d *Device) *pb.CompletePasskeyRegistrationRequest {
	d.w.T.Helper()
	const name = "Key"
	begun := Do(d.w, d.BeginPasskeyRegistration, &pb.BeginPasskeyRegistrationRequest{DeviceName: name})
	_, credential := newPasskey(d.w, begun.GetOptionsJson())
	return &pb.CompletePasskeyRegistrationRequest{
		ChallengeId: begun.GetChallengeId(), CredentialJson: credential, DeviceName: name,
	}
}

// attackMailBecomesMain asks for one of the names of an account to be its main one.
func attackMailBecomesMain(d *Device, name string) *pb.UpdateIdentifierRequest {
	d.w.T.Helper()
	return &pb.UpdateIdentifierRequest{IdentifierId: d.Has(name).GetId(), Main: proto.Bool(true)}
}

// attackMailChanges are the changes that let somebody else into an account whose open device they hold: ways in of
// theirs, and an address she reads less in the place of the one she reads.
func attackMailChanges(d *Device, less string, theirs *Person) []attackMailChange {
	w := d.w
	return []attackMailChange{
		{"a passkey", "way_added", "passkey_added", func() func() *Refusal {
			asks := attackMailPasskey(d)
			return func() *Refusal { return raceOneCall(w, d.CompletePasskeyRegistration, asks) }
		}},
		{"a phone", "way_added", "identity_linked", func() func() *Refusal {
			asks := signInAdding(d.Shown(theirs.Code(theirs.Names[0])))
			return func() *Refusal { return raceOneCall(w, d.AddIdentifier, asks) }
		}},
		{"another main address", "main_address_changed", "", func() func() *Refusal {
			asks := attackMailBecomesMain(d, less)
			return func() *Refusal { return raceOneCall(w, d.UpdateIdentifier, asks) }
		}},
		{"an authenticator", "way_added", "totp_enabled", func() func() *Refusal {
			begun := Do(w, d.BeginTotpSetup, &pb.BeginTotpSetupRequest{})
			for _, code := range begun.GetRecoveryCodes() {
				w.secret("a recovery code", code)
			}
			asks := &pb.VerifyTotpSetupRequest{Code: d.scans(begun.GetQrCodeUri()).Now()}
			return func() *Refusal { return raceOneCall(w, d.VerifyTotpSetup, asks) }
		}},
	}
}

// attackMailUntold has Mallory change the ways into Alice's account at her open laptop while the relay takes no mail.
// Where the news of a change cannot be written, the change is not made either. Else it is made and has its line in the
// audit list, and both her addresses are told once the relay is back, with the time it happened.
func attackMailUntold(t *testing.T) {
	t.Helper()
	w := New(t)
	const second, his = "alice@example.net", "+447700900666"
	alice := w.Person("alice@example.com", second)
	laptop := alice.SignUp()
	laptop.MakePasskey("Laptop")
	laptop.Recently()
	laptop.Add(alice.Code(second))
	had := map[string]int{}
	for _, mailbox := range alice.Names {
		had[mailbox] = len(w.Post.To(mailbox))
	}

	w.Pass(time.Minute)
	since := w.Clock.Now()
	w.Post.Is(Failing)
	var told []string
	audited := map[string]int{}
	for _, change := range attackMailChanges(laptop, second, w.Person(his)) {
		w.Pass(time.Minute)
		makes := change.ready()
		mend := attackSignBreaks(w, "outgoing_messages")
		rows := raceRowsOf(w)
		refused := makes()
		changed := raceRowsOf(w).since(rows)
		mend()
		if refused == nil {
			t.Fatalf("%s: the service says that it was done, and the news of it could not be written", change.name)
		}
		Equal(t, "how "+change.name+" is refused whose news cannot be written", refused.Code, connect.CodeInternal)
		Equal(t, "what is another thing after "+change.name+" was refused", changed, map[string]string{})

		if refused := makes(); refused != nil {
			t.Fatalf("%s: refused while the relay takes no mail: %s", change.name, raceWords(refused))
		}
		told = append(told, change.tells+" on "+attackMailWhen(w))
		if change.audited != "" {
			audited[change.audited] = 1
		}
	}
	w.Settle()
	w.Post.Is(Well)
	w.Pass(time.Hour) // The longest that news waits for its next try.

	slices.Sort(told)
	for _, mailbox := range alice.Names {
		Equal(t, "the news that came to "+mailbox+" once the relay was back", attackMailCame(w.Post.To(mailbox)[had[mailbox]:]), told)
	}
	owner := w.Product.Staff("admin")
	for kind, times := range audited {
		lines := Do(w, owner.ListAuditEvents, &pb.ListAuditEventsRequest{
			TargetUserId: alice.ID, EventType: kind, StartTimeMs: since.UnixMilli(),
		}).GetEvents()
		Equal(t, "how many lines "+kind+" there are about her", len(lines), times)
	}
}

// attackMailCoversUp has Mallory add a passkey to Alice's account while the relay takes no mail, and do away with the
// trace at once. She is told of each thing he did, at the address she had when he did it.
func attackMailCoversUp(t *testing.T) {
	t.Helper()
	w := New(t)
	for i, tt := range []struct {
		name   string
		covers func(d *Device, made *pb.PasskeyCredentialInfo, hers, his string)
		tells  []string
	}{
		{"he signs out", func(d *Device, _ *pb.PasskeyCredentialInfo, _, _ string) { d.SignOut() }, []string{"way_added"}},
		{"he deletes the passkey", func(d *Device, made *pb.PasskeyCredentialInfo, _, _ string) {
			Do(w, d.DeletePasskey, &pb.DeletePasskeyRequest{CredentialId: made.GetCredentialId()})
		}, []string{"way_added", "way_removed"}},
		{"his address takes the place of hers", func(d *Device, _ *pb.PasskeyCredentialInfo, hers, his string) {
			Do(w, d.UpdateIdentifier, attackMailBecomesMain(d, his))
			Do(w, d.RemoveIdentifier, signInRemoving(d, hers))
		}, []string{"main_address_changed", "way_added", "way_removed"}},
		{"he closes the account", func(d *Device, _ *pb.PasskeyCredentialInfo, _, _ string) {
			Do(w, d.DeleteMyAccount, &pb.DeleteMyAccountRequest{})
		}, []string{"account_closing", "way_added"}},
	} {
		hers, his := "alice-"+strconv.Itoa(i)+"@example.com", "mallory-"+strconv.Itoa(i)+"@mallory.example"
		laptop := w.Person(hers).SignUp()
		laptop.MakePasskey("Laptop")
		laptop.Recently()
		laptop.Add(w.Person(his).Code(his)) // She was told of this one, and did not look.
		w.Pass(time.Minute)
		had := len(w.Post.To(hers))

		w.Post.Is(Failing)
		made := Do(w, laptop.CompletePasskeyRegistration, attackMailPasskey(laptop)).GetCredential()
		tt.covers(laptop, made, hers, his)
		want := make([]string, len(tt.tells))
		for n, kind := range tt.tells {
			want[n] = kind + " on " + attackMailWhen(w)
		}
		w.Settle()
		w.Post.Is(Well)
		w.Pass(time.Hour)
		Equal(t, "the news that came to her after "+tt.name, attackMailCame(w.Post.To(hers)[had:]), want)
	}
}

// attackMailInAQueue has Mallory fill the queue of two products with news to a mailbox that is there no longer, before
// he adds a passkey to Alice's account at one of them. Neither how much waits before hers nor that the relay turns all
// of it down holds hers back: it leaves in the same round.
func attackMailInAQueue(t *testing.T) {
	t.Helper()
	const his, waiting = "mallory@mallory.example", 30
	w := New(t, raceRoom())
	laptop := w.Person("alice@example.com").SignUp()
	var floods []*Device
	for _, p := range []*Product{w.Product, w.Another("Meadow")} {
		d := p.Person(his).SignUp()
		d.MakePasskey("Key")
		d.Recently()
		floods = append(floods, d)
	}
	w.Settle()
	w.Post.Refuses(his)
	for _, d := range floods {
		for range waiting {
			d.MakePasskey("Key")
		}
	}
	laptop.MakePasskey("Key")
	Equal(t, "how much news waits", w.Database.Kept("outgoing_messages", "sent_at_ms = 0"), len(floods)*waiting+1)

	if _, err := w.running()[0].server.Work(t.Context()); err != nil {
		t.Fatalf("sending what waits: %v", err)
	}
	hers := "user_id = '" + laptop.Person.ID + "' AND kind = 'way_added' AND sent_at_ms = 0"
	Equal(t, "how much of her news still waits after one round", w.Database.Kept("outgoing_messages", hers), 0)
	Equal(t, "how often she was told", signInTold(w, laptop.Person.Names[0], "way_added", ""), 1)
}

// attackMailPasskeys makes a passkey ready on the device of each of some people, for the call that has it kept.
func attackMailPasskeys(w *World) func(first, n int) []raceStep {
	return func(first, n int) []raceStep {
		w.T.Helper()
		devices := raceSignUps(w, raceStaff(first, n, "example.net"))
		asks := make([]*pb.CompletePasskeyRegistrationRequest, n)
		for i, d := range devices {
			asks[i] = attackMailPasskey(d)
		}
		return raceSteps(devices, nil, func(i int) *Refusal {
			return raceOneCall(w, devices[i].CompletePasskeyRegistration, asks[i])
		})
	}
}

// attackMailMains gives each of some people a second address, for the call that makes it their main one.
func attackMailMains(w *World) func(first, n int) []raceStep {
	return func(first, n int) []raceStep {
		w.T.Helper()
		devices, others := raceSignUps(w, raceStaff(first, n, "example.net")), raceStaff(first, n, "example.com")
		asks := make([]*pb.UpdateIdentifierRequest, n)
		for i, proof := range raceShown(w, devices, others) {
			Do(w, devices[i].AddIdentifier, signInAdding(proof))
			devices[i].Person.NowReads(others[i])
			asks[i] = attackMailBecomesMain(devices[i], others[i])
		}
		return raceSteps(devices, nil, func(i int) *Refusal {
			return raceOneCall(w, devices[i].UpdateIdentifier, asks[i])
		})
	}
}

// attackMailStopsSending cuts a service off while it sends the news of a new passkey, before each statement until the
// news is written down as sent. Another service goes on with it. Where the relay had taken it already it comes again
// under the id it had, so a mailbox shows it once.
func attackMailStopsSending(t *testing.T) {
	t.Helper()
	// takenOver is longer than anything is kept for the service that began it.
	const takenOver = 5 * time.Minute
	cut := newRaceCut(t)
	w := New(t, Servers(2), Host(cut.between))
	nodes := w.running()
	off, on := nodes[0], nodes[1]
	twice := 0
	for stop, sent := 1, false; !sent; stop++ {
		if stop == raceMostStops {
			t.Fatalf("after %d places the news was still not sent", stop)
		}
		raceOnly(w, on)
		mailbox := "alice-" + strconv.Itoa(stop) + "@example.com"
		laptop := w.Person(mailbox).SignUp()
		had := len(w.Post.To(mailbox))
		laptop.MakePasskey("Laptop")

		raceOnly(w, off)
		raceWake(w, w.Person("nobody@example.net").Device("Kiosk"))
		cut.arm(stop, 0)
		failed := raceWorks(t, off)
		if was := cut.mend(); failed != nil && !was {
			t.Fatalf("nothing was cut off, and the work that is due failed: %v", failed)
		}
		sent = w.Database.Kept("outgoing_messages",
			"user_id = '"+laptop.Person.ID+"' AND kind = 'way_added' AND sent_at_ms > 0") > 0

		raceOnly(w, on)
		w.Pass(takenOver)
		came := w.Post.To(mailbox)[had:]
		ids := map[string]bool{}
		for _, letter := range came {
			Equal(t, "the kind of what came", letter.Kind, "way_added")
			ids[letter.ID] = true
		}
		Equal(t, "how much news her mailbox shows, cut off before statement "+strconv.Itoa(stop), len(ids), 1)
		if len(came) > 1 {
			twice++
		}
		raceForgets(w)
	}
	if twice == 0 {
		t.Error("the service was never cut off between the relay and the line that says the news was sent")
	}
}
