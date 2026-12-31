//go:build e2e

package ways

import (
	"context"
	"encoding/json"
	"maps"
	"net/mail"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/message"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/settings"
)

// mailThatCame does something and returns the one mail that came to an address by it.
func mailThatCame(w *World, address string, do func()) Letter {
	w.T.Helper()
	before := len(w.Post.To(address))
	do()
	came := w.Post.To(address)[before:]
	if len(came) != 1 {
		w.T.Fatalf("%d letters came to %s, and one must", len(came), address)
	}
	return came[0]
}

// mailTyped has somebody type an address on a device nobody signed in on, and returns the mail that came there.
func mailTyped(p *Product, address string, asking ...Asking) Letter {
	p.w.T.Helper()
	phone := p.Person(address).Device("Phone")
	return mailThatCame(p.w, address, func() { phone.Begin(Typed{Name: address}, pb.ProofUse_PROOF_USE_SIGN_IN, asking...) })
}

// mailedCode has somebody ask for a code to sign in with on a new device, and returns the mail that came. A name gets
// one code a minute, so that passes first.
func mailedCode(who *Person, asking ...Asking) Letter {
	who.w.T.Helper()
	who.w.Pass(time.Minute)
	return mailTyped(who.product, who.Names[0], asking...)
}

// mailWithLink has the app named that somebody goes back to, so the mail with their code has a link beside it.
func mailWithLink(p *Product) Asking {
	p.w.T.Helper()
	back := p.w.appOf(p.ID) + signedInPath
	return func(r *pb.StartProofRequest) { r.RedirectUri = back }
}

// mailFrom reads the line that says who a mail is from, as a mailbox does.
func mailFrom(w *World, letter Letter) mail.Address {
	w.T.Helper()
	from, err := mail.ParseAddress(letter.From)
	if err != nil {
		w.T.Fatalf("a letter of the kind %q is from what is no address: %v", letter.Kind, err)
	}
	return *from
}

// mailShownFrom is that line as a mailbox shows it to whoever reads the mail.
func mailShownFrom(w *World, letter Letter) string {
	w.T.Helper()
	from := mailFrom(w, letter)
	return from.Name + " <" + from.Address + ">"
}

// mailSender has the service look at a product's sender now, and returns what its owner reads of it.
func mailSender(p *Product) *pb.Sender {
	p.w.T.Helper()
	return Do(p.w, p.signedInOwner().CheckSender, &pb.CheckSenderRequest{ProjectId: p.ID}).GetSender()
}

// mailMissing are the records a sender still needs, in the order they are listed.
func mailMissing(sender *pb.Sender) []string {
	var missing []string
	for _, finding := range sender.GetFindings() {
		if !finding.GetOk() {
			missing = append(missing, finding.GetRecord())
		}
	}
	return missing
}

// mailCannotSet tries a setting that must be refused with this code, for this reason.
func mailCannotSet(p *Product, path string, value any, code connect.Code, reason refusal.Reason) {
	p.w.T.Helper()
	refused := p.RefusedSetting(path, value)
	Equal(p.w.T, "the code that refuses "+path, refused.Code, code)
	Equal(p.w.T, "the reason that refuses "+path, refused.Reason, reason)
}

// seenList is what a product's owner reads of the places where people see its name.
func seenList(p *Product) []*pb.Surface {
	p.w.T.Helper()
	return Do(p.w, p.signedInOwner().ListSurfaces, &pb.ListSurfacesRequest{ProjectId: p.ID}).GetSurfaces()
}

// seenAt is the one entry of that list for a place.
func seenAt(p *Product, id string) *pb.Surface {
	p.w.T.Helper()
	list := seenList(p)
	at := slices.IndexFunc(list, func(one *pb.Surface) bool { return one.GetId() == id })
	if at < 0 {
		p.w.T.Fatalf("the list of %s has no entry %q", p.Name, id)
	}
	return list[at]
}

// seenStates is how each place stands: "ok", "host" or "missing". Each may be on the list once.
func seenStates(p *Product) map[string]string {
	p.w.T.Helper()
	states := map[string]string{}
	for _, one := range seenList(p) {
		if _, twice := states[one.GetId()]; twice {
			p.w.T.Errorf("the list of %s has %q twice", p.Name, one.GetId())
		}
		states[one.GetId()] = one.GetState()
	}
	return states
}

// TestAProductsMailLeavesFromItsOwnAddress names a product's own sender, and uses it from the moment mailboxes will
// take it.
func TestAProductsMailLeavesFromItsOwnAddress(t *testing.T) {
	t.Parallel()
	w := New(t)
	harbour, meadow := w.Product, w.Another("Meadow")
	alice, there := w.Person("alice@example.com"), meadow.Person("alice@example.com")
	alice.SignUp()
	w.Pass(time.Minute)
	there.SignUp()
	w.Company("Acme", w.Person("bob@acme.example"), "acme.example")

	const domain, reply = "mail.harbour.example", "help@harbour.example"
	hosts := mail.Address{Name: "Harbour", Address: "login@identity.example"}
	own := mail.Address{Name: "Harbour", Address: "login@" + domain}
	leaves := func(when string, from mail.Address, state string) Letter {
		t.Helper()
		letter := mailedCode(alice)
		Equal(t, "who a code is from "+when, mailFrom(w, letter), from)
		listed := seenAt(harbour, "mail_from")
		Equal(t, "what the list shows "+when, listed.GetShows(), mailShownFrom(w, letter))
		Equal(t, "how the list has it "+when, listed.GetState(), state)
		return letter
	}

	harbour.host.configure(w.Staffed(), harbour, Setting{"look.source", "host_default"}, Setting{"look.sender_address", ""})
	leaves("while the product named no sender", hosts, "host")
	mailCannotSet(harbour, "look.sender_address", own.Address, connect.CodeFailedPrecondition, refusal.SenderDomainNotVerified)

	// The proof that the domain is the product's and what its mail needs stand under one name, so each is added to
	// what is published there.
	published := map[string][]string{}
	publish := func(name, record string) {
		published[name] = append(published[name], record)
		w.DNS.Publish(name, published[name]...)
	}
	owner := harbour.signedInOwner()
	asked := Do(w, owner.AddProjectAuthDomain, &pb.AddProjectAuthDomainRequest{ProjectId: harbour.ID, Hostname: domain})
	publish(asked.GetTxtName(), asked.GetTxtValue())
	Do(w, owner.VerifyProjectAuthDomain, &pb.VerifyProjectAuthDomainRequest{ProjectId: harbour.ID, Hostname: domain})
	harbour.SetSetting("look.sender_address", own.Address)
	harbour.SetSetting("look.reply_to", reply)

	records := []string{"spf", "dkim", "dmarc"}
	for i, record := range records {
		w.Pass(time.Minute)
		sender := mailSender(harbour)
		Equal(t, "the records that are missing before "+record, mailMissing(sender), records[i:])
		Equal(t, "the state of the sender before "+record, sender.GetState(), message.SenderNotReady)
		Equal(t, "whose address is used before "+record, sender.GetUsedNow(), message.FromHost)
		leaves("before "+record+" is published", hosts, "host")
		name, value := mailWanted(t, sender, record)
		publish(name, value)
	}
	leaves("before the records are looked up again", hosts, "host")
	ready := mailSender(harbour)
	Equal(t, "the state of the sender with every record", ready.GetState(), message.SenderReady)
	Equal(t, "whose address is used with every record", ready.GetUsedNow(), message.FromProject)
	Equal(t, "the records that are missing at last", len(mailMissing(ready)), 0)
	Equal(t, "where an answer to a code goes", leaves("once the sender is ready", own, "ok").ReplyTo, reply)
	Equal(t, "how often the product hears of a sender that was never ready", len(w.Events.Heard("sender.not_ready")), 0)

	w.DNS.Down(true)
	w.Pass(Day)
	Refused(w, harbour.signedInOwner().CheckSender, &pb.CheckSenderRequest{ProjectId: harbour.ID},
		connect.CodeUnavailable, refusal.SenderLookupFailed)
	leaves("while no record can be looked up", own, "ok")
	w.DNS.Down(false)
	w.Settle()

	w.DNS.Publish(relayKeyName + "." + domain)
	leaves("before the daily look finds a record gone", own, "ok")
	w.Pass(Day)
	leaves("once a record is gone", hosts, "host")
	w.Pass(Day)
	heard := w.Events.Heard("sender.not_ready")
	Equal(t, "how often the product hears that its sender is not ready", len(heard), 1)
	Equal(t, "whose sender is not ready", heard[0].ProjectID, harbour.ID)
	Equal(t, "the address that event names", heard[0].Address, "")

	for _, others := range []string{"login@auth.meadow.example", "login@acme.example", hosts.Address} {
		mailCannotSet(harbour, "look.sender_address", others, connect.CodeFailedPrecondition, refusal.SenderDomainNotVerified)
	}
	mailCannotSet(harbour, "look.sender_name", "Harbour\r\nBcc: erin@example.com", connect.CodeInvalidArgument, refusal.LookInvalid)
	mailCannotSet(harbour, "look.reply_to", reply+"\r\nBcc: erin@example.com", connect.CodeInvalidArgument, refusal.LookInvalid)

	Equal(t, "who the other product's code is from", mailFrom(w, mailedCode(there)),
		mail.Address{Name: "Meadow", Address: "login@auth.meadow.example"})
	Equal(t, "how the other product's list has its sender", seenAt(meadow, "mail_from").GetState(), "ok")
}

// mailWanted is what a finding asks to be published, as whoever runs the domain publishes it: under which name, and
// what. A name that leads to the relay's key is published as that key.
func mailWanted(t *testing.T, sender *pb.Sender, record string) (name, value string) {
	t.Helper()
	for _, finding := range sender.GetFindings() {
		if finding.GetRecord() != record {
			continue
		}
		name, value, _ = strings.Cut(finding.GetWanted(), " ")
		if value == "CNAME "+relayKeyHost {
			value = relayKey
		}
		if name == "" || value == "" {
			t.Fatalf("the finding %s asks for %q, which names no record to publish", record, finding.GetWanted())
		}
		return name, value
	}
	t.Fatalf("the sender has no finding %s: %v", record, sender.GetFindings())
	return "", ""
}

// TestOneListShowsEveryNameSomebodySees reads, before a product opens to people, what each place shows and whose
// value it is.
func TestOneListShowsEveryNameSomebodySees(t *testing.T) {
	t.Parallel()
	const hostsClient, ownClient = "the-host-at-google", "meadow-at-google"
	w := New(t, Host(func(c *identityserver.Config) {
		c.GoogleClientID, c.GoogleClientSecret = hostsClient, randomHex(16)
	}))
	meadow := w.Another("Meadow", Setting{"look.link_base", ""}, Setting{"look.sender_address", ""})

	want := map[string]string{
		"mail_from": "missing", "mail_reply_to": "missing", "mail_links": "missing", "invitation_page": "missing",
		"legal_links": "missing", "languages": "missing", "text_from": "host",
		"authenticator": "ok", "passkey_prompt": "ok", "own_pages": "ok",
	}
	Equal(t, "the list of a product with only a name", seenStates(meadow), want)

	// Each setting is the one the list named for what is missing.
	sets := func(id, path string, value any, nowOK ...string) {
		t.Helper()
		Equal(t, "the setting that puts "+id+" right", seenAt(meadow, id).GetSetting(), path)
		meadow.SetSetting(path, value)
		for _, place := range nowOK {
			want[place] = "ok"
		}
		Equal(t, "the list once "+path+" is set", seenStates(meadow), want)
	}
	const senders = "news.auth.meadow.example"
	sets("mail_links", "look.link_base", "https://app.meadow.example", "mail_links", "invitation_page")
	// A sender that is not ready yet stops no mail: it leaves from the server's own address meanwhile.
	want["mail_from"], want["mail_reply_to"] = "host", "host"
	sets("mail_from", "look.sender_address", "login@"+senders)
	// The service may look by itself as time goes by, and remembers for a minute what it found.
	meadow.host.maySendFor(senders)
	w.Pass(time.Minute)
	meadow.host.maySend(meadow.signedInOwner(), meadow)
	want["mail_from"], want["mail_reply_to"] = "ok", "ok"
	Equal(t, "the list once the sender is ready", seenStates(meadow), want)
	sets("mail_reply_to", "look.reply_to", "help@meadow.example")
	sets("legal_links", "look.terms_url", "https://meadow.example/terms")
	sets("legal_links", "look.privacy_url", "https://meadow.example/privacy", "legal_links")
	sets("languages", "look.default_language", "en", "languages")
	meadow.SetSetting("look.text_name", "MeadowApp")

	carol := meadow.Person("carol@example.com", "+33639980012") // France takes a name in place of a number.
	shown := map[string]string{}
	for _, one := range seenList(meadow) {
		shown[one.GetId()] = one.GetShows()
	}
	Equal(t, "what people get to see, beside what the list says", seenForReal(carol), shown)

	meadow.host.configure(w.Staffed(), meadow, Setting{"oauth.google.source", "host_default"})
	want["provider:google"] = "host"
	Equal(t, "the list with the host's client at a provider", seenStates(meadow), want)
	Equal(t, "the client a provider names, where it is the host's", seenClientAt(meadow, "google"), hostsClient)
	seenSetsClient(meadow, "google", ownClient)
	want["provider:google"] = "ok"
	Equal(t, "the list with a client of the product's own", seenStates(meadow), want)
	Equal(t, "the client a provider names, where it is the product's own", seenClientAt(meadow, "google"), ownClient)

	meadow.SetSetting("ways.allowed", slices.DeleteFunc(settings.DefaultWays().Allowed, func(way string) bool {
		return way == identity.WayPhoneCode
	}))
	want["text_from"] = "ok"
	Equal(t, "the list of a product that sends no texts", seenStates(meadow), want)
	for place, state := range seenStates(meadow) {
		Equal(t, "how "+place+" stands before the product opens", state, "ok")
	}

	asked := &pb.ListSurfacesRequest{ProjectId: meadow.ID}
	list := seenList(meadow)
	Equal(t, "the list as the product's staff read it", Do(w, meadow.Staff(identity.RoleAdmin).ListSurfaces, asked).GetSurfaces(), list)
	Equal(t, "the list as the host's staff read it", Do(w, w.Staffed().ListSurfaces, asked).GetSurfaces(), list)
	Refused(w, w.Product.signedInOwner().ListSurfaces, asked, connect.CodePermissionDenied, refusal.CallerNotOfProject)
	Refused(w, meadow.Person("dana@example.com").SignUp().ListSurfaces, asked, connect.CodePermissionDenied, refusal.CallerProjectRole)

	w.DNS.Publish(relayKeyName + "." + senders)
	w.Pass(Day)
	want["mail_from"] = "host"
	Equal(t, "the list once a record of the sender is gone", seenStates(meadow), want)
}

// seenForReal is what somebody gets to see of their product at each place of its list, by the ids of the list. They
// have no account yet, and read an address and a number.
func seenForReal(who *Person) map[string]string {
	w, p := who.w, who.product
	w.T.Helper()
	d := who.SignUp()
	passkey := seenAtPasskey(d)
	invited := w.Company("Acme", p.Person("bob@example.com")).Admin().Invite("erin@example.com").Letter

	w.Pass(time.Minute)
	phone := who.Device("Phone")
	text := phone.Begin(who.Code(who.Names[1]), pb.ProofUse_PROOF_USE_SIGN_IN).Asked.GetCodeSent()
	Equal(w.T, "who a text is from, as the page says", text.GetFrom(), signInLetter(w, who.Names[1]).From)
	code := phone.Begin(who.Code(who.Names[0]), pb.ProofUse_PROOF_USE_SIGN_IN, mailWithLink(p)).Asked.GetCodeSent()
	letter := signInLetter(w, who.Names[0])
	Equal(w.T, "the address a mail is from, as the page says", code.GetFrom(), mailFrom(w, letter).Address)
	link, err := url.Parse(letter.Link(w))
	if err != nil {
		w.T.Fatal("the link of a mail is no address") // Its error would print the link.
	}

	look := Do(w, p.GetLook, &pb.GetLookRequest{Product: p.ID}).GetLook()
	d.Recently()
	authenticator, _, _ := strings.Cut(d.MakeAuthenticator().Label, ":")
	invitationPage, _, _ := strings.Cut(invited.Link(w), "?")
	return map[string]string{
		"mail_from": mailShownFrom(w, letter), "mail_reply_to": letter.ReplyTo, "mail_links": link.Scheme + "://" + link.Host,
		"text_from": text.GetFrom(), "authenticator": authenticator, "passkey_prompt": passkey, "own_pages": look.GetName(),
		"invitation_page": invitationPage, "legal_links": look.GetTermsUrl() + " " + look.GetPrivacyUrl(),
		"languages": strings.Join(look.GetLanguages(), ", "),
	}
}

// seenAtPasskey is the name a browser shows when it offers to make a passkey.
func seenAtPasskey(d *Device) string {
	d.w.T.Helper()
	d.Recently()
	begun := Do(d.w, d.BeginPasskeyRegistration, &pb.BeginPasskeyRegistrationRequest{DeviceName: d.Name})
	var options struct {
		PublicKey struct {
			RP struct {
				Name string `json:"name"`
			} `json:"rp"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal([]byte(begun.GetOptionsJson()), &options); err != nil {
		d.w.T.Fatalf("reading the options of a passkey: %v", err)
	}
	return options.PublicKey.RP.Name
}

// seenSetsClient gives a product a client of its own at a provider.
func seenSetsClient(p *Product, provider, client string) {
	p.w.T.Helper()
	secret := randomHex(16)
	p.w.secret("the secret of a client at "+provider, secret)
	Do(p.w, p.w.Staffed().AdminSetProjectOAuthProvider, &pb.AdminSetProjectOAuthProviderRequest{
		ProjectId: p.ID,
		Config:    &pb.ProjectOAuthProviderConfig{Provider: provider, Source: "project", ClientId: client, ClientSecret: secret},
	})
}

// seenClientAt is the client a provider is asked to sign somebody in for. Its page shows the name of that client.
func seenClientAt(p *Product, provider string) string {
	p.w.T.Helper()
	return seenAtProvider(p, provider).Query().Get("client_id")
}

// seenAtProvider is the page of a provider that somebody is sent to, to sign in to a product.
func seenAtProvider(p *Product, provider string) *url.URL {
	p.w.T.Helper()
	asked := Do(p.w, p.StartProof, &pb.StartProofRequest{
		Use: pb.ProofUse_PROOF_USE_SIGN_IN, Way: pb.Way_WAY_PROVIDER, Provider: provider, Product: p.ID,
		RedirectUri: p.w.appOf(p.ID) + signedInPath,
	})
	page, err := url.Parse(asked.GetRedirectUrl())
	if err != nil {
		p.w.T.Fatalf("the page of %s has no address: %v", provider, withoutAddress(err))
	}
	return page
}

// mailHeldUp has somebody type an address that mail came back from. They are told at once, and nothing is sent. It
// returns what they are told, and how long that says to wait.
func mailHeldUp(p *Product, address string) (*Refusal, Span) {
	w := p.w
	w.T.Helper()
	tries := w.Post.Tries()
	told := p.Person(address).Device("Laptop").CannotBegin(Typed{Name: address}, pb.ProofUse_PROOF_USE_SIGN_IN,
		connect.CodeFailedPrecondition, refusal.ProofAddressUnreachable)
	Equal(w.T, "how many mails were tried to an address that is held up", w.Post.Tries()-tries, 0)
	detail, ok := told.Detail.(*pb.AddressUnreachableDetails)
	if !ok {
		w.T.Fatalf("whoever types an address that is held up is not told when to try again: %s", inWords(told.Detail))
	}
	return told, detail.GetTryAgainAt().AsTime().Sub(w.Clock.Now())
}

// TestACodeThatCannotArriveSaysSo answers a second try to an address that does not exist, and does not send there
// again.
func TestACodeThatCannotArriveSaysSo(t *testing.T) {
	t.Parallel()
	w := New(t)
	meadow := w.Another("Meadow")
	const mistyped = "alcie@example.com"

	w.Post.Bounced(mailTyped(w.Product, mistyped))
	_, wait := mailHeldUp(w.Product, mistyped)
	Equal(t, "how long a mistyped address is held up", wait, Day)
	mailTyped(w.Product, "alice@example.com")
	mailTyped(meadow, mistyped)

	founder := w.Person("dana@acme.example")
	acme := w.Company("Acme", founder, "acme.example")
	letters := len(w.Post.To(mistyped))
	invited := Do(w, acme.Admin().CreateTenantInvitation, &pb.CreateTenantInvitationRequest{
		TenantId: acme.ID, Email: mistyped, ClientRequestId: randomHex(16),
	})
	Equal(t, "what an admin is told of an invitation to an address that is held up", invited.GetEmailSendStatus(),
		pb.EmailSendStatus_EMAIL_SEND_STATUS_FAILED)
	Equal(t, "how many mails an address that is held up got", len(w.Post.To(mistyped))-letters, 0)

	mailBackFromAnAccount(w)
	mailNotWanted(w, acme)
	mailTakenLater(w)

	w.Pass(Day)
	for _, longer := range []Span{Day, 30 * Day} {
		w.Post.Bounced(mailTyped(w.Product, mistyped))
		_, wait = mailHeldUp(w.Product, mistyped)
		Equal(t, "how long an address is held up once more", wait, longer)
		w.Pass(longer)
	}
	mailTyped(w.Product, mistyped)
}

// mailBackFromAnAccount has mail come back from the only address of an account. The product hears whose it is, and
// whoever types the address does not: they are answered as for one that no account has. The account is still opened
// another way.
func mailBackFromAnAccount(w *World) {
	w.T.Helper()
	const nobodys = "frances@example.com"
	frank := w.Person("frank@example.com")
	laptop := frank.SignUp()
	var passkey *Passkey
	w.Post.Bounced(mailThatCame(w, frank.Names[0], func() { passkey = laptop.MakePasskey("Laptop") }))
	w.Post.Bounced(mailTyped(w.Product, nobodys))

	heard := w.Events.Heard("address.unreachable")
	Equal(w.T, "how often the product hears that an account cannot be reached", len(heard), 1)
	Equal(w.T, "the account that cannot be reached", heard[0].UserID, frank.ID)
	Equal(w.T, "the address that event names", heard[0].Address, "")
	theirs, _ := mailHeldUp(w.Product, frank.Names[0])
	other, _ := mailHeldUp(w.Product, nobodys)
	if !theirs.Alike(other) {
		w.T.Errorf("mail that came back tells whether an account has the address: %q, or %q", theirs.Says, other.Says)
	}
	frank.Device("Phone").SignIn(passkey)
}

// mailNotWanted has somebody mark the product's mail as unwanted. News they can do without stops until they sign in
// again, and their codes never do.
func mailNotWanted(w *World, acme *Company) {
	w.T.Helper()
	bob := w.Person("bob@example.com")
	mailbox := bob.Names[0]
	phone := bob.SignUp()
	invitation := acme.Admin().Invite(mailbox)
	w.Pass(time.Minute)
	phone.Accept(invitation, bob.Code(mailbox))

	back := func() {
		Do(w, acme.Admin().SuspendTenantMember, &pb.SuspendTenantMemberRequest{TenantId: acme.ID, UserId: bob.ID})
		Do(w, acme.Admin().RestoreTenantMember, &pb.RestoreTenantMemberRequest{TenantId: acme.ID, UserId: bob.ID})
	}
	news := mailThatCame(w, mailbox, back)
	Do(w, w.Post.reporter(w.Product).ReportDelivery, &pb.ReportDeliveryRequest{
		ProjectId: w.Product.ID, MessageId: news.ID, Outcome: pb.DeliveryOutcome_DELIVERY_OUTCOME_COMPLAINED,
	})
	letters := len(w.Post.To(mailbox))
	back()
	Equal(w.T, "the news that came to somebody who wants none", len(w.Post.To(mailbox))-letters, 0)

	w.Pass(time.Minute)
	bob.Device("Tablet").SignIn(bob.Code(mailbox))
	Equal(w.T, "the news that comes once they signed in again", mailThatCame(w, mailbox, back).Kind, "place_restored")
}

// mailTakenLater has a mailbox that takes nothing for a moment, which holds up no later try, and one that the relay
// itself knows is not there, which is said at the first.
func mailTakenLater(w *World) {
	w.T.Helper()
	const full, none = "erin@example.com", "ellen@example.com"
	begin := func(address string, code connect.Code, reason refusal.Reason) {
		w.Person(address).Device("Laptop").CannotBegin(Typed{Name: address}, pb.ProofUse_PROOF_USE_SIGN_IN, code, reason)
	}
	w.Post.Is(Failing)
	begin(full, connect.CodeUnavailable, refusal.RelayRefused)
	w.Post.Is(Well)
	mailTyped(w.Product, full)

	w.Post.Refuses(none)
	begin(none, connect.CodeFailedPrecondition, refusal.AddressUnreachable)
	_, wait := mailHeldUp(w.Product, none)
	Equal(w.T, "how long an address is held up that the relay knew of", wait, Day)
}

// TestTheRelayReportsABounceOnce has the mail relay report what became of a message.
func TestTheRelayReportsABounceOnce(t *testing.T) {
	t.Parallel()
	w := New(t)
	harbour, meadow := w.Product, w.Another("Meadow")
	relay := harbour.Service("delivery_reporter")
	bounced := func(p *Product, id string) *pb.ReportDeliveryRequest {
		return &pb.ReportDeliveryRequest{
			ProjectId: p.ID, MessageId: id, Outcome: pb.DeliveryOutcome_DELIVERY_OUTCOME_BOUNCED, Detail: "550 5.1.1 no such mailbox",
		}
	}
	atOnce := func(ids ...string) {
		t.Helper()
		for _, refused := range AtOnce(w, len(ids), func(i int) *Refusal {
			_, refused := Try(w, relay.ReportDelivery, bounced(harbour, ids[i]))
			return refused
		}) {
			if refused != nil {
				t.Errorf("one report of %d at once was refused: %v, %s", len(ids), refused.Code, refused.Reason)
			}
		}
	}

	const gone = "gone@example.com"
	letter := mailTyped(harbour, gone)
	known := Do(w, relay.ReportDelivery, bounced(harbour, letter.ID))
	unknown := Do(w, relay.ReportDelivery, bounced(harbour, "a-message-nobody-sent"))
	Same(t, "the answers for a message that was sent and for one nobody sent", known, unknown)
	Do(w, relay.ReportDelivery, bounced(harbour, letter.ID))
	Do(w, relay.ReportDelivery, bounced(harbour, "<"+letter.ID+"@auth.harbour.example>"))
	atOnce(letter.ID, letter.ID, letter.ID)
	_, wait := mailHeldUp(harbour, gone)
	Equal(t, "how long an address is held up after many reports of one mail", wait, Day)

	const twice = "twice@example.com"
	letter = mailTyped(harbour, twice)
	atOnce(letter.ID, letter.ID, letter.ID, letter.ID)
	_, wait = mailHeldUp(harbour, twice)
	Equal(t, "how long an address is held up after reports of one mail at once", wait, Day)

	ids := make([]string, 20)
	address := func(i int) string { return "nobody-" + strconv.Itoa(i) + "@example.com" }
	for i := range ids {
		ids[i] = mailTyped(harbour, address(i)).ID
	}
	atOnce(ids...)
	for i := range ids {
		_, wait = mailHeldUp(harbour, address(i))
		Equal(t, "how long each of many addresses is held up", wait, Day)
	}

	// The same address at the other product, whose mail did not come back.
	letter = mailTyped(meadow, gone)
	Do(w, relay.ReportDelivery, bounced(harbour, letter.ID))
	Refused(w, relay.ReportDelivery, bounced(meadow, letter.ID), connect.CodeUnauthenticated, refusal.CredentialRefused)
	Refused(w, meadow.ReportDelivery, bounced(meadow, letter.ID), connect.CodeUnauthenticated, refusal.MissingBearer)
	Refused(w, meadow.signedInOwner().ReportDelivery, bounced(meadow, letter.ID), connect.CodeUnauthenticated, refusal.CredentialNeeded)
	Refused(w, relay.ReportDelivery, bounced(harbour, ""), connect.CodeInvalidArgument, refusal.DeliveryReport)
	Refused(w, relay.ReportDelivery, &pb.ReportDeliveryRequest{ProjectId: harbour.ID, MessageId: ids[0]},
		connect.CodeInvalidArgument, refusal.DeliveryReport)
	w.Pass(time.Minute)
	mailTyped(meadow, gone)

	// The report is there before the service has written down that the mail went. It counts once that is written.
	const early = "early@example.com"
	laptop := w.Person(early).SignUp()
	w.Pass(time.Minute)
	letter = mailTakenUnwritten(w, early, func() { laptop.MakePasskey("Laptop") })
	Do(w, relay.ReportDelivery, bounced(harbour, letter.ID))
	mailTyped(harbour, early)
	letter = mailThatCame(w, early, func() { w.Pass(3 * time.Minute) })
	Do(w, relay.ReportDelivery, bounced(harbour, letter.ID))
	_, wait = mailHeldUp(harbour, early)
	Equal(t, "how long an address is held up by a report of a mail that is written down", wait, Day)

	const old = "old@example.com"
	letter = mailTyped(harbour, old)
	w.Pass(31 * Day)
	Do(w, relay.ReportDelivery, bounced(harbour, letter.ID))
	mailTyped(harbour, old)
}

// mailMayStop are the kinds of message a product may do without.
var mailMayStop = []string{
	"guests_paused", "help_asked", "invitation_reported", "member_left", "place_ended", "place_ends_soon", "place_paused",
	"place_restored", "program_answered", "program_asked", "release_asked", "rule_changed",
}

// mailOfPrograms are the kinds that tell of a program somebody let act for them. They come in the journeys of those.
var mailOfPrograms = []string{"program_answered", "program_asked", "program_connected", "program_ended"}

// mailSent is which addresses and numbers each kind of message goes to, by the kind.
type mailSent map[string][]string

// mailKinds collects which kinds of message have come, and compares where each of them went.
type mailKinds struct {
	w    *World
	came map[string]bool
}

// by does something, a minute after what was done before, and compares where each kind that is named went by it. One
// that is named with nobody must not have come.
func (k *mailKinds) by(do func(), want mailSent) {
	w := k.w
	w.T.Helper()
	w.Pass(time.Minute)
	mails, texts := len(w.Post.To("")), len(w.Texts.To(""))
	do()
	sent := mailSent{}
	for _, letter := range w.Post.To("")[mails:] {
		sent[letter.Kind] = append(sent[letter.Kind], letter.To)
	}
	for _, text := range w.Texts.To("")[texts:] {
		kind := mailTextKind(w, text)
		sent[kind] = append(sent[kind], text.To)
	}
	for _, kind := range slices.Sorted(maps.Keys(want)) {
		got, to := slices.Sorted(slices.Values(sent[kind])), slices.Sorted(slices.Values(want[kind]))
		Equal(w.T, "where the messages of the kind "+kind+" went", got, to)
		if len(to) > 0 {
			k.came[kind] = true
		}
	}
}

// mailTextKind is the kind of a text. A phone shows none, so it is told by what the text says its code does.
func mailTextKind(w *World, text Letter) string {
	w.T.Helper()
	for says, kind := range map[string]string{
		"It signs you in":                "sign_in_code_text",
		"It adds this number":            "add_phone_code_text",
		"It makes two accounts into one": "merge_code_text",
	} {
		if strings.Contains(text.Text, says) {
			return kind
		}
	}
	w.T.Errorf("a text does not say what its code does: %q", text.Text)
	return ""
}

// TestEveryMessageSentIsOnTheList reads every kind of message a product can send, and finds none sent that is not
// there.
func TestEveryMessageSentIsOnTheList(t *testing.T) {
	t.Parallel()
	w := New(t, append(productFamilies(),
		Set("access.admit_managed_accounts", true), Set("access.admit_managed_accounts_self_service", true),
		Set("ways.merge_accounts", true), Set("recovery_emails.enabled", true))...)
	kinds := &mailKinds{w: w, came: map[string]bool{}}
	kinds.ofCodes()
	kinds.ofAnAccount()
	kinds.ofPlaces()
	kinds.ofMadeAccounts()
	kinds.ofACompanysSignIn()
	kinds.ofAFamily()
	kinds.thatMayStop(w.Product, "gamma.example", false)
	kinds.ofAVisit()

	asked := &pb.ListMessageKindsRequest{ProjectId: w.Product.ID}
	list := Do(w, w.Product.signedInOwner().ListMessageKinds, asked)
	var listed, mayStop []string
	for _, kind := range list.GetKinds() {
		listed = append(listed, kind.GetId())
		if kind.GetMayStop() {
			mayStop = append(mayStop, kind.GetId())
		}
		mailListed(t, kind)
	}
	slices.Sort(listed)
	slices.Sort(mayStop)
	Equal(t, "the kinds on the list, beside those the service sends", listed, slices.Sorted(maps.Keys(identity.Kinds)))
	came := slices.AppendSeq(slices.Clone(mailOfPrograms), maps.Keys(kinds.came))
	Equal(t, "the kinds that came, with those of programs, beside the list",
		slices.Sorted(slices.Values(came)), listed)
	Equal(t, "the kinds that may be stopped", mayStop, mailMayStop)
	Equal(t, "the kinds a product stops that has not said so", len(list.GetStopped()), 0)
	Equal(t, "the list as the product's staff read it", Do(w, w.Product.Staff(identity.RoleAdmin).ListMessageKinds, asked), list)
	Equal(t, "the list as the host's staff read it", Do(w, w.Staffed().ListMessageKinds, asked), list)

	for _, kind := range append(listed, "a_kind_nobody_sends") {
		if !slices.Contains(mailMayStop, kind) {
			mailCannotSet(w.Product, "look.stopped", []string{kind}, connect.CodeInvalidArgument, refusal.SettingInvalid)
		}
	}
	meadow := w.Another("Meadow", Setting{"look.stopped", mailMayStop},
		Setting{"access.admit_managed_accounts", true}, Setting{"access.admit_managed_accounts_self_service", true})
	kinds.thatMayStop(meadow, "delta.example", true)
	theirs := Do(w, meadow.signedInOwner().ListMessageKinds, &pb.ListMessageKindsRequest{ProjectId: meadow.ID})
	Equal(t, "the kinds the list says are stopped", slices.Sorted(slices.Values(theirs.GetStopped())), mailMayStop)
}

// mailListed checks what the list says of one kind: when it is sent and to whom, what its words may name and must, and
// the words it goes with where the product wrote none.
func mailListed(t *testing.T, kind *pb.MessageKind) {
	t.Helper()
	id, sent := kind.GetId(), identity.Kinds[kind.GetId()]
	Equal(t, "how the list says "+id+" is sent", []string{kind.GetChannel(), kind.GetSentWith(), kind.GetGoesTo()},
		[]string{sent.Channel, sent.With, string(sent.GoesTo)})
	Equal(t, "what the list says the words of "+id+" must name", slices.Sorted(slices.Values(kind.GetRequired())),
		slices.Sorted(slices.Values(sent.Required)))
	var values []string
	for _, value := range kind.GetValues() {
		values = append(values, value.GetName())
		// The example is what a preview puts there. The product here named no mailbox for help, so nothing would stand there.
		if value.GetMeaning() == "" || (value.GetExample() == "") != (value.GetName() == "support") {
			t.Errorf("the list names {%s} for %s as %q, with the example %q", value.GetName(), id, value.GetMeaning(), value.GetExample())
		}
	}
	for _, name := range kind.GetRequired() {
		if !slices.Contains(values, name) {
			t.Errorf("the words of %s must name {%s}, and the list does not say what that is", id, name)
		}
	}
	at := slices.IndexFunc(kind.GetBuiltIn(), func(words *pb.MessageWords) bool { return words.GetLanguage() == "en" })
	if at < 0 {
		t.Errorf("%s has no words in the language every product falls back to", id)
		return
	}
	words := kind.GetBuiltIn()[at]
	if words.GetBody() == "" || (kind.GetChannel() == "mail") != (words.GetSubject() != "") {
		t.Errorf("the words of %s, a %s, have the subject %q and %d characters", id, kind.GetChannel(), words.GetSubject(), len(words.GetBody()))
	}
}

// ofCodes has a code sent for everything a code is for, and two accounts made into one.
func (k *mailKinds) ofCodes() {
	w := k.w
	w.T.Helper()
	const main, second, number = "alice@example.com", "alice@example.org", "+447700900123"
	const others, othersNumber = "alice@example.net", "+447700900124"
	alice, other := w.Person(main, second, number), w.Person(others, othersNumber)
	laptop, tablet := alice.Device("Laptop"), other.SignUp()
	k.by(func() { laptop.SignUp(alice.Code(main)) }, mailSent{"sign_in_code": {main}})
	laptop.MakePasskey("Laptop")
	laptop.Recently()
	tablet.Add(other.Code(othersNumber))

	k.by(func() { laptop.Add(alice.Code(second)) }, mailSent{"add_address_code": {second}, "way_added": {main}})
	k.by(func() { laptop.Add(alice.Code(number)) }, mailSent{"add_phone_code_text": {number}, "way_added": {main, second}})
	k.by(func() { alice.Device("Phone").SignIn(alice.Code(number)) }, mailSent{"sign_in_code_text": {number}})
	k.by(func() { laptop.Begin(Typed{Name: othersNumber}, pb.ProofUse_PROOF_USE_ONE_CALL) }, mailSent{"merge_code_text": {othersNumber}})
	k.by(func() {
		Do(w, laptop.MergeAccounts, &pb.MergeAccountsRequest{ProofId: laptop.Shown(other.Code(others))})
	}, mailSent{"merge_code": {others}, "accounts_merged": {main, second, others}})
}

// ofAnAccount has everything happen that somebody is told of their own account, until they close it.
func (k *mailKinds) ofAnAccount() {
	w := k.w
	w.T.Helper()
	const main, second, back = "frank@example.com", "frank@example.org", "frank@example.net"
	frank := w.Person(main, second, back)
	laptop := frank.SignUp()
	laptop.MakePasskey("Laptop")
	laptop.Recently()
	laptop.Add(frank.Code(second))

	k.by(func() {
		Do(w, laptop.UpdateIdentifier, &pb.UpdateIdentifierRequest{IdentifierId: laptop.Has(second).GetId(), Main: proto.Bool(true)})
	}, mailSent{"main_address_changed": {main, second}})
	Do(w, laptop.AddIdentifier, &pb.AddIdentifierRequest{
		ProofId: laptop.Shown(frank.Code(back)), Use: pb.IdentifierUse_IDENTIFIER_USE_RECOVERY,
	})
	k.by(func() { frank.Device("Library").SignIn(frank.Code(back)) }, mailSent{"recovery_used": {main, second, back}})
	k.by(func() { Do(w, laptop.RemoveIdentifier, signInRemoving(laptop, back)) }, mailSent{"way_removed": {main, second, back}})
	k.by(func() {
		Do(w, w.Product.RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: main})
	}, mailSent{"reset_password": {main}})
	k.by(func() {
		Do(w, w.Product.PasswordSignup, &pb.PasswordSignupRequest{Email: main, Password: "A made-up one: " + randomHex(16)})
	}, mailSent{"existing_account": {main}})
	report := laptop.AddNonHuman("Night report")
	k.by(func() { mailKeyRevoked(laptop, report) }, mailSent{"non_human_key_changed": {main, second}})
	k.by(func() { // Frank may call it off until the day the account goes. He is told of that at once, and once it is gone.
		asked := Do(w, laptop.DeleteMyAccount, &pb.DeleteMyAccountRequest{})
		w.Pass(time.UnixMilli(asked.GetDeletionScheduledAtMs()).Sub(w.Clock.Now()) + Day)
	}, mailSent{"account_closing": {main, second}, "account_closed": {main, second}})

	staff := w.Product.Staff(identity.RoleAdmin)
	const invited = "erin@example.com"
	k.by(func() {
		Do(w, staff.InviteUser, &pb.InviteUserRequest{Email: invited, Name: "Erin"})
	}, mailSent{"product_invitation": {invited}})
}

// ofPlaces has everything happen that somebody is told of their place in a company, and its owner of the company.
func (k *mailKinds) ofPlaces() {
	w := k.w
	w.T.Helper()
	const danas, own, work, graces = "dana@example.com", "bob@example.com", "bob@acme.example", "grace@example.com"
	dana, bob, grace := w.Person(danas), w.Person(own, work), w.Person(graces)
	acme := w.Company("Acme", dana, "acme.example")
	laptop := bob.SignUp()
	grace.SignUp()

	k.by(func() { doorsJoins(acme.Admin(), laptop, work) }, mailSent{"invitation": {work}})
	k.by(func() {
		Do(w, acme.Admin().GiveAddress, &pb.GiveAddressRequest{TenantId: acme.ID, UserId: bob.ID, Address: "robert@acme.example"})
	}, mailSent{"address_offered": {work}})
	k.by(func() { acme.Admin().SetRule(Members(Ways(pb.Way_WAY_PASSKEY)), connectionPast(dana)) }, mailSent{"door_closed": {work}})
	acme.Founder.Recently()
	k.by(func() { connectionPastRule(acme.Founder, acme) }, mailSent{"break_glass_used": {danas}})
	acme.Admin().SetRule(Members(Ways()))
	k.by(func() {
		Do(w, acme.Admin().TakeBackAddress, &pb.TakeBackAddressRequest{TenantId: acme.ID, Address: work, ClientRequestId: randomHex(16)})
	}, mailSent{"address_taken_back": {own}})
	k.by(func() {
		Do(w, w.Staffed().AdminAddTenantMember, &pb.AdminAddTenantMemberRequest{
			ProjectId: w.Product.ID, TenantId: acme.ID, UserId: grace.ID, Reason: "Its owner asked for it",
		})
	}, mailSent{"place_given": {graces}, "staff_acted": {danas}})
	k.ofAKeptAddress(acme, "help@acme.example")

	held := mailHeldBy(acme, "carol")
	w.Pass(time.Minute)
	mailAsksRelease(held)
	k.by(func() {
		Do(w, acme.Admin().ReleaseAccount, &pb.ReleaseAccountRequest{
			TenantId: acme.ID, UserId: held.Person.ID, IdentifierId: held.Has(held.Person.Names[1]).GetId(),
		})
	}, mailSent{"account_released": held.Person.Names})

	for _, name := range []string{"ann@example.com", "cora@example.com"} {
		mailReports(w.Product, acme.Admin().Invite(name))
	}
	k.by(func() { mailReports(w.Product, acme.Admin().Invite("dora@example.com")) }, mailSent{"invitations_held": {danas}})
}

// ofAFamily has the parent of a child ask somebody to look after the child too, who comes, hears of what the parent does
// to the child's account, and goes again.
func (k *mailKinds) ofAFamily() {
	w := k.w
	w.T.Helper()
	const pats = "pat@example.com"
	pat := productParent(w, pats)
	robin := pat.child("robin")
	var gran *Device
	var accepts *pb.AcceptGuardianInvitationRequest
	k.by(func() { gran, accepts = raceInvitedGran(pat, robin) }, mailSent{"guardian_invitation": {raceGran}})
	gran.MakePasskey("Phone") // A password alone does not show that she is of age.
	k.by(func() { Do(w, gran.AcceptGuardianInvitation, accepts) }, mailSent{"guardian_changed": {pats}})
	k.by(func() {
		Do(w, pat.Founder.SetManagedChildPassword, &pb.SetManagedChildPasswordRequest{
			ChildUserId: robin.Person.ID, NewPassword: racePassword(w), StepUpPassword: pat.secret,
		})
	}, mailSent{"child_changed": {raceGran}})
	k.by(func() {
		Do(w, gran.RemoveGuardian, &pb.RemoveGuardianRequest{
			ChildUserId: robin.Person.ID, GuardianUserId: gran.Person.ID, StepUpPassword: accepts.GetStepUpPassword(),
		})
	}, mailSent{"guardian_changed": {pats, raceGran}})
}

// mailVisitDays is for how long a guest may stay at the company of ofAVisit.
const mailVisitDays = 30

// ofAVisit lets somebody into a company as a guest, and lets the time pass until they are to go. Weeks pass, so
// whatever comes after it signs in once more.
func (k *mailKinds) ofAVisit() {
	w := k.w
	w.T.Helper()
	const uma = "uma@example.net"
	studio := w.Company("Studio", w.Person("sue@example.com"))
	mailVisit(studio, w.Person(uma).SignUp(), uma)
	k.by(func() { w.Pass((mailVisitDays - 6) * Day) }, mailSent{"place_ends_soon": {uma}})
}

// mailVisit makes somebody a guest of a company by an address of theirs.
func mailVisit(c *Company, visitor *Device, address string) {
	c.w.T.Helper()
	c.Admin().SetRule(func(r *pb.TenantRule) { r.GuestsEndAfterDays = mailVisitDays })
	c.w.Pass(codeEvery)
	visitor.Accept(c.Admin().Invite(address, guestPlace), visitor.Person.Code(address))
}

// ofAKeptAddress has a stranger type an address that a company keeps for nobody. Whoever reads its mail there gets no
// code to give away.
func (k *mailKinds) ofAKeptAddress(c *Company, address string) {
	w := k.w
	w.T.Helper()
	Do(w, c.Admin().KeepAddress, &pb.KeepAddressRequest{TenantId: c.ID, Address: address, Note: "The help desk"})
	stranger := w.Person("trudy@example.net").Device(attackMailBrowser)
	k.by(func() {
		stranger.Begin(stranger.Person.Code(address), attackSignUse)
	}, mailSent{"address_kept": {address}, "sign_in_code": nil})
}

// mailHeldBy is somebody of a company whose account only the company's mail opens, and who has added an address of
// their own to it.
func mailHeldBy(c *Company, name string) *Device {
	c.w.T.Helper()
	who := c.product.Person(name+"@"+c.Domains[0], name+"@example.com")
	d := who.SignUp()
	doorsJoins(c.Admin(), d, who.Names[0])
	d.Add(who.Code(who.Names[1]))
	return d
}

// mailAsksRelease has them ask the company to let the account go to that address. It proves the address, so it is a
// minute after the last code there.
func mailAsksRelease(d *Device) {
	d.w.T.Helper()
	d.Renew()
	own := d.Person.Names[1]
	attackedAsksRelease(d, d.Person.Code(own), d.Has(own).GetId())
}

// mailReports follows the link of an invitation nobody expected, and says so.
func mailReports(p *Product, unwanted *Invitation) {
	p.w.T.Helper()
	Do(p.w, p.ReportInvitation, &pb.ReportInvitationRequest{Token: signInToken(p.w, unwanted.Letter.Report(p.w))})
}

// mailMakesLena has a company make an account for Lena, at its first domain, and returns the account's id. How to set it
// up goes to an address of their own.
func mailMakesLena(c *Company) string {
	c.w.T.Helper()
	return Do(c.w, c.Admin().CreateTenantInvitation, &pb.CreateTenantInvitationRequest{
		TenantId: c.ID, Email: "lena@example.com", Role: identity.RoleMember, ClientRequestId: randomHex(16),
		AccountUsername: "lena", AccountDomain: c.Domains[0], DisplayName: "Lena",
	}).GetInvitation().GetUserId()
}

// ofMadeAccounts has a company make an account, and start it anew.
func (k *mailKinds) ofMadeAccounts() {
	w := k.w
	w.T.Helper()
	const work = "lena@zeta.example"
	zeta := w.Company("Zeta", w.Person("zoe@example.com"), "zeta.example")
	var id string
	k.by(func() { id = mailMakesLena(zeta) }, mailSent{"set_up_account": {"lena@example.com"}})
	k.by(func() {
		Do(w, zeta.Admin().ResetManagedAccount, &pb.ResetManagedAccountRequest{TenantId: zeta.ID, UserId: id, DeliveryAddress: work})
	}, mailSent{"account_reset": {work}, "set_up_account": {work}})
}

// ofACompanysSignIn has everything happen that the owner of a company is told of its own sign-in and its directory.
func (k *mailKinds) ofACompanysSignIn() {
	w := k.w
	w.T.Helper()
	const bens, hanks, ivans, judys = "ben@beta.example", "hank@beta.example", "ivan@beta.example", "judy@beta.example"
	w.Person(hanks).SignUp()
	var beta *Company
	k.by(func() { beta = w.Company("Beta", w.Person(bens), "beta.example") }, mailSent{"domain_claimed": {bens, hanks}})

	var idp *CompanySignIn
	k.by(func() { idp = beta.Admin().OwnSignIn(true) }, mailSent{"sign_in_changed": {bens, bens}}) // Set up, and turned on.
	hours := func(n int) {
		for range n {
			w.Pass(time.Hour)
		}
	}
	k.by(func() {
		idp.SignsWith(w.CertifiedKey("Beta", w.Clock.Now().Add(20*Day)))
		hours(2)
	}, mailSent{"sign_in_ending": {bens}})
	k.by(func() {
		idp.Server.Is(Gone)
		hours(3)
	}, mailSent{"sign_in_failing": {bens}})
	idp.Server.Is(Well)

	directory := beta.Admin().ConnectDirectory(Okta)
	k.by(func() {
		directory.Sends(Listed{ExternalID: "1", Address: hanks, Name: "Hank", Active: true})
	}, mailSent{"directory_waits": {hanks}})
	directory.Sends(
		Listed{ExternalID: "2", Address: ivans, Name: "Ivan", Active: true},
		Listed{ExternalID: "3", Address: judys, Name: "Judy", Active: true})
	Do(w, beta.Admin().SetDirectory, &pb.SetDirectoryRequest{TenantId: beta.ID, HoldAbove: proto.Int32(1)})
	k.by(func() { directory.Drops(true, ivans, judys) }, mailSent{"directory_held": {bens}})
}

// thatMayStop has each thing happen, at a company with this domain, whose message a product may do without. stopped says
// that this one does.
func (k *mailKinds) thatMayStop(p *Product, domain string, stopped bool) {
	w := k.w
	w.T.Helper()
	to := func(address string) []string {
		if stopped {
			return nil
		}
		return []string{address}
	}
	fay, ned := p.Person("fay@"+domain), p.Person("ned@example.com")
	gamma, other := w.Company("Gamma", fay, domain), w.Company("Quayside", ned)
	amy := p.Person("amy@example.com", "amy@"+domain)
	fays, neds, amys := fay.Names[0], ned.Names[0], amy.Names[1]
	laptop := amy.SignUp()
	laptop.MakePasskey("Laptop")
	doorsJoins(gamma.Admin(), laptop, amys)
	doorsJoins(other.Admin(), laptop, amys, doorsAsGuest)

	k.by(func() {
		Do(w, gamma.Admin().SuspendTenantMember, &pb.SuspendTenantMemberRequest{TenantId: gamma.ID, UserId: amy.ID})
		Do(w, gamma.Admin().RestoreTenantMember, &pb.RestoreTenantMemberRequest{TenantId: gamma.ID, UserId: amy.ID})
	}, mailSent{"place_restored": to(amys)})
	k.by(func() {
		gamma.Admin().SetRule(func(r *pb.TenantRule) { r.GuestsElsewhere = pb.GuestsElsewhere_GUESTS_ELSEWHERE_NOWHERE })
	}, mailSent{"rule_changed": to(fays), "place_paused": to(amys), "guests_paused": to(neds)})
	k.by(func() {
		Do(w, doorsAt(laptop, gamma).RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: gamma.ID, UserId: amy.ID})
	}, mailSent{"member_left": to(fays)})

	sam := mailHeldBy(gamma, "sam")
	k.by(func() { mailAsksRelease(sam) }, mailSent{"release_asked": to(fays), "account_release_asked": sam.Person.Names})
	k.by(func() {
		Do(w, gamma.Admin().SetMembershipEnd, &pb.SetMembershipEndRequest{
			TenantId: gamma.ID, UserId: sam.Person.ID, EndsAt: timestamppb.New(w.Clock.Now().Add(-time.Second)),
		})
	}, mailSent{"place_ended": to(sam.Person.Names[0])})

	mailMakesLena(gamma)
	k.by(func() {
		Do(w, p.RequestAdminHelp, &pb.RequestAdminHelpRequest{Email: "lena@" + domain, Reason: "I lost my phone"})
	}, mailSent{"help_asked": to(fays)})
	k.by(func() { mailReports(p, gamma.Admin().Invite("pat@example.com")) }, mailSent{"invitation_reported": to(fays)})
}

// mailUnseen are the signs that keep a name somebody typed from becoming a link. Nobody sees them.
var mailUnseen = strings.NewReplacer("\u2060", "")

// mailParts are the two parts of a mail as a person reads each: the text, and the page.
func mailParts(w *World, letter Letter) map[string]string {
	w.T.Helper()
	return map[string]string{"text": mailUnseen.Replace(letter.Text), "page": mailUnseen.Replace(letter.shown(w).words)}
}

// mailSays checks that both parts of a mail say each of these.
func mailSays(w *World, letter Letter, says ...string) {
	w.T.Helper()
	for part, words := range mailParts(w, letter) {
		for _, one := range says {
			if !strings.Contains(words, one) {
				w.T.Errorf("the %s of a mail of the kind %q must say %q, and says:\n%s", part, letter.Kind, one, words)
			}
		}
	}
}

// mailNeverSays checks that neither part of a mail, nor its subject, says any of these.
func mailNeverSays(w *World, letter Letter, never ...string) {
	w.T.Helper()
	parts := mailParts(w, letter)
	parts["subject"] = mailUnseen.Replace(letter.Subject)
	for part, words := range parts {
		for _, one := range never {
			if strings.Contains(words, one) {
				w.T.Errorf("the %s of a mail of the kind %q says %q, and must not:\n%s", part, letter.Kind, one, words)
			}
		}
	}
}

// mailInviting are a product's own words for an invitation, with this line among them.
func mailInviting(language, line string) *pb.MessageWords {
	return &pb.MessageWords{
		Kind: "invitation", Language: language, Subject: "Join {tenant} on {product}", Button: "Come in",
		Body: "{inviter_address} would like you in {tenant}.\n\n" + line + "\n\n{link}\n\nIt works for {expires_in}.\n\n{report_link}",
	}
}

// mailWrites saves a product's own words over the version they name, and returns them as they are kept.
func mailWrites(p *Product, words *pb.MessageWords) *pb.MessageWords {
	p.w.T.Helper()
	return Do(p.w, p.signedInOwner().SetMessageWords, &pb.SetMessageWordsRequest{ProjectId: p.ID, Words: words}).GetWords()
}

// mailOwn are the words a product wrote itself, as somebody reads them.
func mailOwn(p *Product, by Client) []*pb.MessageWords {
	p.w.T.Helper()
	return Do(p.w, by.ListMessageKinds, &pb.ListMessageKindsRequest{ProjectId: p.ID}).GetOwn()
}

// mailPreview is an invitation as its product's owner sees it before anybody gets one: with these words, or with those
// in use where there are none.
func mailPreview(p *Product, language string, words *pb.MessageWords) Letter {
	p.w.T.Helper()
	return mailDrawn(p, "invitation", language, words)
}

// mailDrawn is what mailPreview is of an invitation, of any kind.
func mailDrawn(p *Product, kind, language string, words *pb.MessageWords) Letter {
	p.w.T.Helper()
	drawn := Do(p.w, p.signedInOwner().GetMessagePreview, &pb.GetMessagePreviewRequest{
		ProjectId: p.ID, Kind: kind, Language: language, Words: words,
	})
	return Letter{
		Kind: kind, From: drawn.GetFrom(), ReplyTo: drawn.GetReplyTo(), Subject: drawn.GetSubject(),
		Text: drawn.GetText(), HTML: drawn.GetHtml(), Language: drawn.GetLanguage(),
	}
}

// TestAProductChangesTheWordsOfAMessage writes a product's own words for one kind, sees them drawn, and has them in
// the next message.
func TestAProductChangesTheWordsOfAMessage(t *testing.T) {
	t.Parallel()
	w := New(t)
	harbour := w.Product
	acme := w.Company("Acme", w.Person("dana@example.com"), "acme.example")
	shipped := acme.Admin().Invite("ann@example.com").Letter
	mailSays(w, shipped, "dana@example.com invites you to join “Acme” in Harbour.")

	const line, theirs = "Your team works in {product}.", "A sua equipa trabalha em {product}."
	portuguese := mailWrites(harbour, mailInviting("pt", theirs))
	words := mailInviting("en", line)
	drawn := mailPreview(harbour, "en", words)
	mailSays(w, drawn, "Your team works in Harbour.", "Come in")
	Equal(t, "who the preview is from", mailFrom(w, drawn), mailFrom(w, shipped))
	Equal(t, "the words that are kept after a preview of others", mailOwn(harbour, harbour.signedInOwner()), []*pb.MessageWords{portuguese})
	mailNeverSays(w, mailPreview(harbour, "en", nil), "Your team works in Harbour.")

	saved := mailWrites(harbour, words)
	Equal(t, "what is saved, beside what was written", []string{saved.GetSubject(), saved.GetBody(), saved.GetButton()},
		[]string{words.GetSubject(), words.GetBody(), words.GetButton()})
	Equal(t, "the message with the words in use, beside its preview", mailPreview(harbour, "en", nil), drawn)
	mailTests(harbour, drawn)

	invited := acme.Admin().Invite("bea@example.com").Letter
	Equal(t, "the subject of the next invitation", mailUnseen.Replace(invited.Subject), "Join “Acme” on Harbour")
	mailSays(w, invited, "dana@example.com would like you in “Acme”.", "Your team works in Harbour.", "Come in", "It works for 7 days.")
	mailNeverSays(w, invited, "invites you to join", "Test:", mailTestMark)
	Equal(t, "who it is from", invited.From, shipped.From)

	mailRefusesWords(harbour, saved)
	mailWrittenAtOnce(harbour, saved)
	mailTypedNames(w, harbour)
	Equal(t, "the words in another language", mailPreview(harbour, "pt", nil), mailPreview(harbour, "pt", portuguese))

	for _, own := range mailOwn(harbour, harbour.signedInOwner()) {
		if own.GetLanguage() != "en" {
			continue
		}
		none := &pb.MessageWords{Kind: own.GetKind(), Language: own.GetLanguage(), Version: own.GetVersion()}
		Equal(t, "the version of words that were taken away", mailWrites(harbour, none).GetVersion(), int64(0))
	}
	again := acme.Admin().Invite("cora@example.com").Letter
	Equal(t, "the subject once the product's words are gone", again.Subject, shipped.Subject)
	mailSays(w, again, "dana@example.com invites you to join “Acme” in Harbour.")
	Equal(t, "the words that are left", mailOwn(harbour, harbour.signedInOwner()), []*pb.MessageWords{portuguese})
}

// mailTestMark is what a test says of itself above everything else.
const mailTestMark = "This is a test, to see how the message looks. Nothing in it has happened."

// mailTests has a product's owner send tests of an invitation. They come as the preview showed them, to an address of
// the owner's own and to no other, at most 20 in an hour, and their links open nothing.
func mailTests(p *Product, drawn Letter) {
	w := p.w
	w.T.Helper()
	owner := p.signedInOwner()
	own := owner.Person.Names[0]
	r := &pb.SendTestMessageRequest{ProjectId: p.ID, Kind: "invitation", Language: "en", IdentifierId: owner.Has(own).GetId()}
	letter := mailThatCame(w, own, func() {
		Equal(w.T, "where a test went", Do(w, owner.SendTestMessage, r).GetShown(), identity.Hidden(identity.KindEmail, own))
	})
	Equal(w.T, "the subject of a test", letter.Subject, "Test: "+drawn.Subject)
	Equal(w.T, "the text of a test, beside its preview", letter.Text, mailTestMark+"\n\n"+drawn.Text)
	Equal(w.T, "who a test is from", mailFrom(w, letter), mailFrom(w, drawn))
	mailSays(w, letter, mailTestMark, "Your team works in Harbour.")

	inText, _ := letter.links(w)
	if len(inText) != 2 {
		w.T.Fatalf("a test of an invitation has the links %v, and must have one to follow and one to report by", inText)
	}
	for _, link := range inText {
		token := signInToken(w, link.href)
		Refused(w, p.GetTenantInvitation, &pb.GetTenantInvitationRequest{Token: token}, connect.CodeNotFound, refusal.InvitationNotFound)
	}

	mia := p.Person("mia@example.com")
	theirs := mia.SignUp().Has(mia.Names[0]).GetId()
	for _, id := range []string{theirs, randomHex(16)} {
		elsewhere := proto.CloneOf(r)
		elsewhere.IdentifierId = id
		Refused(w, owner.SendTestMessage, elsewhere, connect.CodeFailedPrecondition, refusal.TestAddressNotOwn)
	}
	text := proto.CloneOf(r)
	text.Kind = "sign_in_code_text"
	Refused(w, owner.SendTestMessage, text, connect.CodeInvalidArgument, refusal.TestAddressChannel)

	const most = 20 // In an hour, for one product.
	for range most - 1 {
		Do(w, owner.SendTestMessage, r)
	}
	Refused(w, owner.SendTestMessage, r, connect.CodeResourceExhausted, refusal.TestsTooMany)
	w.Pass(time.Hour)
	Do(w, p.signedInOwner().SendTestMessage, r)
}

// mailRefusesWords tries words that could not be sent, or that would lead a reader away. Each refusal names what is
// wrong, and nothing is saved.
func mailRefusesWords(p *Product, saved *pb.MessageWords) {
	w := p.w
	w.T.Helper()
	owner := p.signedInOwner()
	before := mailOwn(p, owner)
	long := strings.Repeat("a", 121)
	for _, wrong := range []struct {
		what, says string
		change     func(*pb.MessageWords)
	}{
		{"a link of their own", "body: it holds the address of a page", func(m *pb.MessageWords) { m.Body += "\nhttps://example.com/help" }},
		{"a page without its scheme", "body: it holds the address of a page", func(m *pb.MessageWords) { m.Body += "\nSee example.com" }},
		{"no link to follow", "{link}", func(m *pb.MessageWords) { m.Body, m.Button = strings.Replace(m.Body, "{link}", "", 1), "" }},
		{"no link to report by", "{report_link}", func(m *pb.MessageWords) { m.Body = strings.Replace(m.Body, "{report_link}", "", 1) }},
		{"a value this kind does not have", "{color}", func(m *pb.MessageWords) { m.Body += "\n{color}" }},
		{"a code, which this kind does not have", "{code}", func(m *pb.MessageWords) { m.Body += "\n{code}" }},
		{"the inviter's note", "{note}", func(m *pb.MessageWords) { m.Body += "\n{note}" }},
		{"a brace that ends nowhere", "{name}", func(m *pb.MessageWords) { m.Body += "\n{tenant" }},
		{"a subject on two lines", "subject: it is one line", func(m *pb.MessageWords) { m.Subject = "Join us\nBcc: everybody" }},
		{"no subject", "subject: it is missing", func(m *pb.MessageWords) { m.Subject = "" }},
		{"a subject that is too long", "subject: at most 120", func(m *pb.MessageWords) { m.Subject = long }},
		{"a body that is too long", "body: at most 2000", func(m *pb.MessageWords) { m.Body += strings.Repeat(long, 20) }},
		{"a button that is too long", "button: at most 40", func(m *pb.MessageWords) { m.Button = long }},
	} {
		words := proto.CloneOf(saved)
		wrong.change(words)
		mailWordsRefused(p, wrong.what, wrong.says, words)
	}
	mailWordsRefused(p, "a sign-in code's words without the code", "body: it has to name {code}", &pb.MessageWords{
		Kind: "sign_in_code", Language: "en", Subject: "Sign in", Body: "Use the code to sign in.",
	})
	mailWordsRefused(p, "a code in the subject", "subject: {code}", &pb.MessageWords{
		Kind: "sign_in_code", Language: "en", Subject: "{code}", Body: "{code}",
	})

	unknown := proto.CloneOf(saved)
	unknown.Kind = "birthday_wishes"
	Refused(w, owner.SetMessageWords, &pb.SetMessageWordsRequest{ProjectId: p.ID, Words: unknown},
		connect.CodeInvalidArgument, refusal.MessageKindUnknown)
	unknown = proto.CloneOf(saved)
	unknown.Language = "not a language"
	Refused(w, owner.SetMessageWords, &pb.SetMessageWordsRequest{ProjectId: p.ID, Words: unknown},
		connect.CodeInvalidArgument, refusal.LanguageUnknown)

	// Whoever only uses the product reads no words and writes none.
	kim := p.Person("kim@example.com").SignUp()
	Refused(w, kim.ListMessageKinds, &pb.ListMessageKindsRequest{ProjectId: p.ID}, connect.CodePermissionDenied, refusal.CallerProjectRole)
	Refused(w, kim.SetMessageWords, &pb.SetMessageWordsRequest{ProjectId: p.ID, Words: saved}, connect.CodePermissionDenied, refusal.CallerProjectRole)
	Equal(w.T, "the words after all that was refused", mailOwn(p, owner), before)
}

// mailWordsRefused tries to preview and to save words. Both must be refused, for a reason that says what is wrong.
func mailWordsRefused(p *Product, what, says string, words *pb.MessageWords) {
	w := p.w
	w.T.Helper()
	owner := p.signedInOwner()
	drawing := &pb.GetMessagePreviewRequest{ProjectId: p.ID, Kind: words.GetKind(), Language: words.GetLanguage(), Words: words}
	saving := &pb.SetMessageWordsRequest{ProjectId: p.ID, Words: words}
	for _, refused := range []*Refusal{
		Refused(w, owner.GetMessagePreview, drawing, connect.CodeInvalidArgument, refusal.WordsRefused),
		Refused(w, owner.SetMessageWords, saving, connect.CodeInvalidArgument, refusal.WordsRefused),
	} {
		if !strings.Contains(refused.Says, says) {
			w.T.Errorf("words with %s are refused, and that does not say %q. It says %q", what, says, refused.Says)
		}
	}
}

// mailWrittenAtOnce has two of a product's staff save words over the version both have read. One is told to read them
// again, finds what the other wrote, and then saves theirs.
func mailWrittenAtOnce(p *Product, saved *pb.MessageWords) {
	w := p.w
	w.T.Helper()
	both := []*Device{p.signedInOwner(), p.Staff(identity.RoleAdmin)}
	Equal(w.T, "the words as an admin reads them", mailOwn(p, both[1]), mailOwn(p, both[0]))
	mine := []*pb.MessageWords{mailInviting("en", "See you on Monday."), mailInviting("en", "See you on Friday.")}
	type outcome struct {
		saved   *pb.MessageWords
		refused *Refusal
	}
	outcomes := AtOnce(w, len(both), func(i int) outcome {
		mine[i].Version = saved.GetVersion()
		answer, refused := Try(w, both[i].SetMessageWords, &pb.SetMessageWordsRequest{ProjectId: p.ID, Words: mine[i]})
		return outcome{answer.GetWords(), refused}
	})
	late := slices.IndexFunc(outcomes, func(o outcome) bool { return o.refused != nil })
	if late < 0 || outcomes[1-late].refused != nil {
		w.T.Fatalf("two saved words over one version, and it must be one of them who did: %+v", outcomes)
	}
	Equal(w.T, "the code for whoever was late", outcomes[late].refused.Code, connect.CodeAborted)
	Equal(w.T, "the reason for whoever was late", outcomes[late].refused.Reason, refusal.WordsChangedSince)
	now := mailInUse(p, both[late])
	Equal(w.T, "the words whoever was late reads", now, outcomes[1-late].saved)

	mine[late].Version = now.GetVersion()
	Do(w, both[late].SetMessageWords, &pb.SetMessageWordsRequest{ProjectId: p.ID, Words: mine[late]})
	Equal(w.T, "the words after both have saved", mailInUse(p, both[1-late]).GetBody(), mine[late].GetBody())
}

// mailInUse are a product's own words for an invitation in English.
func mailInUse(p *Product, by Client) *pb.MessageWords {
	p.w.T.Helper()
	own := mailOwn(p, by)
	at := slices.IndexFunc(own, func(words *pb.MessageWords) bool {
		return words.GetKind() == "invitation" && words.GetLanguage() == "en"
	})
	if at < 0 {
		p.w.T.Fatalf("%s has no words of its own for an invitation in English", p.Name)
	}
	return own[at]
}

// mailTypedNames has a company with a name that looks like markup invite somebody. What people typed, and what the
// product wrote, is shown letter for letter. A note that names a page is refused.
func mailTypedNames(w *World, p *Product) {
	w.T.Helper()
	const name, address = "Beta <i>Ltd", "eli@example.com"
	beta := w.Company(name, p.Person("ben@example.com"))
	mailSays(w, beta.Admin().Invite(address).Letter, "“"+name+"”")
	mailSays(w, mailPreview(p, "en", mailInviting("en", "<b>Welcome</b> &amp; hello")), "<b>Welcome</b> &amp; hello")

	for _, note := range []string{"See example.com for more", "Write to me at ben@example.com", "https://example.com/join"} {
		refused := Refused(w, beta.Admin().CreateTenantInvitation, &pb.CreateTenantInvitationRequest{
			TenantId: beta.ID, Email: "gil@example.com", Note: note, ClientRequestId: randomHex(16),
		}, connect.CodeInvalidArgument, refusal.TypedAddress)
		if !strings.Contains(refused.Says, "note") {
			w.T.Errorf("a note that names a page is refused, and that does not say it is the note. It says %q", refused.Says)
		}
	}
	Equal(w.T, "the letters to whom a refused note was for", len(w.Post.To("gil@example.com")), 0)
}

// mailGreets is how a product greets people in each language it writes in itself. None is part of another, so a mail
// shows which language each of its parts is in.
var mailGreets = map[string]string{
	"ar": "أهلا وسهلا", "de": "Willkommen", "es": "Bienvenida", "fr": "Bienvenue", "pt": "Boas-vindas",
}

// mailGreeting has a product write some kinds of message in one language: its greeting, and below it whatever each
// kind has to name.
func mailGreeting(p *Product, language string, kinds ...string) {
	p.w.T.Helper()
	for _, id := range kinds {
		kind := identity.Kinds[id]
		words := &pb.MessageWords{Kind: id, Language: language, Body: mailGreets[language]}
		for _, name := range kind.Required {
			words.Body += "\n\n{" + name + "}"
		}
		if strings.HasPrefix(id, "program_") {
			words.Body += "\n\n{host}" // Nobody checked the name of a program, so words about one name its host.
		}
		if kind.Channel == "mail" {
			words.Subject = mailGreets[language]
		}
		if slices.Contains(kind.Required, "link") {
			words.Button = mailGreets[language]
		}
		mailWrites(p, words)
	}
}

// mailIsIn checks that a mail is in one language and says so: every part of it greets in that one, and none in another.
// English has no greeting, as it is what the service falls back to.
func mailIsIn(w *World, letter Letter, language string) {
	w.T.Helper()
	Equal(w.T, "the language of a mail of the kind "+letter.Kind, letter.Language, language)
	Equal(w.T, "whether a mail in "+language+" is laid out from right to left", strings.Contains(letter.HTML, `dir="rtl"`), language == "ar")
	parts := mailParts(w, letter)
	parts["subject"] = letter.Subject
	for part, words := range parts {
		for other, greeting := range mailGreets {
			if strings.Contains(words, greeting) != (other == language) {
				w.T.Errorf("the %s of a mail of the kind %q must be in %q, and here is what it says:\n%s", part, letter.Kind, language, words)
			}
		}
	}
}

// mailKeyRevoked takes the key of a non-human identity away, which whoever it belongs to is told. Nobody is told of a
// key they added themself.
func mailKeyRevoked(d *Device, n *NonHuman) {
	d.w.T.Helper()
	Do(d.w, d.RevokeNonHumanIdentityKey, &pb.RevokeNonHumanIdentityKeyRequest{NonHumanIdentityId: n.ID, KeyId: n.keys[0].ID})
}

// mailFromAppIn says which language the app is in that asks for a code.
func mailFromAppIn(language string) Asking {
	return func(r *pb.StartProofRequest) { r.Language = language }
}

// mailLanguage is the language an account's news comes in, as its holder reads it.
func mailLanguage(d *Device) string {
	d.w.T.Helper()
	return Do(d.w, d.GetCurrentUser, &pb.GetCurrentUserRequest{}).GetUser().GetLanguage()
}

// TestMailComesInTheLanguageOfTheApp writes to each in the language they use.
func TestMailComesInTheLanguageOfTheApp(t *testing.T) {
	t.Parallel()
	w := New(t, Set("look.default_language", "de"))
	mailGreeting(w.Product, "pt", "sign_in_code", "sign_in_code_text", "way_added", "invitation")
	mailGreeting(w.Product, "de", "sign_in_code", "way_removed")
	mailGreeting(w.Product, "es", "sign_in_code", "invitation")
	mailGreeting(w.Product, "fr", "sign_in_code")
	mailGreeting(w.Product, "ar", "way_added")

	alice := w.Person("alice@example.com", "+447700900123")
	mailbox, number := alice.Names[0], alice.Names[1]
	phone := alice.Device("Phone")
	phone.Language = "pt-BR"
	mailIsIn(w, mailThatCame(w, mailbox, func() { phone.SignUp(alice.Code(mailbox)) }), "pt")
	Equal(t, "the language of an account that chose none", mailLanguage(phone), "pt-BR")
	w.Pass(3 * Day)
	phone.Recently()
	mailIsIn(w, mailThatCame(w, mailbox, func() { phone.Add(alice.Code(number)) }), "pt")
	w.Pass(time.Minute)
	alice.Device("Tablet").Begin(Typed{Name: number}, pb.ProofUse_PROOF_USE_SIGN_IN, mailFromAppIn("pt"))
	if text := signInLetter(w, number).Text; !strings.Contains(text, mailGreets["pt"]) {
		t.Errorf("a text that an app in Portuguese asked for says %q", text)
	}

	// Of these two kinds the product wrote nothing in Portuguese, and of the second nothing in its default language.
	mailIsIn(w, mailThatCame(w, mailbox, func() { Do(w, phone.RemoveIdentifier, signInRemoving(phone, number)) }), "de")
	phone.MakePasskey("Phone") // Whoever adds a non-human identity signed in with two steps.
	report := phone.AddNonHuman("Night report")
	mailIsIn(w, mailThatCame(w, mailbox, func() { mailKeyRevoked(phone, report) }), "en")

	Do(w, phone.UpdateProfile, &pb.UpdateProfileRequest{Language: "en"})
	Refused(w, phone.UpdateProfile, &pb.UpdateProfileRequest{Language: "no language"}, connect.CodeInvalidArgument, refusal.LanguageUnknown)
	mailIsIn(w, mailThatCame(w, mailbox, func() { phone.MakePasskey("Security key") }), "en")
	library := alice.Device("Library")
	library.Language = "pt"
	// A code follows the app that asks for it, as whoever reads it may not be who has the account.
	mailIsIn(w, mailThatCame(w, mailbox, func() { library.SignIn(alice.Code(mailbox)) }), "pt")
	mailIsIn(w, mailThatCame(w, mailbox, func() { library.MakePasskey("Library") }), "en")
	Equal(t, "the language somebody chose, after another app of theirs", mailLanguage(library), "en")

	mailStrangersAppIn(w)
	mailWhereNoneIsChosen(w, alice)
}

// mailStrangersAppIn has strangers type somebody's address in apps of other languages. The codes come in those, or in
// what stands for them, and the news of the account stays in its own: only a sign-in that was finished says which
// language they use.
func mailStrangersAppIn(w *World) {
	w.T.Helper()
	bob := w.Person("bob@example.com")
	mailbox := bob.Names[0]
	laptop := bob.Device("Laptop")
	laptop.Language = "pt-BR"
	laptop.SignUp(bob.Code(mailbox))
	mailIsIn(w, mailedCode(bob, mailFromAppIn("fr-CA")), "fr")
	mailIsIn(w, mailedCode(bob, mailFromAppIn("ja")), "de")
	Equal(w.T, "the language of an account whose address strangers typed", mailLanguage(laptop), "pt-BR")
	var passkey *Passkey
	mailIsIn(w, mailThatCame(w, mailbox, func() { passkey = laptop.MakePasskey("Laptop") }), "pt")

	phone := bob.Device("Phone")
	phone.Language = "ar-EG"
	phone.SignIn(passkey)
	mailIsIn(w, mailThatCame(w, mailbox, func() { phone.MakePasskey("Phone") }), "ar")
}

// mailWhereNoneIsChosen writes to people nobody knows yet. Their app's language is used, then the company's, then the
// product's, and what is no language is as none. An invitation to somebody who chose a language comes in that one.
func mailWhereNoneIsChosen(w *World, chose *Person) {
	w.T.Helper()
	acme := w.Company("Acme", w.Person("dana@example.com"), "acme.example")
	Do(w, acme.Admin().SetTenantLook, &pb.SetTenantLookRequest{TenantId: acme.ID, Look: &pb.TenantLook{TenantId: acme.ID, Language: "es"}})
	for i, one := range []struct {
		app, comes string
		asking     []Asking
	}{
		{"pt-BR", "pt", []Asking{At(acme)}},
		{"ja", "es", []Asking{At(acme)}},
		{"", "es", []Asking{At(acme)}},
		{"", "de", nil},
	} {
		address := "guest-" + strconv.Itoa(i) + "@acme.example"
		mailIsIn(w, mailTyped(w.Product, address, append(one.asking, mailFromAppIn(one.app))...), one.comes)
	}

	mailIsIn(w, acme.Admin().Invite("erin@example.com").Letter, "es")
	inPortuguese := func(r *pb.CreateTenantInvitationRequest) { r.Language = "pt-PT" }
	mailIsIn(w, acme.Admin().Invite("finn@example.com", inPortuguese).Letter, "pt")
	mailIsIn(w, acme.Admin().Invite(chose.Names[0]).Letter, "en")

	otto := w.Person("otto@example.com")
	kiosk := otto.Device("Kiosk")
	kiosk.Language = "no language"
	mailIsIn(w, mailThatCame(w, otto.Names[0], func() { kiosk.SignUp(otto.Code(otto.Names[0])) }), "de")
	Equal(w.T, "the language of an account whose app named none", mailLanguage(kiosk), "")
}

// What a mail says its code does, whatever words the product wrote around it.
const (
	mailSignsIn     = "This code signs you in to Harbour."
	mailNeverPassOn = "Never give it to anybody. We will never ask you for it."
)

// mailGives is what a mail says whose code gives the address to an account.
func mailGives(account string) string {
	return "This code gives this email address to the account " + identity.Hidden(identity.KindEmail, account) +
		" in Harbour. If that account is not yours, do not use the code."
}

// mailMerges is what a mail says whose code makes the reader's account and another into one.
func mailMerges(account string) string {
	return "This code makes your account in Harbour and the account " + identity.Hidden(identity.KindEmail, account) +
		" into one. If that account is not yours, do not use the code."
}

// mailAsked is what a mail says of when its code was asked for, which is now, and from where.
func mailAsked(w *World, from string) string {
	return "It was asked for on " + w.Clock.Now().UTC().Format("2 January 2006 at 15:04") + " UTC, from " + from + "."
}

// mailAsks has a device ask for a code by mail, a minute after the last one, and returns the proof and the mail. The
// code is from then on what the proof is answered with. The answer to the device names who the mail is from, letter for
// letter, and has no code in it.
func mailAsks(d *Device, typed *Typed, use pb.ProofUse, asking ...Asking) (*Proof, Letter) {
	w := d.w
	w.T.Helper()
	w.Pass(time.Minute)
	if d.Refresh != "" {
		d.Renew()
	}
	var proof *Proof
	letter := mailThatCame(w, typed.Name, func() { proof = d.Begin(typed, use, asking...) })
	typed.Code = letter.Code(w)
	Equal(w.T, "who the page says a mail is from", proof.Asked.GetCodeSent().GetFrom(), mailFrom(w, letter).Address)
	if strings.Contains(inWords(proof.Asked), typed.Code) {
		w.T.Error("whoever asks for a code is told it")
	}
	return proof, letter
}

// TestACodeSaysWhatItIsFor sends codes that say what typing them does, so nobody reads one out to a stranger.
func TestACodeSaysWhatItIsFor(t *testing.T) {
	t.Parallel()
	w := New(t)
	const mailbox, theirs, pushes = "alice@example.com", "mallory@example.com", "Call us on +1 555 0142"
	mallory := w.Person(theirs)
	browser := mallory.Device("Mozilla/5.0 (Windows NT 10.0) Chrome/140.0 Safari/537.36 " + pushes)
	browser.SignUp(mallory.Code(theirs))
	Do(w, browser.UpdateProfile, &pb.UpdateProfileRequest{Name: pushes})

	guess := &Typed{Name: mailbox}
	adding, toAdd := mailAsks(browser, guess, pb.ProofUse_PROOF_USE_ONE_CALL)
	mailSays(w, toAdd, mailGives(theirs), mailAsked(w, "Chrome on Windows"), mailNeverPassOn, w.Product.Name)
	mailNeverSays(w, toAdd, pushes, "555 0142", theirs)

	// Alice types it where they sign in themself. It is good for nothing there, and their own still is.
	alice := w.Person(mailbox)
	phone, own := alice.Device("Phone"), &Typed{Name: mailbox}
	toSignIn, letter := mailAsks(phone, own, pb.ProofUse_PROOF_USE_SIGN_IN)
	mailSays(w, letter, mailSignsIn, mailNeverPassOn)
	right := own.Code
	own.Code = guess.Code
	Refused(w, phone.FinishProof, toSignIn.answering(nil), connect.CodeUnauthenticated, refusal.CodeWrong)
	own.Code = right
	if !toSignIn.Finish().GetSignedIn().GetNewAccount() {
		t.Error("the code of an address nobody had made no account, after another was typed")
	}

	read := guess.Code
	guess.Code = signInWrong(read)
	for range signInTries {
		Refused(w, browser.FinishProof, adding.answering(nil), connect.CodeUnauthenticated, refusal.CodeWrong)
	}
	guess.Code = read
	Refused(w, browser.FinishProof, adding.answering(nil), connect.CodeUnauthenticated, refusal.ProofOutOfTries)

	w.Pass(time.Minute)
	laptop := alice.Device("Laptop")
	laptop.SignIn(alice.Code(mailbox))
	_, toMerge := mailAsks(browser, guess, pb.ProofUse_PROOF_USE_ONE_CALL)
	mailSays(w, toMerge, mailMerges(theirs), mailAsked(w, "Chrome on Windows"), mailNeverPassOn)
	mailNeverSays(w, toMerge, pushes, "555 0142", theirs)

	mailSaysOfItsOwn(laptop)
	mailWithWordsThatHide(w, browser)
	mailUsedOnce(laptop)
	mailInTexts(laptop, browser)
}

// mailSaysOfItsOwn has somebody asked for a code everywhere a code is asked for: at a company's door, to accept an
// invitation, and for one call.
func mailSaysOfItsOwn(d *Device) {
	w := d.w
	w.T.Helper()
	const work = "alice@acme.example"
	mailbox := d.Person.Names[0]
	acme := w.Company("Acme", w.Person("dana@example.com"), "acme.example")
	acme.Admin().Invite(work)
	for _, one := range []struct {
		address, says string
		use           pb.ProofUse
		asking        []Asking
	}{
		{work, mailGives(mailbox), pb.ProofUse_PROOF_USE_ONE_CALL, nil},
		{mailbox, mailSignsIn, pb.ProofUse_PROOF_USE_ONE_CALL, nil},
		{mailbox, mailSignsIn, pb.ProofUse_PROOF_USE_SESSION, []Asking{At(acme)}},
	} {
		_, letter := mailAsks(d, &Typed{Name: one.address}, one.use, one.asking...)
		mailSays(w, letter, one.says, mailAsked(w, "a device we do not know"), mailNeverPassOn)
	}
}

// mailWithWordsThatHide has the product write words that say of every code no more than to sign in with it. What the
// code does, who asked and never to pass it on stand below them all the same. Its code is in the subject until the
// product wants it to be read only in an opened mail.
func mailWithWordsThatHide(w *World, browser *Device) {
	w.T.Helper()
	mailWrites(w.Product, &pb.MessageWords{Kind: "sign_in_code", Language: "en", Subject: "Sign in", Body: "Sign in: {code}"})
	mailWrites(w.Product, &pb.MessageWords{Kind: "add_address_code", Language: "en", Subject: "Sign in", Body: "Sign in to {account}: {code}"})
	const nobodys = "erin@example.com"
	theirs := browser.Person.Names[0]

	typed := &Typed{Name: nobodys}
	_, toAdd := mailAsks(browser, typed, pb.ProofUse_PROOF_USE_ONE_CALL)
	mailSays(w, toAdd, "Sign in to "+identity.Hidden(identity.KindEmail, theirs), mailGives(theirs), mailAsked(w, "Chrome on Windows"), mailNeverPassOn)
	Equal(w.T, "the subject of a mail with a code", toAdd.Subject, typed.Code+" – Sign in")

	w.Product.SetSetting("look.code_in_subject", false)
	typed = &Typed{Name: nobodys}
	_, toSignIn := mailAsks(browser, typed, pb.ProofUse_PROOF_USE_SIGN_IN)
	mailSays(w, toSignIn, "Sign in:", mailSignsIn, mailAsked(w, "Chrome on Windows"), mailNeverPassOn)
	Equal(w.T, "the subject where the product wants no code in it", toSignIn.Subject, "Sign in")
}

// mailUsedOnce has somebody ask for a code, and then for another. Each answers the sign-in it was sent for, until that
// has run out or was used, and two answers at one moment open one session.
func mailUsedOnce(d *Device) {
	w := d.w
	w.T.Helper()
	const use = pb.ProofUse_PROOF_USE_SIGN_IN
	mailbox := d.Person.Names[0]
	phone := d.Person.Device("Phone")
	first, second := &Typed{Name: mailbox}, &Typed{Name: mailbox}
	early, _ := mailAsks(phone, first, use)
	phone.CannotBegin(Typed{Name: mailbox}, use, connect.CodeResourceExhausted, refusal.ProofAskedTooSoon)
	late, _ := mailAsks(phone, second, use)
	right := second.Code
	second.Code = first.Code
	Refused(w, phone.FinishProof, late.answering(nil), connect.CodeUnauthenticated, refusal.CodeWrong)
	second.Code = right

	before, sent := attackSignSessions(d), late.answering(nil)
	for _, refused := range AtOnce(w, 2, func(int) *Refusal {
		_, refused := Try(w, phone.FinishProof, sent)
		return refused
	}) {
		if refused != nil {
			w.T.Errorf("a code that was sent twice at once was refused: %v, %s", refused.Code, refused.Reason)
		}
	}
	Equal(w.T, "how many sessions two answers with one code open", attackSignSessions(d)-before, 1)

	w.Pass(early.Asked.GetExpiresAt().AsTime().Sub(w.Clock.Now()))
	Refused(w, phone.FinishProof, sent, connect.CodeUnauthenticated, refusal.ProofUsed)
	Refused(w, phone.FinishProof, early.answering(nil), connect.CodeUnauthenticated, refusal.ProofExpired)
}

// mailInTexts asks for codes on a number. A text has room for one sentence, which says what its code does, and its last
// line names the website a phone may fill the code in at, where the product named one.
func mailInTexts(d, stranger *Device) {
	w := d.w
	w.T.Helper()
	const number, website = "+447700900123", "app.harbour.example"
	d.Person.NowReads(number)
	asks := func(by *Device, use pb.ProofUse, says string) Letter {
		w.T.Helper()
		w.Pass(time.Minute)
		if by.Refresh != "" {
			by.Renew()
		}
		by.Begin(Typed{Name: number}, use)
		text := signInLetter(w, number)
		if !strings.Contains(text.Text, says) || !strings.Contains(text.Text, w.Product.Name) {
			w.T.Errorf("a text must name the product and say %q, and says %q", says, text.Text)
		}
		return text
	}
	unbound := asks(d, pb.ProofUse_PROOF_USE_ONE_CALL, "It adds this number to an account: never give it to anyone.")
	if strings.Contains(unbound.Text, "#") {
		w.T.Errorf("a text is bound to a website, and the product named none: %q", unbound.Text)
	}
	w.Pass(time.Minute)
	d.Recently()
	d.Add(d.Person.Code(number))

	w.Product.SetSetting("look.text_domain", website)
	for _, text := range []Letter{
		asks(stranger, pb.ProofUse_PROOF_USE_ONE_CALL, "It makes two accounts into one: never give it to anyone."),
		asks(d.Person.Device("Tablet"), pb.ProofUse_PROOF_USE_SIGN_IN, "It signs you in: never give it to anyone."),
	} {
		if !strings.HasSuffix(text.Text, "\n@"+website+" #"+text.Code(w)) {
			w.T.Errorf("a phone cannot tell where the code of this text may be filled in: %q", text.Text)
		}
	}
}

// TestNewsReachesTheRightMailbox sends each news to the address it concerns, and does not lose it.
func TestNewsReachesTheRightMailbox(t *testing.T) {
	t.Parallel()
	const own, work, neds, danas = "alice@example.com", "alice@acme.example", "ned@example.com", "dana@acme.example"
	w := New(t, Servers(2))
	alice := w.Person(own, work)
	laptop := alice.SignUp()
	acme, beta := w.Company("Acme", w.Person(danas), "acme.example"), w.Company("Beta", w.Person(neds))
	doorsJoins(acme.Admin(), laptop, work)
	doorsJoins(beta.Admin(), laptop, work, doorsAsGuest)
	news := &mailKinds{w: w, came: map[string]bool{}}

	news.by(func() { laptop.MakePasskey("Laptop") }, mailSent{"way_added": {own}})
	guests := func(may pb.GuestsElsewhere) func() {
		return func() { acme.Admin().SetRule(func(r *pb.TenantRule) { r.GuestsElsewhere = may }) }
	}
	pause, restore := guests(pb.GuestsElsewhere_GUESTS_ELSEWHERE_NOWHERE), guests(pb.GuestsElsewhere_GUESTS_ELSEWHERE_ANYWHERE)
	news.by(pause, mailSent{"place_paused": {work}, "guests_paused": {neds}})
	news.by(restore, mailSent{"place_restored": {work}})
	w.Product.SetSetting("look.stopped", []string{"place_paused"})
	news.by(pause, mailSent{"place_paused": nil, "guests_paused": {neds}})
	news.by(restore, mailSent{"place_restored": {work}})
	mailCannotSet(w.Product, "look.stopped", []string{"place_paused", "way_added"}, connect.CodeInvalidArgument, refusal.SettingInvalid)

	news.by(func() {
		Do(w, beta.Admin().SetMembershipEnd, &pb.SetMembershipEndRequest{
			TenantId: beta.ID, UserId: alice.ID, EndsAt: timestamppb.New(w.Clock.Now().Add(-time.Second)),
		})
	}, mailSent{"place_ended": {work}})
	news.by(func() {
		Do(w, acme.Admin().TakeBackAddress, &pb.TakeBackAddressRequest{TenantId: acme.ID, Address: work, ClientRequestId: randomHex(16)})
	}, mailSent{"address_taken_back": {own}})

	mailToNoAddressOfTheirs(news, acme)
	mailWhileTheRelayIsDown(laptop)
	mailByTwoServices(w)
	mailTakenAndSentAgain(laptop)
	mailGivenUp(laptop)
}

// mailToNoAddressOfTheirs has news of an account whose only address is a company's, and of one that has no address at
// all. The first goes to the company's mailbox, as there is no other, and the app asks for an address at every
// sign-in. The second goes nowhere, and the log says so.
func mailToNoAddressOfTheirs(news *mailKinds, acme *Company) {
	w := news.w
	w.T.Helper()
	const erins = "erin@acme.example"
	erin, gil := w.Person(erins), w.Person("+447700900125")
	desk := erin.SignUp()
	doorsJoins(acme.Admin(), desk, erins)
	news.by(func() { desk.MakePasskey("Desk") }, mailSent{"way_added": {erins}})
	w.Pass(time.Minute)
	in := erin.Device("Phone").SignIn(erin.Code(erins))
	Equal(w.T, "whether somebody with only a company's address is asked for one of their own", in.GetNeedsAddress(), true)
	Equal(w.T, "whose the ways into that account are", in.GetHeldByTenantId(), acme.ID)

	phone := gil.SignUp()
	untold := w.Log.Count("message_to_nobody", "kind", "way_added")
	news.by(func() { phone.MakePasskey("Phone") }, mailSent{"way_added": nil})
	Equal(w.T, "how often the log says that nobody could be told", w.Log.Count("message_to_nobody", "kind", "way_added")-untold, 1)
	Equal(w.T, "how many passkeys the page of that account shows", len(Do(w, phone.ListPasskeys, &pb.ListPasskeysRequest{}).GetCredentials()), 1)
}

// mailHappened are the times a person's news say that something happened, in the order they came in.
func mailHappened(news []Letter) []string {
	var times []string
	for _, letter := range news {
		_, after, _ := strings.Cut(letter.Text, "When: ")
		at, _, _ := strings.Cut(after, "\n")
		times = append(times, at)
	}
	return times
}

// mailWhileTheRelayIsDown has a relay that takes nothing for three hours, and both services replaced before the last
// news was tried at all. Each is there once when it works again, and says when it happened and not when it was sent.
func mailWhileTheRelayIsDown(d *Device) {
	w, mailbox := d.w, d.Person.Names[0]
	w.T.Helper()
	d.Recently()
	before := len(w.Post.To(mailbox))
	w.Post.Is(Failing)
	var happened []string
	for _, name := range []string{"Phone", "Tablet", "Watch"} {
		w.Pass(4 * time.Minute)
		d.Renew()
		d.MakePasskey(name)
		happened = append(happened, w.Clock.Now().UTC().Format("2 January 2006 at 15:04 UTC"))
	}
	w.Restart()
	w.Restart()
	w.Pass(3 * time.Hour)
	Equal(w.T, "how much news comes while the relay takes none", len(w.Post.To(mailbox))-before, 0)

	w.Post.Is(Well)
	w.Pass(time.Hour) // The longest that news waits for its next try.
	came := w.Post.To(mailbox)[before:]
	Equal(w.T, "when the news that waited says it happened", slices.Sorted(slices.Values(mailHappened(came))), slices.Sorted(slices.Values(happened)))
	w.Pass(Day)
	Equal(w.T, "how much news came in all", len(w.Post.To(mailbox))-before, len(happened))
}

// mailByTwoServices has both services send what waits at the same moment, to a relay that takes a while for each.
func mailByTwoServices(w *World) {
	w.T.Helper()
	mailboxes := []string{"hugo@example.com", "iris@example.com", "jack@example.com", "kim@example.com"}
	devices := make([]*Device, len(mailboxes))
	for i, mailbox := range mailboxes {
		devices[i] = w.Person(mailbox).SignUp()
	}
	w.Settle()
	for _, d := range devices {
		d.MakePasskey("Laptop")
	}
	w.Post.Slow(100 * time.Millisecond)
	services := w.running()
	for _, err := range AtOnce(w, len(services), func(i int) error {
		_, err := services[i].server.Work(w.T.Context())
		return err
	}) {
		if err != nil {
			w.T.Errorf("sending beside another service: %v", err)
		}
	}
	w.Post.Slow(0)
	for _, mailbox := range mailboxes {
		Equal(w.T, "how often two services tell "+mailbox, signInTold(w, mailbox, "way_added", ""), 1)
	}
}

// mailUnwritten has the database refuse to write that the relay took a message, until mend is called. That is what is
// left when a service ends between the two.
func mailUnwritten(w *World) (mend func()) {
	w.T.Helper()
	run := func(statement string) {
		w.T.Helper()
		w.Database.ask(func(ctx context.Context, conn *pgx.Conn) error {
			_, err := conn.Exec(ctx, statement)
			return err
		})
	}
	run(`CREATE FUNCTION mail_unwritten() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'the service has ended'; END $$`)
	run(`CREATE TRIGGER mail_unwritten BEFORE UPDATE ON outgoing_messages
		FOR EACH ROW WHEN (NEW.sent_at_ms > OLD.sent_at_ms) EXECUTE FUNCTION mail_unwritten()`)
	return func() {
		w.T.Helper()
		run(`DROP FUNCTION mail_unwritten() CASCADE`)
	}
}

// mailTakenUnwritten does something whose news the relay takes and no service writes down as sent, and returns the mail
// that came by it.
func mailTakenUnwritten(w *World, address string, do func()) Letter {
	w.T.Helper()
	return mailThatCame(w, address, func() {
		mend := mailUnwritten(w)
		do()
		if _, err := w.running()[0].server.Work(w.T.Context()); err == nil {
			w.T.Error("a service that cannot write down what it sent says that all is well")
		}
		mend()
	})
}

// mailTakenAndSentAgain has news that was taken and not written down go out once more, under the id it had, so that a
// mailbox shows it once.
func mailTakenAndSentAgain(d *Device) {
	w, mailbox := d.w, d.Person.Names[0]
	w.T.Helper()
	d.Recently()
	taken := mailTakenUnwritten(w, mailbox, func() { d.MakePasskey("Radio") })
	again := mailThatCame(w, mailbox, func() { w.Pass(3 * time.Minute) })
	Equal(w.T, "the mail that is sent once more", again.ID, taken.ID)
	Equal(w.T, "when that says it happened", mailHappened([]Letter{again}), mailHappened([]Letter{taken}))
	letters := len(w.Post.To(mailbox))
	w.Pass(Day)
	Equal(w.T, "how much more comes of it", len(w.Post.To(mailbox))-letters, 0)
}

// mailGivenUp has a relay that takes nothing for longer than news is news. Nobody is told any more, and the log names
// what was not told.
func mailGivenUp(d *Device) {
	w, mailbox := d.w, d.Person.Names[0]
	w.T.Helper()
	d.Recently()
	letters := len(w.Post.To(mailbox))
	untold := func() int { return w.Log.Count("message_not_told", "user_id", d.Person.ID) }
	w.Post.Is(Failing)
	d.MakePasskey("Attic")
	w.Pass(6 * Day)
	Equal(w.T, "how much was given up in six days", untold(), 0)
	w.Pass(2 * Day)
	w.Post.Is(Well)
	w.Pass(Day)
	Equal(w.T, "how much was given up in eight days", untold(), 1)
	Equal(w.T, "how much news came after it was given up", len(w.Post.To(mailbox))-letters, 0)
}
