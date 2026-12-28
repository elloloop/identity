//go:build e2e

package ways

import (
	"context"
	"errors"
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

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// TestEveryPageAndPromptShowsTheProduct has two products on one server, each of which shows only its own name.
func TestEveryPageAndPromptShowsTheProduct(t *testing.T) {
	t.Parallel()
	w := New(t)
	harbour, meadow := w.Product, w.Another("Meadow")
	lookComplete(harbour)
	lookComplete(meadow)

	at, there := lookAround(harbour, meadow), lookAround(meadow, harbour)
	lookAcross(at, there)
	lookAtNobodys(harbour, meadow)
	lookForged(harbour, meadow)
	lookUnnamed(w)
	lookSenderLost(there)
}

// lookComplete sets what a product shows beside its name and its sender, so that no place is left to the host.
func lookComplete(p *Product) {
	p.w.T.Helper()
	home := "https://" + site(p.Name)
	for _, one := range []Setting{
		{"look.reply_to", "help@" + site(p.Name)},
		{"look.support", home + "/help"},
		{"look.terms_url", home + "/terms"},
		{"look.privacy_url", home + "/privacy"},
		{"look.default_language", "en"},
		{"look.text_name", p.Name + "App"},
	} {
		p.SetSetting(one.Path, one.Value)
	}
}

// lookAround has Alice sign up at a product, and reads whatever anybody is shown there: by a page, a browser, an
// authenticator, a provider, an app, a mail, a text and a refusal. All of it is this product's, and none of it names
// the other one or the host.
func lookAround(p, other *Product) *Person {
	w := p.w
	w.T.Helper()
	w.Pass(time.Minute)
	mails, texts := len(w.Post.To("")), len(w.Texts.To(""))
	alice := p.Person("alice@example.com", "+33639980012") // In her country a text may come from a name.
	listed := map[string]string{}
	for _, one := range seenList(p) {
		listed[one.GetId()] = one.GetShows()
	}
	Equal(w.T, "what people get to see at "+p.Name+", beside what the list says", seenForReal(alice), listed)

	shown := lookAtPages(alice)
	maps.Copy(shown, lookAtRefusals(alice))
	for _, letter := range w.Post.To("")[mails:] {
		shown["the mail of the kind "+letter.Kind+" to "+letter.To] += lookAtLetter(p, letter)
	}
	for _, text := range w.Texts.To("")[texts:] {
		shown["a text"] += lookAtLetter(p, text)
	}
	kinds := Do(w, p.signedInOwner().ListMessageKinds, &pb.ListMessageKindsRequest{ProjectId: p.ID}).GetKinds()
	Equal(w.T, "how many kinds of message "+p.Name+" sends", len(kinds), len(identity.Kinds))
	for _, kind := range kinds {
		shown["the preview of "+kind.GetId()] = lookAtLetter(p, mailDrawn(p, kind.GetId(), "en", nil))
	}
	for what, said := range shown {
		for _, never := range []string{other.Name, "identity.example"} {
			if strings.Contains(strings.ToLower(said), strings.ToLower(never)) {
				w.T.Errorf("%s, at %s, names %s:\n%s", what, p.Name, never, said)
			}
		}
	}
	return alice
}

// lookAtLetter checks that a message is its product's, by all that whoever reads it can tell that by: the name in it,
// who it is from, where an answer goes and where each of its links leads. It returns the whole of the message.
func lookAtLetter(p *Product, letter Letter) string {
	w := p.w
	w.T.Helper()
	mailNeverSays(w, letter, "identity", "Identity")
	if letter.HTML == "" {
		if !strings.Contains(letter.Text, p.Name) {
			w.T.Errorf("a text does not say that it is from %s: %q", p.Name, letter.Text)
		}
		return letter.From + "\n" + letter.Text + "\n"
	}
	mailSays(w, letter, p.Name)
	Equal(w.T, "who a mail of the kind "+letter.Kind+" is from", mailFrom(w, letter), mail.Address{Name: p.Name, Address: "login@" + p.Host})
	Equal(w.T, "where an answer to a mail of the kind "+letter.Kind+" goes", letter.ReplyTo, "help@"+site(p.Name))
	for _, link := range slices.Concat(linksIn(letter.Text), letter.shown(w).links) {
		to, err := url.Parse(link.href)
		if err != nil {
			w.T.Fatalf("a mail of the kind %q has a link that is no address", letter.Kind) // The error would print the link.
		}
		if to.Scheme != "https" || !strings.HasSuffix("."+to.Host, "."+site(p.Name)) {
			w.T.Errorf("a mail of the kind %q offers %q at %s, which is not an address of %s", letter.Kind, link.words, to.Host, p.Name)
		}
	}
	return strings.Join([]string{letter.From, letter.ReplyTo, letter.Subject, letter.Text, letter.HTML}, "\n")
}

// lookAtPages goes through the pages somebody with an account comes to, and returns what each of them shows. Alice has
// a passkey after that.
func lookAtPages(alice *Person) map[string]string {
	w, p := alice.w, alice.product
	w.T.Helper()
	w.Pass(time.Minute)
	office := alice.Device("Office")
	office.SignIn(alice.signsInWith()...)
	passkey := office.MakePasskey("Office")
	begun := Do(w, office.BeginPasskeyRegistration, &pb.BeginPasskeyRegistrationRequest{DeviceName: "Office"})
	used := alice.Device("Browser").Begin(passkey, pb.ProofUse_PROOF_USE_SIGN_IN).Asked

	w.Pass(time.Minute)
	Do(w, p.RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: alice.Names[0]})
	invitation := w.Company("Beta", p.Person("dana@example.com")).Admin().Invite("erin@example.com")

	client := strings.ToLower(p.Name) + "-at-google"
	seenSetsClient(p, "google", client)
	provider := seenAtProvider(p, "google")
	Equal(w.T, "the client a provider names", provider.Query().Get("client_id"), client)
	Equal(w.T, "where a provider sends somebody back to", provider.Query().Get("redirect_uri"), w.appOf(p.ID)+signedInPath)

	asked, err := office.asksFor(p.AddApp("Wiki", pb.AppKind_APP_KIND_OIDC), "/")
	if err != nil {
		w.T.Fatalf("opening an app of %s: %v", p.Name, err)
	}
	consent := asked.ready()
	Equal(w.T, "where an app of the product has somebody asked", asked.at.Host, p.Host)
	Equal(w.T, "whose name somebody sees who is asked to open an app", consent.GetLook().GetName(), p.Name)
	return map[string]string{
		"the look":                            inWords(Do(w, p.GetLook, &pb.GetLookRequest{Product: p.ID})),
		"the ways to sign in":                 inWords(Do(w, p.FindWays, &pb.FindWaysRequest{Address: alice.Names[0], Product: p.ID})),
		"a browser that makes a passkey":      begun.GetOptionsJson(),
		"a browser that asks for a passkey":   used.GetPasskeyOptionsJson(),
		"the page of a provider":              provider.String(),
		"the page of an invitation":           inWords(Do(w, p.GetTenantInvitation, &pb.GetTenantInvitationRequest{Token: invitation.Token})),
		"the page that asks about an app":     asked.at.Host + asked.at.Path + "\n" + inWords(consent),
		"the account, as its own page has it": inWords(Do(w, office.GetCurrentUser, &pb.GetCurrentUserRequest{})),
	}
}

// lookAtRefusals has somebody get wrong what they can at a product's pages, and returns the sentence each of them says
// then.
func lookAtRefusals(alice *Person) map[string]string {
	w, p := alice.w, alice.product
	w.T.Helper()
	w.Pass(time.Minute)
	const use = pb.ProofUse_PROOF_USE_SIGN_IN
	own, kiosk, office := alice.Names[0], alice.Device("Kiosk"), alice.Device("Office")
	passkey, _ := newestKey[*Passkey](alice)
	office.SignIn(passkey)
	proof := kiosk.Begin(alice.Code(own), use)
	wrong := &pb.FinishProofRequest_Code{Code: signInWrong(signInLetter(w, own).Code(w))}
	elsewhere := func(r *pb.StartProofRequest) { r.RedirectUri = "https://example.com/" }

	said := map[string]string{}
	for _, refused := range []*Refusal{
		doorsRefusal(w, kiosk.FinishProof, &pb.FinishProofRequest{ProofId: proof.Asked.GetProofId(), Answer: wrong}),
		doorsRefusal(w, kiosk.FinishProof, &pb.FinishProofRequest{ProofId: randomHex(16), Answer: wrong}),
		doorsRefusal(w, kiosk.StartProof, kiosk.beginning(Typed{Name: own}, use)),
		doorsRefusal(w, kiosk.StartProof, kiosk.beginning(Typed{Name: "erin@example.com"}, use, elsewhere)),
		doorsRefusal(w, kiosk.StartProof, kiosk.beginning(Typed{Name: "erin at example.com"}, use)),
		doorsRefusal(w, kiosk.GetCurrentUser, &pb.GetCurrentUserRequest{}),
		doorsRefusal(w, kiosk.GetTenantInvitation, &pb.GetTenantInvitationRequest{Token: randomHex(16)}),
		doorsRefusal(w, office.CreateTenant, &pb.CreateTenantRequest{Name: "Pay at example.com"}),
		doorsRefusal(w, office.ListMessageKinds, &pb.ListMessageKindsRequest{ProjectId: p.ID}),
		doorsRefusal(w, office.RemoveIdentifier, &pb.RemoveIdentifierRequest{IdentifierId: randomHex(16)}),
	} {
		said["the refusal "+string(refused.Reason)] += refused.Says + "\n"
	}
	return said
}

// lookAcross takes what Alice has at one product to the other: an address, a passkey and a session. The products do not
// know of each other's accounts, and one goes on when the other is deleted.
func lookAcross(at, there *Person) {
	w, p := there.w, there.product
	w.T.Helper()
	const use = pb.ProofUse_PROOF_USE_SIGN_IN
	Equal(w.T, "whether one address has the same account at both products", at.ID == there.ID, false)
	made, _ := newestKey[*Passkey](at)
	theirs, _ := newestKey[*Passkey](there)

	kiosk := there.Device("Kiosk")
	asked := kiosk.Begin(theirs, use).Asked
	options := passkeyOptionsIn(w, asked.GetPasskeyOptionsJson())
	Equal(w.T, "the site whose passkeys a browser offers", options.RPID, site(p.Name))
	Equal(w.T, "the site of a passkey that was made at the other product", made.Site, site(at.product.Name))
	Equal(w.T, "how many passkeys are named to somebody who has not said who they are", len(options.Allowed), 0)
	answer := &pb.FinishProofRequest{}
	made.Answer(w, at.Device("Kiosk").Begin(made, use).Asked, answer)
	answer.ProofId = asked.GetProofId()
	Refused(w, kiosk.FinishProof, answer, connect.CodeUnauthenticated, refusal.PasskeyWrong)
	kiosk.CannotSignIn(connect.CodeUnauthenticated, refusal.PasskeyWrong,
		&Passkey{ID: made.ID, Handle: made.Handle, Site: options.RPID, key: made.key})

	laptop, phone := at.Device("Laptop"), there.Device("Phone")
	laptop.SignIn(made)
	phone.SignIn(theirs)
	Refused(w, w.client(p.Host, oneHeader("Authorization", "Bearer "+laptop.Access)).GetCurrentUser, &pb.GetCurrentUserRequest{},
		connect.CodePermissionDenied, refusal.TokenProjectMismatch)
	before := Do(w, phone.GetCurrentUser, &pb.GetCurrentUserRequest{}).GetUser()
	Do(w, laptop.UpdateProfile, &pb.UpdateProfileRequest{Name: "Alice of the other product"})
	Equal(w.T, "an account once the other one has a name", Do(w, phone.GetCurrentUser, &pb.GetCurrentUserRequest{}).GetUser(), before)
	Do(w, laptop.DeleteMyAccount, &pb.DeleteMyAccountRequest{})
	phone.Works()
	Equal(w.T, "an account once the other one is gone", Do(w, phone.GetCurrentUser, &pb.GetCurrentUserRequest{}).GetUser(), before)
}

// lookAtNobodys calls at a host name that nobody registered. It is no product's: it shows no name, and sends nothing.
func lookAtNobodys(p, other *Product) {
	w := p.w
	w.T.Helper()
	for _, host := range []string{"auth.nobody.example", "www." + site(p.Name)} {
		nobody := w.client(host, nil)
		Equal(w.T, "the look at "+host, Do(w, nobody.GetLook, &pb.GetLookRequest{}).GetLook(), &pb.Look{Languages: []string{"en"}})
		Refused(w, nobody.StartProof, &pb.StartProofRequest{
			Use: pb.ProofUse_PROOF_USE_SIGN_IN, Way: pb.Way_WAY_EMAIL_CODE, Address: "carol@example.com",
		}, connect.CodeFailedPrecondition, refusal.LookNameMissing)
	}
	Equal(w.T, "what came of asking for a code there", len(w.Post.To("carol@example.com")), 0)
	Refused(w, other.GetLook, &pb.GetLookRequest{Product: p.ID}, connect.CodeInvalidArgument, refusal.ProductUnknown)
}

// lookForged asks for codes with another host's name in the call. Each mail is the product's all the same, and its link
// leads to the product's own app.
func lookForged(p, other *Product) {
	w := p.w
	w.T.Helper()
	const reader = "carol@example.com"
	for _, by := range []Client{
		w.client(p.Host, oneHeader("X-Forwarded-Host", other.Host)),
		w.client(p.Host, oneHeader("Forwarded", "host="+other.Host)),
		w.client("auth.nobody.example", nil),
	} {
		w.Pass(time.Minute)
		letter := mailThatCame(w, reader, func() {
			Do(w, by.StartProof, &pb.StartProofRequest{
				Use: pb.ProofUse_PROOF_USE_SIGN_IN, Way: pb.Way_WAY_EMAIL_CODE, Address: reader, Product: p.ID,
				RedirectUri: w.appOf(p.ID) + signedInPath,
			})
		})
		lookAtLetter(p, letter)
		Equal(w.T, "whether the link of a mail leads to the product's app", strings.HasPrefix(letter.Link(w), w.appOf(p.ID)+"/"), true)
	}
}

// lookUnnamed asks two things of a product that is not set up yet. Without a name it sends nothing. Without an address
// for its links it sends a code with no link, and no invitation, as that is nothing but its link.
func lookUnnamed(w *World) {
	w.T.Helper()
	const reader = "frank@example.com"
	quill := w.Another("Quill", Setting{"look.name", ""})
	quill.Person(reader).Device("Phone").CannotBegin(Typed{Name: reader}, pb.ProofUse_PROOF_USE_SIGN_IN,
		connect.CodeFailedPrecondition, refusal.LookNameMissing)
	Equal(w.T, "what came from a product with no name", len(w.Post.To(reader)), 0)

	quill.SetSetting("look.name", "Quill")
	quill.SetSetting("look.link_base", "")
	inText, inHTML := mailTyped(quill, reader, mailWithLink(quill)).links(w)
	Equal(w.T, "the links of a product that names no address for them", len(inText)+len(inHTML), 0)
	acme := w.Company("Acme", quill.Person("bob@example.com"))
	Refused(w, acme.Admin().CreateTenantInvitation, &pb.CreateTenantInvitationRequest{
		TenantId: acme.ID, Email: "erin@example.com", Role: identity.RoleMember,
	}, connect.CodeFailedPrecondition, refusal.LinkBaseMissing)
}

// lookSenderLost takes a record of a product's sender away. Its mail stops, and leaves by the host's address once the
// product takes what the host lends. Whoever has a passkey signs in either way.
func lookSenderLost(alice *Person) {
	w, p := alice.w, alice.product
	w.T.Helper()
	const reader = "carol@example.com"
	w.DNS.Publish(relayKeyName + "." + p.Host)
	w.Pass(Day)
	Equal(w.T, "how the list has a sender that lost a record", seenAt(p, "mail_from").GetState(), "missing")
	came := len(w.Post.To(reader))
	p.Person(reader).Device("Phone").CannotBegin(Typed{Name: reader}, pb.ProofUse_PROOF_USE_SIGN_IN,
		connect.CodeUnavailable, refusal.ProofMailNotSetUp)
	Equal(w.T, "how many mails came from a sender that lost a record", len(w.Post.To(reader))-came, 0)
	passkey, _ := newestKey[*Passkey](alice)
	alice.Device("Library").SignIn(passkey)

	p.host.configure(w.Staffed(), p, Setting{"look.source", "host_default"})
	letter := mailTyped(p, reader)
	Equal(w.T, "who a mail is from that the host lends its address", mailFrom(w, letter),
		mail.Address{Name: p.Name, Address: "login@identity.example"})
	mailSays(w, letter, p.Name)
	listed := seenAt(p, "mail_from")
	Equal(w.T, "how the list has it", []string{listed.GetState(), listed.GetShows()}, []string{"host", mailShownFrom(w, letter)})
}

// lookMarks is the one host a product takes the marks of companies from.
const lookMarks = "marks.example"

// TestACompanyPutsItsMarkOnItsDoor shows a company's mark where somebody signs in to it, and beside its name a domain
// it verified. Anybody can type the name of a company, and only the domain tells two of one name apart.
func TestACompanyPutsItsMarkOnItsDoor(t *testing.T) {
	t.Parallel()
	w := New(t, Set("look.logo_hosts", []string{lookMarks}))
	acme := w.Company("Acme", w.Person("bob@example.com"), "acme.example")
	none := lookOf(w.Product, acme.ID)
	Equal(t, "what is shown of a company that set nothing", none, &pb.TenantLook{TenantId: acme.ID, Name: "Acme", Domain: "acme.example"})

	wanted := &pb.TenantLook{LogoUrl: "https://" + lookMarks + "/acme.png", Help: "IT desk, extension 200", Language: "de"}
	saved := lookSaves(acme.Admin(), wanted)
	Equal(t, "what a company's admin saved", saved, &pb.TenantLook{
		TenantId: acme.ID, Name: "Acme", Domain: "acme.example",
		LogoUrl: wanted.GetLogoUrl(), Help: wanted.GetHelp(), Language: "de", Version: none.GetVersion() + 1,
	})
	lookOnItsDoor(acme, saved)
	lookOfTheSameName(w)
	saved = lookSavedOver(acme, saved)
	lookNotTaken(acme, saved)
	lookHidden(acme, saved)
	lookTakenAway(acme, saved)
}

// lookOf is what a product's sign-in page shows of a company to whoever opens it. Nobody is signed in there. It is nil
// where nothing is shown.
func lookOf(p *Product, tenantID string) *pb.TenantLook {
	p.w.T.Helper()
	look := Do(p.w, p.GetLook, &pb.GetLookRequest{Product: p.ID, TenantId: tenantID}).GetLook()
	Equal(p.w.T, "whose page the sign-in of a company is on", look.GetName(), p.Name)
	return look.GetTenant()
}

// lookSaves saves what a company adds to the page of its product, and returns what is shown of it after that.
func lookSaves(admin *Visit, look *pb.TenantLook) *pb.TenantLook {
	admin.w.T.Helper()
	return Do(admin.w, admin.SetTenantLook, &pb.SetTenantLookRequest{TenantId: admin.Company.ID, Look: look}).GetLook()
}

// lookOnItsDoor goes to each place where a company is shown to somebody who may come in: its page, its invitation, the
// page that opens, and the list of what a session may open.
func lookOnItsDoor(c *Company, look *pb.TenantLook) {
	w := c.w
	w.T.Helper()
	Equal(w.T, "what the sign-in page shows", lookOf(w.Product, c.ID), look)

	invitation := c.Admin().Invite("erin@example.com")
	letter := invitation.Letter
	Equal(w.T, "who sends the invitation of a company", mailFrom(w, letter).Name, w.Product.Name)
	mailSays(w, letter, w.Product.Name, "The company calls itself “Acme”", "It has shown that "+look.GetDomain()+" belongs to it.",
		"Who to ask at “Acme”: "+look.GetHelp())
	Equal(w.T, "whether the invitation has the mark", strings.Contains(letter.HTML, `src="`+look.GetLogoUrl()+`"`), true)
	page := Do(w, w.Product.GetTenantInvitation, &pb.GetTenantInvitationRequest{Token: invitation.Token}).GetLook()
	Equal(w.T, "whose page an invitation opens on", page.GetName(), w.Product.Name)
	Equal(w.T, "what the page of an invitation shows", page.GetTenant(), look)

	listed := c.Founder.Opens()[c.ID]
	Equal(w.T, "the company in the list of what a session opens",
		[]string{listed.GetName(), listed.GetDomain(), listed.GetLogoUrl()}, []string{look.GetName(), look.GetDomain(), look.GetLogoUrl()})
}

// lookOfTheSameName makes two more companies that anybody would take for Acme by the name: one of the same, and one
// whose first two letters are Cyrillic. Each is shown as it was typed, and each says that it has shown no domain.
func lookOfTheSameName(w *World) {
	w.T.Helper()
	for founder, name := range map[string]string{"dana@example.com": "Acme", "eve@example.com": "\u0410\u0441me"} {
		twin := w.Company(name, w.Person(founder))
		Equal(w.T, "what is shown of a company that verified no domain", lookOf(w.Product, twin.ID),
			&pb.TenantLook{TenantId: twin.ID, Name: name})
		letter := twin.Admin().Invite("frank@example.com").Letter
		mailSays(w, letter, "The company calls itself “"+name+"”", "It has not shown that any web address belongs to it.")
		mailNeverSays(w, letter, "acme.example")
	}
}

// lookSavedOver has two save over one version, of whom the second is told that somebody saved first. A name and a
// domain sent along change nothing. It returns what is shown after that.
func lookSavedOver(c *Company, look *pb.TenantLook) *pb.TenantLook {
	w := c.w
	w.T.Helper()
	admin := c.Admin()
	type saved struct {
		look    *pb.TenantLook
		refused *Refusal
	}
	var shown *pb.TenantLook
	turnedAway := 0
	for _, one := range AtOnce(w, 2, func(i int) saved {
		change := proto.CloneOf(look)
		change.Name, change.Domain, change.Help = "Beta", "beta.example", "IT desk, extension "+strconv.Itoa(300+i)
		res, refused := Try(w, admin.SetTenantLook, &pb.SetTenantLookRequest{TenantId: c.ID, Look: change})
		return saved{res.GetLook(), refused}
	}) {
		if one.refused == nil {
			shown = one.look
			continue
		}
		turnedAway++
		Equal(w.T, "how the second of two is refused", []string{one.refused.Code.String(), string(one.refused.Reason)},
			[]string{connect.CodeAborted.String(), string(refusal.LookChangedSince)})
	}
	if turnedAway != 1 {
		w.T.Fatalf("of two who saved over one version %d were refused, and one must be", turnedAway)
	}
	after := proto.CloneOf(look)
	after.Help, after.Version = shown.GetHelp(), look.GetVersion()+1
	Equal(w.T, "what is shown after two saved at once", lookOf(w.Product, c.ID), after)
	Equal(w.T, "what the first of two was answered", shown, after)
	Equal(w.T, "what saving the same again answers", lookSaves(admin, after), after)
	return after
}

// lookNotTaken tries what a company may not show, and who may not say what it shows. Nothing of it changes anything.
func lookNotTaken(c *Company, look *pb.TenantLook) {
	w := c.w
	w.T.Helper()
	with := func(change func(*pb.TenantLook)) *pb.SetTenantLookRequest {
		changed := proto.CloneOf(look)
		change(changed)
		return &pb.SetTenantLookRequest{TenantId: c.ID, Look: changed}
	}
	marked := func(address string) *pb.SetTenantLookRequest {
		return with(func(l *pb.TenantLook) { l.LogoUrl = address })
	}
	asking := func(help string) *pb.SetTenantLookRequest { return with(func(l *pb.TenantLook) { l.Help = help }) }
	admin := c.Admin()
	for _, one := range []struct {
		r      *pb.SetTenantLookRequest
		reason refusal.Reason
	}{
		{marked("https://acme.example/acme.png"), refusal.LookMarkHost},
		{marked("https://acme." + lookMarks + "/acme.png"), refusal.LookMarkHost},
		{marked("https://" + lookMarks + ":8443/acme.png"), refusal.LookMarkHost},
		{marked("http://" + lookMarks + "/acme.png"), refusal.LookMarkHost},
		{asking("Write to help@acme.example"), refusal.TypedAddress},
		{asking("Open acme.example and sign in"), refusal.TypedAddress},
		{with(func(l *pb.TenantLook) { l.Language = "no language" }), refusal.LanguageUnknown},
		{with(func(l *pb.TenantLook) { l.TenantId = randomHex(16) }), refusal.NamedTwo},
		{&pb.SetTenantLookRequest{TenantId: c.ID}, refusal.LookInvalid},
	} {
		Refused(w, admin.SetTenantLook, one.r, connect.CodeInvalidArgument, one.reason)
	}

	change := asking("Ask Carol")
	carol := attackMember(c, "carol@example.com", identity.RoleAdmin, identity.DutyPeople)
	Refused(w, doorsAt(carol, c).SetTenantLook, change, connect.CodePermissionDenied, refusal.CallerTenantDuty)
	heidi := attackMember(c, "heidi@example.com", identity.RoleMember)
	Refused(w, doorsAt(heidi, c).SetTenantLook, change, connect.CodePermissionDenied, refusal.CallerTenantRole)
	Equal(w.T, "what is shown after all that was refused", lookOf(w.Product, c.ID), look)
}

// lookHidden shows nothing that may not be shown now: a mark from a host the product no longer takes, and a company
// that is suspended, of another product, or nobody's. Each is back as it was once it may be shown again.
func lookHidden(c *Company, look *pb.TenantLook) {
	w, p := c.w, c.w.Product
	w.T.Helper()
	p.SetSetting("look.logo_hosts", []string{"other.example"})
	unmarked := proto.CloneOf(look)
	unmarked.LogoUrl = ""
	Equal(w.T, "what is shown while the product takes no marks from there", lookOf(p, c.ID), unmarked)
	p.SetSetting("look.logo_hosts", []string{lookMarks})
	Equal(w.T, "what is shown once it does again", lookOf(p, c.ID), look)

	alone := Do(w, p.GetLook, &pb.GetLookRequest{Product: p.ID})
	const reason = "An invoice is open"
	Do(w, w.Staffed().AdminSuspendTenant, &pb.AdminSuspendTenantRequest{ProjectId: p.ID, TenantId: c.ID, Reason: reason})
	elsewhere := w.Another("Meadow")
	gamma := w.Company("Gamma", elsewhere.Person("gina@example.com"))
	for what, tenantID := range map[string]string{
		"is suspended": c.ID, "is of another product": gamma.ID, "nobody has": randomHex(16),
	} {
		Equal(w.T, "the page of a company that "+what, Do(w, p.GetLook, &pb.GetLookRequest{Product: p.ID, TenantId: tenantID}), alone)
	}
	Do(w, w.Staffed().AdminRestoreTenant, &pb.AdminRestoreTenantRequest{ProjectId: p.ID, TenantId: c.ID, Reason: reason})
	Equal(w.T, "what is shown once a company is restored", lookOf(p, c.ID), look)
}

// lookTakenAway has the product's staff empty what a company shows, which is all they can do there, and tells its
// owner and its admin why. Then the company gives its domain up, and no longer has one to show.
func lookTakenAway(c *Company, look *pb.TenantLook) {
	w := c.w
	w.T.Helper()
	const reason = "The mark is another company's"
	staff := w.Product.Staff(identity.RoleAdmin)
	w.Pass(time.Second) // Lines of one moment have no order, and the staff did something with this company just now.
	written := proto.CloneOf(look)
	written.Help = "Ask the staff"
	Refused(w, staff.SetTenantLook, &pb.SetTenantLookRequest{TenantId: c.ID, Look: written, Reason: reason},
		connect.CodePermissionDenied, refusal.LookStaffClearsOnly)
	empty := &pb.TenantLook{Version: look.GetVersion()}
	Refused(w, staff.SetTenantLook, &pb.SetTenantLookRequest{TenantId: c.ID, Look: empty}, connect.CodeInvalidArgument, refusal.CallReasonInvalid)
	cleared := Do(w, staff.SetTenantLook, &pb.SetTenantLookRequest{TenantId: c.ID, Look: empty, Reason: reason}).GetLook()
	Equal(w.T, "what is left when the staff took it away", cleared,
		&pb.TenantLook{TenantId: c.ID, Name: look.GetName(), Domain: look.GetDomain(), Version: look.GetVersion() + 1})
	Equal(w.T, "what the sign-in page shows then", lookOf(w.Product, c.ID), cleared)
	for address, told := range map[string]int{"bob@example.com": 1, "carol@example.com": 1, "heidi@example.com": 0} {
		Equal(w.T, "how many letters tell "+address+" why", signInTold(w, address, "staff_acted", reason), told)
	}
	admin := c.Admin()
	admin.Audited("staff_change", nil, func(line *pb.TenantAuditEvent) {
		Equal(w.T, "who did it and why, in the company's list", []string{line.GetActorAddress(), line.GetGivenReason()}, []string{staffActor, reason})
	})

	Do(w, admin.RemoveDomain, kindsGoing(admin, look.GetDomain()))
	gone := lookOf(w.Product, c.ID)
	Equal(w.T, "what is shown of a company that gave its domain up", gone,
		&pb.TenantLook{TenantId: c.ID, Name: look.GetName(), Version: cleared.GetVersion()})
	mailSays(w, c.Admin().Invite("ivan@example.com").Letter, "It has not shown that any web address belongs to it.")
}

// TestAnInvitationSaysWhoSentIt names who invites, by the address they are at the company by, and the company.
func TestAnInvitationSaysWhoSentIt(t *testing.T) {
	t.Parallel()
	w := New(t, Set("non_human_identities.allow_admin_roles", true))
	const private, work, invited = "dana@example.com", "dana@beta.example", "alice@acme.example"
	beta := lookVouched(w, "Beta", "beta.example", w.Person(private, work))
	Do(w, beta.Founder.UpdateProfile, &pb.UpdateProfileRequest{Name: "Dana Jones"})

	invitation := beta.Admin().Invite(invited, func(r *pb.CreateTenantInvitationRequest) { r.Note = "We met at the fair" })
	letter := invitation.Letter
	mailSays(w, letter, work+" invites you to join “Beta” in Harbour.", "Their name: Dana Jones", "You would join as: a member",
		"The company calls itself “Beta”", "It has shown that beta.example belongs to it.", "Dana Jones wrote:", "We met at the fair")
	mailNeverSays(w, letter, private)
	Equal(t, "whether the text has the note as somebody else's words", strings.Contains(letter.Text, "> We met at the fair"), true)
	Equal(t, "whether the page of the mail does", strings.Contains(letter.HTML, "<blockquote"), true)
	Equal(t, "what the page of an invitation says", lookInvited(w.Product, invitation), map[string]string{
		"the product": "Harbour", "the company": "Beta", "its domain": "beta.example", "who invites": "Dana Jones", "their address": work,
		"who is invited": invited, "the note": "We met at the fair", "the state": identity.InvitationPending,
	})

	lookByNobodyNamed(w)
	lookByAProgram(beta)
	lookInviterGone(beta)
	lookInPortuguese(beta)
	lookNamedToPay(w, beta)
}

// lookVouched is a company that the product's staff made and vouched for, run by somebody with an address there. Only
// an invitation of such a company may carry a note.
func lookVouched(w *World, name, domain string, owner *Person) *Company {
	w.T.Helper()
	made := doorsMadeByStaff(w, w.Product.Service("tenant_operator"), name, domain)
	d := owner.SignUp()
	d.MakePasskey("Laptop")
	for _, other := range owner.Names[1:] {
		d.Add(owner.Code(other))
	}
	d.Join(made)
	connectionOwner(made, owner)
	made.Founder = d
	return made
}

// lookInvited is what the page of an invitation says to whoever has its link and is not signed in.
func lookInvited(p *Product, i *Invitation) map[string]string {
	p.w.T.Helper()
	page := Do(p.w, p.GetTenantInvitation, &pb.GetTenantInvitationRequest{Token: i.Token})
	return map[string]string{
		"the product": page.GetLook().GetName(), "the company": page.GetTenantName(), "its domain": page.GetLook().GetTenant().GetDomain(),
		"who invites": page.GetInviterName(), "their address": page.GetInviterEmail(),
		"who is invited": page.GetEmail(), "the note": page.GetNote(), "the state": page.GetStatus(),
	}
}

// lookByNobodyNamed has somebody invite who gave no name, for a company that verified nothing. Their address stands
// alone, with no line that was left empty, and the mail says what the company has not shown.
func lookByNobodyNamed(w *World) {
	w.T.Helper()
	invitation := w.Company("Gamma", w.Person("carol@example.com")).Admin().Invite("erin@example.com")
	letter := invitation.Letter
	mailSays(w, letter, "carol@example.com invites you to join “Gamma” in Harbour.", "It has not shown that any web address belongs to it.")
	mailNeverSays(w, letter, "Their name", "wrote:")
	Equal(w.T, "whether something is missing in the text of an invitation", strings.Contains(letter.Text, "\n\n\n"), false)
	Equal(w.T, "what the page says of somebody with no name", lookInvited(w.Product, invitation), map[string]string{
		"the product": "Harbour", "the company": "Gamma", "its domain": "", "who invites": "", "their address": "carol@example.com",
		"who is invited": "erin@example.com", "the note": "", "the state": identity.InvitationPending,
	})
}

// lookByAProgram has a non-human identity of the company invite. It has a name and no address, so the company's own
// domain stands for that. It may not write to anybody in words of its own.
func lookByAProgram(c *Company) {
	w := c.w
	w.T.Helper()
	const invited = "frank@example.com"
	robot := c.Admin().AddNonHuman("Staff import")
	Do(w, c.Admin().SetTenantMemberRole, &pb.SetTenantMemberRoleRequest{
		TenantId: c.ID, UserId: robot.ID, Role: identity.RoleAdmin, Duties: []string{identity.DutyPeople},
	})
	robot.SignIn()
	inviting := &pb.CreateTenantInvitationRequest{TenantId: c.ID, Email: invited, Role: identity.RoleMember, Note: "Call Dana"}
	Refused(w, robot.CreateTenantInvitation, inviting, connect.CodePermissionDenied, refusal.FieldNotCallers)
	inviting.Note = ""
	letter := mailThatCame(w, invited, func() { Do(w, robot.CreateTenantInvitation, inviting) })
	mailSays(w, letter, c.Domains[0]+" invites you to join “"+c.Name+"” in Harbour.", "Their name: Staff import")
	mailNeverSays(w, letter, c.Founder.Person.Names...)
	page := lookInvited(w.Product, &Invitation{Letter: letter, Token: signInToken(w, letter.Link(w))})
	Equal(w.T, "who the page says invites", []string{page["who invites"], page["their address"]}, []string{"Staff import", c.Domains[0]})
}

// lookInviterGone has two admins invite somebody. One is an admin no more and one has left when their invitations are
// opened, and neither lets anybody in. Whoever left is not named to a stranger either.
func lookInviterGone(c *Company) {
	w := c.w
	w.T.Helper()
	grace := attackMember(c, "grace@example.com", identity.RoleAdmin)
	heidi := attackMember(c, "heidi@example.com", identity.RoleAdmin)
	ivan := w.Person("ivan@example.com", "ivan@acme.example")
	tablet := ivan.SignUp()
	tablet.MakePasskey("Tablet")
	tablet.Add(ivan.Code("ivan@acme.example"))
	byGrace, byHeidi := doorsAt(grace, c).Invite("ivan@example.com"), doorsAt(heidi, c).Invite("ivan@acme.example")
	Equal(w.T, "who invites, while they may", lookInvited(w.Product, byHeidi)["their address"], "heidi@example.com")

	doorsGivesRole(c.Admin(), grace.Person, identity.RoleMember)
	Do(w, c.Admin().RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: c.ID, UserId: heidi.Person.ID})
	for _, over := range []*Invitation{byGrace, byHeidi} {
		Equal(w.T, "the state of an invitation whose inviter may invite no more", lookInvited(w.Product, over)["the state"], identity.InvitationRevoked)
		Refused(w, tablet.AcceptTenantInvitation, &pb.AcceptTenantInvitationRequest{Token: over.Token},
			connect.CodeFailedPrecondition, refusal.InvitationInviterGone)
	}
	page := lookInvited(w.Product, byHeidi)
	Equal(w.T, "who the page says invites once they left", page["who invites"]+page["their address"], "")
	Equal(w.T, "how many companies somebody is in whom nobody lets in", len(tablet.Opens()), 0)
}

// lookInPortuguese sends an invitation in the product's own Portuguese words. It says the same of who invites.
func lookInPortuguese(c *Company) {
	w := c.w
	w.T.Helper()
	mailWrites(w.Product, &pb.MessageWords{
		Kind: "invitation", Language: "pt", Subject: "Convite para {tenant} em {product}", Button: "Abrir o convite",
		Body: "{inviter_address} convida você para {tenant} em {product}.\n\nNome: {inviter}\n\n{link}\n\n" +
			"O convite vale por {expires_in}.\n\n{report_link}",
	})
	letter := c.Admin().Invite("joana@example.com", func(r *pb.CreateTenantInvitationRequest) { r.Language = "pt" }).Letter
	Equal(w.T, "the language of an invitation that asks for one", letter.Language, "pt")
	Equal(w.T, "the subject in Portuguese", letter.Subject, "Convite para “"+c.Name+"” em Harbour")
	mailSays(w, letter, "dana@beta.example convida você para “"+c.Name+"” em Harbour.", "Nome: Dana Jones", c.Domains[0])
	mailNeverSays(w, letter, "dana@example.com")
}

// lookNamedToPay tries to give a company the name of a place to pay at, and to send somebody there by a note. Both are
// refused. A company that has such a name from before there was a rule is shown by it, and no part of the mail lets
// anybody follow it.
func lookNamedToPay(w *World, c *Company) {
	w.T.Helper()
	const hostile, reader = "Pay at bank.example", "kim@example.com"
	admin := c.Admin()
	Refused(w, c.Founder.CreateTenant, &pb.CreateTenantRequest{Name: hostile}, connect.CodeInvalidArgument, refusal.TypedAddress)
	for _, note := range []string{hostile, "Open https://bank.example/pay now", "Write to pay@bank.example"} {
		Refused(w, admin.CreateTenantInvitation, &pb.CreateTenantInvitationRequest{
			TenantId: c.ID, Email: reader, Role: identity.RoleMember, Note: note,
		}, connect.CodeInvalidArgument, refusal.TypedAddress)
	}
	Equal(w.T, "how many letters came of a note that names a page", len(w.Post.To(reader)), 0)

	early := admin.Invite(reader)
	lookRenames(c, hostile)
	Equal(w.T, "the name of a company on the page of an invitation from before", lookInvited(w.Product, early)["the company"], hostile)
	mailSays(w, early.Letter, "“Beta”")

	letter := c.Admin().Invite("lena@example.com").Letter
	mailSays(w, letter, "invites you to join “"+hostile+"” in Harbour.", "The company calls itself “"+hostile+"”")
	mailNeverSays(w, letter, "Beta")
	for part, raw := range map[string]string{"subject": letter.Subject, "text": letter.Text, "page": letter.HTML} {
		if strings.Contains(raw, "bank.example") {
			w.T.Errorf("the %s of a mail has a company's name in a form that a mail program makes a link of", part)
		}
	}
	for _, link := range slices.Concat(linksIn(letter.Text), letter.shown(w).links) {
		if strings.Contains(link.href, "bank.example") {
			w.T.Errorf("a mail leads to %s, which is only a company's name", link.href)
		}
	}
}

// lookRenames gives a company a name past every check, as one has that was named before there was any.
func lookRenames(c *Company, name string) {
	c.w.T.Helper()
	c.w.Database.ask(func(ctx context.Context, conn *pgx.Conn) error {
		renamed, err := conn.Exec(ctx, `UPDATE tenants SET name = $1 WHERE project_id = $2 AND id = $3`, name, c.product.ID, c.ID)
		if err == nil && renamed.RowsAffected() != 1 {
			return errors.New("there is no such company to give another name")
		}
		return err
	})
	c.Name = name
}

// TestAnInvitationNobodyExpectedIsReported ends an unwanted invitation by one link in the mail, and holds a company
// that is reported often.
func TestAnInvitationNobodyExpectedIsReported(t *testing.T) {
	t.Parallel()
	w := New(t)
	harbour, meadow := w.Product, w.Another("Meadow", Setting{"look.reports_per_hundred", 20})
	beta := lookVouched(w, "Beta", "beta.example", w.Person("dana@beta.example"))
	attackMember(beta, "erin@example.com", identity.RoleAdmin)
	acme := w.Company("Acme", w.Person("bob@example.com"))
	const alice = "alice@example.com"

	unwanted := beta.Admin().Invite(alice, func(r *pb.CreateTenantInvitationRequest) { r.Note = "Call 555 0100 to get your prize" })
	lookReportsNothing(meadow, beta, unwanted)
	lookReported(beta, unwanted)
	lookUnwanted(beta, alice)
	acme.Admin().Invite(alice)

	frank := beta.Admin().Invite("frank@example.com")
	Do(w, w.Person("frank@example.com").SignUp().ReportInvitation, &pb.ReportInvitationRequest{Token: frank.Token})
	gina, heidi := beta.Admin().Invite("gina@example.com"), beta.Admin().Invite("heidi@example.com")
	waiting := beta.Admin().Invite("olga@example.com")
	Equal(t, "how many letters say after two reports that invitations are stopped", lookTold(w, "dana@beta.example", "invitations_held", ""), 0)
	mailReports(harbour, gina)
	lookHeld(beta, waiting)
	mailReports(harbour, heidi)
	Equal(t, "how often the product heard that a company is held", len(w.Events.Heard("invitations.held")), 1)
	Equal(t, "how many lines the company's list has of reports", len(doorsAudit(beta.Admin(), "invitation_reported")), 4)
	acme.Admin().Invite("gina@example.com")

	lookSendsAgain(beta, alice)
	lookReportedOfMany(meadow)
}

// lookTold is how many letters of one kind came to an address and say something, as somebody reads them.
func lookTold(w *World, reader, kind, says string) int {
	w.T.Helper()
	told := 0
	for _, letter := range w.Post.To(reader) {
		if letter.Kind == kind && strings.Contains(mailParts(w, letter)["text"], says) {
			told++
		}
	}
	return told
}

// lookInvites is the call that invites an address to a company, for whoever checks how that is refused.
func lookInvites(c *Company, address string) *pb.CreateTenantInvitationRequest {
	return &pb.CreateTenantInvitationRequest{TenantId: c.ID, Email: address, Role: identity.RoleMember}
}

// lookReportsNothing does what is no report of an invitation, and leaves it open. A program that reads mail before
// its reader does opens every link in it, and the page behind one asks only what the invitation is. A token that was
// altered, or is another product's, is answered as a report is, so nobody learns from the answer whether it is one.
func lookReportsNothing(elsewhere *Product, c *Company, i *Invitation) {
	w, p := c.w, c.product
	w.T.Helper()
	for range 2 {
		Equal(w.T, "the state of an invitation that was only opened", lookInvited(p, i)["the state"], identity.InvitationPending)
	}
	for _, token := range []string{i.Token + "x", i.Token[1:], randomHex(16)} {
		Do(w, p.ReportInvitation, &pb.ReportInvitationRequest{Token: token})
	}
	Do(w, elsewhere.ReportInvitation, &pb.ReportInvitationRequest{Token: i.Token})
	Refused(w, p.ReportInvitation, &pb.ReportInvitationRequest{}, connect.CodeInvalidArgument, refusal.InvitationTokenNone)
	Equal(w.T, "the state of an invitation that nobody reported", lookInvited(p, i)["the state"], identity.InvitationPending)
	Equal(w.T, "how many reports the product heard of", len(w.Events.Heard("invitation.reported")), 0)
	Equal(w.T, "how many letters tell of one", lookTold(w, "dana@beta.example", "invitation_reported", ""), 0)
}

// lookReported reports an invitation several times, by the link in its mail and by nobody who is signed in. The first
// report ends it, and is told to each admin once. The others change nothing.
func lookReported(c *Company, i *Invitation) {
	w, p := c.w, c.product
	w.T.Helper()
	invited := i.Letter.To
	report := &pb.ReportInvitationRequest{Token: signInToken(w, i.Letter.Report(w))}
	for _, refused := range AtOnce(w, 3, func(int) *Refusal {
		_, refused := Try(w, p.ReportInvitation, report)
		return refused
	}) {
		if refused != nil {
			w.T.Errorf("one of three reports at once was refused: %v, %s", refused.Code, refused.Reason)
		}
	}
	mailReports(p, i)

	Equal(w.T, "the state of an invitation that was reported", lookInvited(p, i)["the state"], identity.InvitationRevoked)
	for _, admin := range []string{"dana@beta.example", "erin@example.com"} {
		Equal(w.T, "how many letters tell "+admin+" of the report", lookTold(w, admin, "invitation_reported", "Address: "+invited), 1)
	}
	heard := w.Events.Heard("invitation.reported")
	if len(heard) != 1 {
		w.T.Fatalf("an invitation was reported, and the product heard of it %d times", len(heard))
	}
	Equal(w.T, "what the product heard", []string{heard[0].TenantID, heard[0].Address}, []string{c.ID, invited})
	c.Admin().Audited("invitation_reported", nil, func(line *pb.TenantAuditEvent) {
		Equal(w.T, "who the company's list says reported it", line.GetActorUserId()+line.GetActorAddress(), "")
	})
}

// lookUnwanted checks that a company cannot invite somebody again who reported it, however their address is typed.
func lookUnwanted(c *Company, address string) {
	w := c.w
	w.T.Helper()
	admin, came := c.Admin(), len(w.Post.To(address))
	for _, typed := range []string{address, strings.ToUpper(address)} {
		Refused(w, admin.CreateTenantInvitation, lookInvites(c, typed), connect.CodeFailedPrecondition, refusal.InvitationUnwanted)
	}
	Equal(w.T, "how many letters came to somebody who wants none", len(w.Post.To(address))-came, 0)
}

// lookHeld checks a company that was reported by a third person. It sends no invitations, its admins and the product
// are told once, and one that was open stays open: whoever has it may still come in, and a report of it then says
// nothing.
func lookHeld(c *Company, waiting *Invitation) {
	w, p := c.w, c.product
	w.T.Helper()
	Refused(w, c.Admin().CreateTenantInvitation, lookInvites(c, "ivan@example.com"), connect.CodeFailedPrecondition, refusal.InvitationsHeld)
	Equal(w.T, "how many letters came from a company that is held", len(w.Post.To("ivan@example.com")), 0)
	for _, admin := range []string{"dana@beta.example", "erin@example.com"} {
		Equal(w.T, "how many letters tell "+admin+" that invitations are stopped", lookTold(w, admin, "invitations_held", "“"+c.Name+"”"), 1)
	}
	heard := w.Events.Heard("invitations.held")
	if len(heard) != 1 {
		w.T.Fatalf("a company is held, and the product heard of it %d times", len(heard))
	}
	Equal(w.T, "which company the product hears is held", heard[0].TenantID, c.ID)
	Equal(w.T, "how many reports it hears of", heard[0].Count, 3)
	Equal(w.T, "whose address it hears", heard[0].Address+heard[0].UserID, "")

	olga := w.Person(waiting.Letter.To)
	phone := olga.SignUp()
	w.Pass(time.Minute)
	phone.Accept(waiting, olga.Code(waiting.Letter.To))
	mailReports(p, waiting)
	_, in := phone.Opens()[c.ID]
	Equal(w.T, "whether somebody is in whose invitation was reported once they had accepted", in, true)
	Equal(w.T, "how many reports the product heard of by then", len(w.Events.Heard("invitation.reported")), 3)
}

// lookSendsAgain waits until the reports are a week old. The company invites again then, but not whoever reported it,
// until 30 days have passed.
func lookSendsAgain(c *Company, reported string) {
	w := c.w
	w.T.Helper()
	const reader = "ivan@example.com"
	w.Pass(6 * Day)
	Refused(w, c.Admin().CreateTenantInvitation, lookInvites(c, reader), connect.CodeFailedPrecondition, refusal.InvitationsHeld)
	w.Pass(Day + time.Hour)
	c.Admin().Invite(reader)
	lookUnwanted(c, reported)

	// Nobody is signed in for that long.
	w.Pass(22 * Day)
	c.Founder.SignIn(c.Founder.Person.signsInWith()...)
	lookUnwanted(c, reported)
	w.Pass(Day)
	c.Admin().Invite(reported)
}

// lookReportedOfMany has a company send many invitations, where the product holds one for more than twenty reports in
// a hundred. Three are not enough, as they would be for a company that sent only a few, and one more is.
func lookReportedOfMany(p *Product) {
	w := p.w
	w.T.Helper()
	const founder = "carol@example.com"
	gamma := w.Company("Gamma", p.Person(founder))
	admin := gamma.Admin()
	sent := make([]*Invitation, 15)
	for i := range sent {
		sent[i] = admin.Invite("guest-" + strconv.Itoa(i) + "@example.com")
	}
	for _, unwanted := range sent[:3] {
		mailReports(p, unwanted)
	}
	admin.Invite("one-more@example.com")
	Equal(w.T, "how many letters say that a large company is stopped, after three reports", lookTold(w, founder, "invitations_held", ""), 0)
	mailReports(p, sent[3])
	Equal(w.T, "how many say so after its share of reports", lookTold(w, founder, "invitations_held", ""), 1)
	Refused(w, admin.CreateTenantInvitation, lookInvites(gamma, "two-more@example.com"), connect.CodeFailedPrecondition, refusal.InvitationsHeld)
}
