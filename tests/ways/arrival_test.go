//go:build e2e

package ways

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// Addresses on Acme's domain that people use before Acme has it.
const (
	arrivalAlices = "alice@acme.example"
	arrivalEves   = "eve@acme.example"
)

// The words of the contract for a domain that is not verified: nobody looked yet, its record was not there, or the
// product's staff have to look at it.
const (
	arrivalPending = "pending"
	arrivalFailed  = "failed"
	arrivalWaiting = "waiting"
)

// arrivalLetter is the letter of a kind that came to an address. There must be one, and no second.
func arrivalLetter(w *World, address, kind string) Letter {
	w.T.Helper()
	var found []Letter
	for _, letter := range w.Post.To(address) {
		if letter.Kind == kind {
			found = append(found, letter)
		}
	}
	if len(found) != 1 {
		w.T.Fatalf("%s must have one letter %q, and has %d", address, kind, len(found))
	}
	return found[0]
}

// arrivalSays checks that a letter has these words.
func arrivalSays(w *World, letter Letter, words ...string) {
	w.T.Helper()
	for _, word := range words {
		if !strings.Contains(letter.Text, word) {
			w.T.Errorf("the letter %q must say %q", letter.Kind, word)
		}
	}
}

// arrivalAsks adds a domain to a company, and is answered with the record that has to be published for it.
func arrivalAsks(office *Visit, domain string) *pb.CreateDomainResponse {
	office.w.T.Helper()
	return Do(office.w, office.CreateDomain, arrivalAsking(office.Company, domain))
}

func arrivalAsking(c *Company, domain string) *pb.CreateDomainRequest {
	return &pb.CreateDomainRequest{TenantId: c.ID, Domain: domain, VerificationMethod: byRecord}
}

// arrivalLooks is the call that has the service look for the record of a domain.
func arrivalLooks(c *Company, domain *pb.Domain) *pb.VerifyDomainRequest {
	return &pb.VerifyDomainRequest{TenantId: c.ID, DomainId: domain.GetId()}
}

// arrivalSignsIn signs in with an address that was proved before its company came. It may have changed hands since, so
// it does not say alone whose account this is: a way of the account's own is asked for beside it.
func arrivalSignsIn(d *Device, address, own Key) *pb.SignedIn {
	w := d.w
	w.T.Helper()
	first := d.Begin(address, pb.ProofUse_PROOF_USE_SIGN_IN).Finish()
	Equal(w.T, "whether an address is held from before its company", first.GetUnheld().GetHeldFromBefore(), true)
	Asks(w.T, first.GetUnheld().GetOwnSteps(), own.Way())
	in := d.Begin(own, pb.ProofUse_PROOF_USE_SIGN_IN, func(r *pb.StartProofRequest) {
		r.AfterProofId = first.GetProofId()
	}).Finish().GetSignedIn()
	if in == nil {
		w.T.Fatal("an address from before its company and a way of the account's own did not sign in")
	}
	now := w.Clock.Now()
	d.keep(in, lead{proved: map[pb.Way]time.Time{address.Way(): now, own.Way(): now}}, []Key{own})
	return in
}

// arrivalNotOffered checks that somebody may not join a company by their address, and is not told of it either.
func arrivalNotOffered(d *Device, c *Company) {
	w := d.w
	w.T.Helper()
	offered := Do(w, d.ListJoinableTenants, &pb.ListJoinableTenantsRequest{}).GetTenants()
	Equal(w.T, "how many companies an address may join", len(offered), 0)
	Refused(w, d.JoinTenantByDomain, &pb.JoinTenantByDomainRequest{TenantId: c.ID},
		connect.CodePermissionDenied, refusal.DomainJoinNotOffered)
}

// arrival is a product before Acme has its domain. Alice signs in with an address of their own, and is Beta's guest by
// one on that domain. Eve has one there and nothing else. Hugo has one on a domain below it.
type arrival struct {
	w                *World
	acme, beta       *Company
	alice, eve, hugo *Person
	// laptop is Alice's, tablet is Eve's and phone is Hugo's.
	laptop, tablet, phone *Device
	// since is when each address on the domain was proved.
	since map[string]time.Time
}

func newArrival(t *testing.T) *arrival {
	t.Helper()
	w := New(t, Host(func(c *identityserver.Config) { c.PublicEmailDomains = "example.com" }))
	a := &arrival{
		w: w, alice: w.Person("alice@example.com", arrivalAlices), eve: w.Person(arrivalEves, "eve@example.com"),
		hugo: w.Person("hugo@shop.acme.example"), since: map[string]time.Time{},
	}
	a.tablet = a.eve.SignUp()
	a.since[arrivalEves] = w.Clock.Now()
	w.Pass(Day)

	a.laptop, a.phone = a.alice.SignUp(), a.hugo.SignUp()
	a.beta = w.Company("Beta", w.Person("dana@beta.example"), "beta.example")
	a.laptop.Accept(a.beta.Admin().Invite(arrivalAlices, guestPlace), a.alice.Code(arrivalAlices))
	a.since[arrivalAlices] = w.Clock.Now()

	a.acme = w.Company("Acme", w.Person("bob@example.net", "bob@acme.example"))
	w.Pass(Day)
	return a
}

// TestACompanyVerifiesADomainPeopleAlreadyUse has a company arrive after people used addresses on its domain for some
// time.
func TestACompanyVerifiesADomainPeopleAlreadyUse(t *testing.T) {
	t.Parallel()
	a := newArrival(t)
	a.refusesPublicHosts()
	a.verifies()
	a.seesItsOwn()
	a.tells()
	a.changesNothingElse()
	a.invites()
	a.lets()
	a.opensItsOwn()
	a.keepsTheDomain()
}

// refusesPublicHosts has Acme ask for the domain of a public mail host, which is nobody's to have.
func (a *arrival) refusesPublicHosts() {
	a.w.T.Helper()
	Refused(a.w, a.acme.Admin().CreateDomain, arrivalAsking(a.acme, "example.com"),
		connect.CodeInvalidArgument, refusal.DomainPublicMail)
}

// verifies takes Acme's domain through all that its record can be: nobody answers for it, there is none, there is one
// of another company's, and there is Acme's own.
func (a *arrival) verifies() {
	w, office := a.w, a.acme.Admin()
	w.T.Helper()
	asked := arrivalAsks(office, "Acme.Example")
	Equal(w.T, "a domain that was typed with capitals", asked.GetDomain().GetDomain(), "acme.example")
	Equal(w.T, "how a new domain stands", asked.GetDomain().GetStatus(), arrivalPending)
	looks := arrivalLooks(a.acme, asked.GetDomain())
	refuses := func(stands string) {
		w.T.Helper()
		Refused(w, office.VerifyDomain, looks, connect.CodePermissionDenied, refusal.DomainRecordNotPublished)
		Equal(w.T, "how the domain stands after that", kindsDomain(office, "acme.example").GetStatus(), stands)
	}

	w.DNS.Down(true)
	refuses(arrivalPending)
	w.DNS.Down(false)
	refuses(arrivalFailed)
	betas := arrivalAsks(a.beta.Admin(), "acme.example")
	w.DNS.Publish(betas.GetDnsTxtName(), betas.GetDnsTxtValue())
	refuses(arrivalFailed)

	w.DNS.Publish(asked.GetDnsTxtName(), betas.GetDnsTxtValue(), asked.GetDnsTxtValue())
	verified := Do(w, office.VerifyDomain, looks).GetDomain()
	Equal(w.T, "how the domain stands with its record", verified.GetStatus(), domainVerified)
	Equal(w.T, "a domain that is verified twice", Do(w, office.VerifyDomain, looks).GetDomain(), verified)
	Equal(w.T, "how often the product heard that it was verified", kindsHeard(w, "domain.verified", "acme.example"), 1)
	a.acme.Domains = append(a.acme.Domains, "acme.example")
	Do(w, office.SetDomainJoin, &pb.SetDomainJoinRequest{TenantId: a.acme.ID, DomainId: verified.GetId(), AllowJoin: true})
	w.Pass(time.Second)
}

// seesItsOwn checks that Acme sees the addresses on its domain and since when each is in use, and nothing else of
// whoever has them: no other address, and no company that knows them by it.
func (a *arrival) seesItsOwn() {
	w, office := a.w, a.acme.Admin()
	w.T.Helper()
	Equal(w.T, "how many addresses Acme sees", len(office.addresses()), len(a.since))
	for address, since := range a.since {
		seen := office.Sees(address)
		Equal(w.T, "whether "+address+" is from before Acme", seen.GetFromBefore(), true)
		Equal(w.T, "since when "+address+" is in use", seen.GetSince().AsTime(), since)
		Equal(w.T, "whether "+address+" is a member's", seen.GetIsMember(), false)
		Equal(w.T, "whose account Acme says it is", seen.GetUserId(), "")
		Equal(w.T, "what kind of account Acme says it is", seen.GetAccountKind(), pb.AccountKind_ACCOUNT_KIND_PERSONAL)
	}
	guestShownOnly(office, "alice@example.com", "hugo@", "Beta", a.beta.ID, a.alice.ID, a.eve.ID, a.hugo.ID)
}

// tells checks the mail to each address on the domain: one, which says whose the address is now and what that means.
func (a *arrival) tells() {
	w := a.w
	w.T.Helper()
	for address := range a.since {
		letter := arrivalLetter(w, address, "domain_claimed")
		Equal(w.T, "its subject", letter.Subject, "Your email address in "+w.Product.Name+" belongs to “Acme”")
		arrivalSays(w, letter, "You can go on signing in to "+w.Product.Name+" as before", "can take the address back")
	}
	for _, other := range []string{"alice@example.com", "hugo@shop.acme.example"} {
		Equal(w.T, "how many letters tell "+other+" of it", attackedCount(w, other, "domain_claimed"), 0)
	}
}

// changesNothingElse checks that Alice goes on as before: signed in where they were, in their own space, and at Beta,
// which knows them by that address. Nobody made them a member of Acme.
func (a *arrival) changesNothingElse() {
	w := a.w
	w.T.Helper()
	a.laptop.Works()
	a.laptop.Enter(a.beta)

	phone := a.alice.Device("Phone")
	in := arrivalSignsIn(phone, a.alice.Code(arrivalAlices), a.alice.Code("alice@example.com"))
	Equal(w.T, "what the address opens, with one of Alice's own", in.GetOpens(), pb.SessionOpens_SESSION_OPENS_ACCOUNT)
	Equal(w.T, "which company holds the account", in.GetHeldByTenantId(), "")
	phone.Enter(a.beta)
	phone.CannotEnter(a.acme, refusal.TenantNotMember)
	Equal(w.T, "whether Acme has Alice among its people", a.acme.Admin().Place(a.alice) != nil, false)
}

// invites has Alice join Acme by an invitation. The address counts once it is proved again.
func (a *arrival) invites() {
	w := a.w
	w.T.Helper()
	w.Pass(codeEvery)
	a.laptop.Recently()
	doorsJoins(a.acme.Admin(), a.laptop, arrivalAlices)
	a.laptop.Enter(a.acme)
	Equal(w.T, "whether Alice's address is still from before Acme", a.laptop.Has(arrivalAlices).GetFromBefore(), false)
	Equal(w.T, "whether Acme sees Alice's address as a member's", a.acme.Admin().Sees(arrivalAlices).GetIsMember(), true)
}

// lets has Eve join by the domain, which asks for the address to be proved since Acme came. A domain below Acme's is
// not Acme's: Hugo is not offered anything.
func (a *arrival) lets() {
	a.w.T.Helper()
	a.tablet.Renew()
	arrivalNotOffered(a.tablet, a.acme)
	a.tablet.Prove(a.eve.Code(arrivalEves))
	a.tablet.Join(a.acme)
	a.tablet.Enter(a.acme)

	a.phone.Renew()
	arrivalNotOffered(a.phone, a.acme)
}

// opensItsOwn follows a code to Eve's address at Acme. While it is all that Eve has, it opens the account. Once the
// account has an address of its own, and Acme let it go, the code opens Acme and nothing of Eve's.
func (a *arrival) opensItsOwn() {
	w := a.w
	w.T.Helper()
	w.Pass(codeEvery)
	phone := a.eve.Device("Phone")
	in := phone.SignIn(a.eve.Code(arrivalEves))
	Equal(w.T, "what the only address of an account opens", in.GetOpens(), pb.SessionOpens_SESSION_OPENS_ACCOUNT)
	Equal(w.T, "which company holds Eve's account", in.GetHeldByTenantId(), a.acme.ID)

	own := phone.Add(a.eve.Code("eve@example.com"))
	w.Pass(codeEvery)
	attackedAsksRelease(phone, a.eve.Code("eve@example.com"), own.GetId())
	Do(w, a.acme.Admin().ReleaseAccount, &pb.ReleaseAccountRequest{
		TenantId: a.acme.ID, UserId: a.eve.ID, IdentifierId: own.GetId(),
	})
	phone.Over("account_released")

	w.Pass(codeEvery)
	in = phone.SignIn(a.eve.Code(arrivalEves))
	Equal(w.T, "what the address at Acme opens now", in.GetOpens(), pb.SessionOpens_SESSION_OPENS_TENANTS)
	attackedNeedsMore(w, phone.Enter(a.acme).ListIdentifiers, &pb.ListIdentifiersRequest{})
	in = a.tablet.SignIn(a.eve.Code("eve@example.com"))
	Equal(w.T, "what Eve's own address opens", in.GetOpens(), pb.SessionOpens_SESSION_OPENS_ACCOUNT)
	Equal(w.T, "which company holds the account now", in.GetHeldByTenantId(), "")
}

// keepsTheDomain checks what a domain is. Another company does not get it, though it has its record there too, and is
// not told who has it. One below it is another domain, with a record of its own.
func (a *arrival) keepsTheDomain() {
	w, dana := a.w, a.beta.Admin()
	w.T.Helper()
	theirs := kindsDomain(dana, "acme.example")
	Refused(w, dana.CreateDomain, arrivalAsking(a.beta, "acme.example"), connect.CodeAlreadyExists, refusal.DomainElsewhere)
	refused := Refused(w, dana.VerifyDomain, arrivalLooks(a.beta, theirs), connect.CodeAlreadyExists, refusal.DomainElsewhere)
	attackedLearns(w, "the refusal of a domain that another company has", refused.Says+inWords(refused.Detail),
		"Acme", a.acme.ID, "bob@")

	office := a.acme.Admin()
	Refused(w, office.CreateDomain, arrivalAsking(a.acme, "ACME.example"), connect.CodeAlreadyExists, refusal.DomainAlreadyAdded)
	below := arrivalAsks(office, "shop.acme.example").GetDomain()
	Refused(w, office.VerifyDomain, arrivalLooks(a.acme, below), connect.CodePermissionDenied, refusal.DomainRecordNotPublished)
	typed := arrivalAsks(office, "Bücher.example").GetDomain()
	Equal(w.T, "a domain that was typed in another script", typed.GetDomain(), "xn--bcher-kva.example")
}

// arrivalSams is an address on Acme's domain that went from one Sam to another before Acme had the domain.
const arrivalSams = "sam@acme.example"

// arrivalTakes has a company take what its own sign-in and Google say of its addresses, beside a code.
func arrivalTakes(r *pb.TenantRule) {
	r.AddressWays = []pb.Way{pb.Way_WAY_EMAIL_CODE, pb.Way_WAY_PROVIDER, pb.Way_WAY_COMPANY}
	r.AddressProviders = []string{"google"}
}

// arrivalLeft is an address that Acme finds in use. The first Sam signed up with it two years ago and left since. The
// next one reads its mail now, and has no account yet.
type arrivalLeft struct {
	w *World
	// The first Sam is Beta's guest by the address. Gamma invited it a while ago.
	acme, beta, gamma *Company
	invited           *Invitation
	first, next       *Person
	// laptop is signed in with the first Sam's passkey, and tablet with their account at Google, which has the address.
	laptop, tablet *Device
	passkey        *Passkey
	google         *Account
	// own is Acme's own sign-in.
	own *CompanySignIn
	// mail asks for the password the first Sam's mail app has.
	mail     attackSignMail
	password string
	// since is when the address was proved last.
	since time.Time
	// taking is how Acme takes the address back, and took what it was answered.
	taking *pb.TakeBackAddressRequest
	took   *pb.TakeBackAddressResponse
}

func newArrivalLeft(t *testing.T) *arrivalLeft {
	t.Helper()
	w := New(t, Set("ways.app_passwords", true))
	a := &arrivalLeft{w: w, first: w.Person(arrivalSams, "sam@example.com"), next: w.Person(arrivalSams)}
	a.laptop, a.tablet = a.first.SignUp(), a.first.Device("Tablet")
	a.since = w.Clock.Now()
	a.passkey = a.laptop.MakePasskey("Laptop")
	a.google = w.Provider("google").Account(arrivalSams)
	a.laptop.Add(a.google)
	a.beta = w.Company("Beta", w.Person("dana@beta.example"), "beta.example")
	doorsJoins(a.beta.Admin(), a.laptop, arrivalSams, guestPlace)
	a.mail = attackSignMailService(w.Product, "https://mail.harbour.example")
	a.password = a.mail.makes(a.laptop, arrivalSams).GetPassword()
	a.mail.opens(a.first.ID, arrivalSams, a.password)

	a.first.NoLongerReads(arrivalSams)
	w.Pass(730 * Day)
	a.beta.FounderBack()
	a.gamma = w.Company("Gamma", w.Person("kim@gamma.example"))
	a.invited = a.gamma.Admin().Invite(arrivalSams)
	a.acme = w.Company("Acme", w.Person("bob@example.net", "bob@acme.example"), "acme.example")
	a.acme.Founder.Add(a.acme.Founder.Person.Code("bob@acme.example"))
	w.Pass(codeEvery)
	a.own = a.acme.Admin().OwnSignIn(true)
	a.acme.Admin().SetRule(arrivalTakes)
	w.Pass(codeEvery)
	return a
}

// TestAnAddressWhoseHolderLeftMovesOn takes an address back from somebody who left before the company came, for the
// one who has it now.
func TestAnAddressWhoseHolderLeftMovesOn(t *testing.T) {
	t.Parallel()
	a := newArrivalLeft(t)
	a.opensForTheFirst()
	a.opensNothingForTheNext()
	a.isTakenBack()
	a.leavesTheFirstTheirOwn()
	a.goesToTheNext()
}

// opensForTheFirst signs the first Sam in. Their passkey opens what is their own, and their account at Google no longer
// does, as it goes by an address on Acme's domain. Neither opens Acme, whose door asks for the address, and the code
// goes to somebody else by now.
func (a *arrivalLeft) opensForTheFirst() {
	w := a.w
	w.T.Helper()
	in := a.laptop.SignIn(a.passkey)
	Equal(w.T, "what the first Sam's passkey opens", in.GetOpens(), pb.SessionOpens_SESSION_OPENS_ACCOUNT)
	arrivalNotOffered(a.laptop, a.acme)
	a.laptop.CannotEnter(a.acme, refusal.TenantNotMember)
	in = a.tablet.SignIn(a.google)
	Equal(w.T, "what the first Sam's account at Google opens", in.GetOpens(), pb.SessionOpens_SESSION_OPENS_TENANTS)
	Refused(w, a.tablet.ListJoinableTenants, &pb.ListJoinableTenantsRequest{}, connect.CodeUnauthenticated, refusal.TokenPurpose)
	a.tablet.CannotEnter(a.acme, refusal.TenantNotMember)
	asked := a.laptop.Begin(Typed{Name: arrivalSams}, pb.ProofUse_PROOF_USE_SESSION).Asked
	Refused(w, a.laptop.FinishProof, &pb.FinishProofRequest{
		ProofId: asked.GetProofId(),
		Answer:  &pb.FinishProofRequest_Code{Code: attackedWrongCode(w, arrivalSams)},
	}, connect.CodeUnauthenticated, refusal.CodeWrong)
	w.Pass(codeEvery)
}

// opensNothingForTheNext has the next Sam prove the address in each way that Acme takes. Somebody has it from before:
// they are told so, with what its holder would prove, and it makes no difference that they say they are new.
func (a *arrivalLeft) opensNothingForTheNext() {
	w := a.w
	w.T.Helper()
	theirs := w.Provider("google").Account(arrivalSams)
	theirs.Subject, theirs.Claims = "google-2", map[string]any{"hd": "acme.example"}
	for _, key := range []Key{a.next.Code(arrivalSams), theirs, a.own.Account(arrivalSams)} {
		asked := a.next.Device("Phone").Begin(key, pb.ProofUse_PROOF_USE_SIGN_IN)
		for _, finishing := range [][]Finishing{nil, {MakingAnAccount}} {
			held := asked.Finish(finishing...).GetUnheld()
			Equal(w.T, "whether the next Sam is told that the address is held from before", held.GetHeldFromBefore(), true)
			Asks(w.T, held.GetOwnSteps(), pb.Way_WAY_PASSKEY)
			attackedLearns(w, "the page that says an address is held", inWords(held), a.first.ID, "sam@example.com", "Beta")
		}
	}
}

// isTakenBack has Bob see the address, which was in use two years ago, and take it back while the next Sam is about to
// type a code. What the address alone opened ends with it.
func (a *arrivalLeft) isTakenBack() {
	w, office := a.w, a.acme.Admin()
	w.T.Helper()
	seen := office.Sees(arrivalSams)
	Equal(w.T, "whether Bob sees that the address is from before Acme", seen.GetFromBefore(), true)
	Equal(w.T, "since when Bob sees it in use", seen.GetSince().AsTime(), a.since)
	w.Pass(codeEvery)
	underWay := a.next.Device("Phone").Begin(a.next.Code(arrivalSams), pb.ProofUse_PROOF_USE_SIGN_IN)

	a.taking = &pb.TakeBackAddressRequest{TenantId: a.acme.ID, Address: arrivalSams, ClientRequestId: randomHex(16)}
	a.took = Do(w, office.TakeBackAddress, a.taking)
	Equal(w.T, "what ended with the address", a.took, &pb.TakeBackAddressResponse{
		SessionsEnded: 1, InvitationsRevoked: 1, AppPasswordsEnded: 1,
	})
	a.tablet.Over("way_taken_back")
	a.laptop.Works()
	a.mail.opensNothing("an address that was taken back", arrivalSams, a.password)
	_, refused := underWay.Try()
	if refused == nil || refused.Code != connect.CodeUnauthenticated || refused.Reason != refusal.ProofExpired {
		w.T.Errorf("a code that was sent before the address was taken back must be over, and was answered with %+v", refused)
	}
	Equal(w.T, "how often the product heard of it", kindsHeard(w, "address.taken_back", arrivalSams), 1)
	office.Audited("address_taken_back", a.first, nil)
	Equal(w.T, "how many letters of it went to the address itself", attackedCount(w, arrivalSams, "address_taken_back"), 0)
}

// leavesTheFirstTheirOwn signs the first Sam in after that. The account has all it had but the address, and asks for
// another one. Their place at Beta is paused, as it hung on the address.
func (a *arrivalLeft) leavesTheFirstTheirOwn() {
	w := a.w
	w.T.Helper()
	phone := a.first.Device("Phone")
	in := phone.SignIn(a.passkey)
	Equal(w.T, "what the passkey opens", in.GetOpens(), pb.SessionOpens_SESSION_OPENS_ACCOUNT)
	Equal(w.T, "whether the account asks for an address", in.GetNeedsAddress(), true)
	Equal(w.T, "whether the account still has the address", kindsHolds(phone, arrivalSams), false)
	passkeys := Do(w, phone.ListPasskeys, &pb.ListPasskeysRequest{}).GetCredentials()
	Equal(w.T, "how many passkeys the account has", len(passkeys), 1)

	place := a.beta.Admin().Place(a.first)
	Equal(w.T, "how the place at Beta stands", place.GetStatus(), identity.PlacePaused)
	Equal(w.T, "why it does", place.GetPausedReason(), identity.PausedTakenBack)
	Equal(w.T, "how often the product heard of that", len(guestHeard(w, "member.paused", a.first)), 1)
	phone.CannotEnter(a.beta, refusal.EntryAddressGone)

	phone.Add(a.first.Code("sam@example.com"))
	w.Pass(codeEvery)
	in = a.first.Device("Library").SignIn(a.first.Code("sam@example.com"))
	Equal(w.T, "whether the account asks for an address once it has one", in.GetNeedsAddress(), false)
}

// goesToTheNext has the next Sam make an account and join Acme. Nothing of the first one's is in it, and Acme's request
// sent again takes nothing from it.
func (a *arrivalLeft) goesToTheNext() {
	w := a.w
	w.T.Helper()
	desk := a.next.Device("Desk")
	desk.SignUp(a.next.Code(arrivalSams))
	arrivalHasNothing(desk)
	desk.Join(a.acme)
	desk.Enter(a.acme)
	Refused(w, desk.AcceptTenantInvitation, &pb.AcceptTenantInvitationRequest{Token: a.invited.Token},
		connect.CodeFailedPrecondition, refusal.InvitationNotOpen)

	Equal(w.T, "the answer to a request that is sent again", Do(w, a.acme.Admin().TakeBackAddress, a.taking), a.took)
	desk.Works()
	desk.Enter(a.acme)
	Equal(w.T, "how often the product heard that it was taken back", kindsHeard(w, "address.taken_back", arrivalSams), 1)
}

// arrivalHasNothing checks an account that was just made by an address somebody else had before: the address is all
// that is in it.
func arrivalHasNothing(d *Device) {
	d.w.T.Helper()
	Equal(d.w.T, "how many names a new account has", len(d.identifiers()), 1)
	Equal(d.w.T, "how many companies it opens", len(d.Opens()), 0)
	passkeys := Do(d.w, d.ListPasskeys, &pb.ListPasskeysRequest{}).GetCredentials()
	Equal(d.w.T, "how many passkeys it has", len(passkeys), 0)
}

const (
	// arrivalPosts is the domain of a mail host that many people use, and that is on no list of such hosts.
	arrivalPosts = "post.example"
	// arrivalStaff is how the service says that the product's staff verified a domain.
	arrivalStaff = "staff"
	// arrivalWhy is the reason the staff give.
	arrivalWhy = "The host showed us its papers"
)

// arrivalWide is a domain that twelve people have addresses on, in a product that lets a company verify one with ten.
type arrivalWide struct {
	w       *World
	acme    *Company
	readers []*Device
	// asked is Acme's domain as it was added, with its record.
	asked *pb.CreateDomainResponse
}

// arrivalReaders signs people up with addresses on a domain.
func arrivalReaders(w *World, many int, domain string) []*Device {
	w.T.Helper()
	readers := make([]*Device, many)
	for i := range readers {
		readers[i] = w.Person("reader" + strconv.Itoa(i+1) + "@" + domain).SignUp()
	}
	return readers
}

// TestADomainInWideUseWaitsForStaff does not give a company a domain that many people already use, until the product's
// staff look at it.
func TestADomainInWideUseWaitsForStaff(t *testing.T) {
	t.Parallel()
	limit := Set("ways.domain_addresses_before_staff", 10)
	kindsShow(t,
		kindsPart{"a domain that many people use", func(t *testing.T) {
			w := New(t, append(attackedMayMakeAccounts(), limit,
				Host(func(c *identityserver.Config) { c.PublicEmailDomains = "example.com" }))...)
			a := &arrivalWide{w: w, readers: arrivalReaders(w, 12, arrivalPosts)}
			a.acme = w.Company("Acme", w.Person("bob@example.net"))
			a.asks()
			a.givesNothing()
			a.losesItsRecord()
			a.isLeft()
			a.isVouchedFor()
			a.isAsAnyOther()
		}},
		kindsPart{"one that no more people use than the product lets", func(t *testing.T) {
			w := New(t, limit)
			arrivalReaders(w, 10, "small.example")
			verified := w.Company("Acme", w.Person("bob@example.net")).Admin().Verify("small.example")
			Equal(t, "how a domain with ten addresses was verified", verified.GetVerificationMethod(), byRecord)
		}},
		kindsPart{"a product whose staff vouch for every domain", arrivalOnlyByStaff},
	)
}

// asks has Bob publish the record and ask for the domain. It waits, and Bob learns how many addresses are in use and
// not whose.
func (a *arrivalWide) asks() {
	w := a.w
	w.T.Helper()
	a.asked = arrivalAsks(a.acme.Admin(), arrivalPosts)
	w.DNS.Publish(a.asked.GetDnsTxtName(), a.asked.GetDnsTxtValue())
	a.waits()
}

// waits asks for the domain again, and checks that it still waits for the staff.
func (a *arrivalWide) waits() {
	w, office := a.w, a.acme.Admin()
	w.T.Helper()
	refused := Refused(w, office.VerifyDomain, arrivalLooks(a.acme, a.asked.GetDomain()),
		connect.CodeFailedPrecondition, refusal.DomainWaitsForStaff)
	Equal(w.T, "what is said of the addresses in use", refused.Detail, &pb.DomainNeedsStaffDetails{AddressesInUse: 12})
	attackedLearns(w, "the refusal of a domain in wide use", refused.Says+inWords(refused.Detail), "reader")
	Equal(w.T, "how the domain stands", kindsDomain(office, arrivalPosts).GetStatus(), arrivalWaiting)
}

// givesNothing checks that a domain that waits is nobody's: Acme sees no address on it and makes no account there,
// nobody joins by it, and whoever uses it goes on as before and is told nothing.
func (a *arrivalWide) givesNothing() {
	w, office, reader := a.w, a.acme.Admin(), a.readers[0]
	w.T.Helper()
	Equal(w.T, "how many addresses Acme sees while the domain waits", len(office.addresses()), 0)
	arrivalNotOffered(reader, a.acme)
	refused := Refused(w, office.CreateTenantInvitation, &pb.CreateTenantInvitationRequest{
		TenantId: a.acme.ID, Email: "robin@example.net", Role: identity.RoleMember, ClientRequestId: randomHex(16),
		AccountUsername: "robin", AccountDomain: arrivalPosts, DisplayName: "Robin Park",
	}, connect.CodeFailedPrecondition, refusal.MadeAccountRefused)
	Equal(w.T, "why Acme makes no account there", refused.Detail, &pb.ManagedAccountRefusedDetails{
		Reason: pb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_DOMAIN_UNVERIFIED,
	})

	w.Pass(codeEvery)
	who := reader.Person
	in := who.Device("Phone").SignIn(who.Code(who.Names[0]))
	Equal(w.T, "what an address on the domain opens", in.GetOpens(), pb.SessionOpens_SESSION_OPENS_ACCOUNT)
	Equal(w.T, "which company holds the account", in.GetHeldByTenantId(), "")
	Equal(w.T, "how many letters say whose the address is", attackedCount(w, who.Names[0], "domain_claimed"), 0)
	Equal(w.T, "how often the product heard that the domain was verified", kindsHeard(w, "domain.verified", arrivalPosts), 0)
}

// losesItsRecord takes the record away while the domain waits. Asked for now, it no longer waits, until the record is
// back.
func (a *arrivalWide) losesItsRecord() {
	w, office := a.w, a.acme.Admin()
	w.T.Helper()
	w.DNS.Publish(a.asked.GetDnsTxtName())
	Refused(w, office.VerifyDomain, arrivalLooks(a.acme, a.asked.GetDomain()),
		connect.CodePermissionDenied, refusal.DomainRecordNotPublished)
	Equal(w.T, "how a domain stands without its record", kindsDomain(office, arrivalPosts).GetStatus(), arrivalFailed)
	w.DNS.Publish(a.asked.GetDnsTxtName(), a.asked.GetDnsTxtValue())
	a.waits()
}

// isLeft has the staff do nothing. The domain goes on waiting. Bob takes it off the list and adds it again, which gives
// it nothing more.
func (a *arrivalWide) isLeft() {
	w := a.w
	w.T.Helper()
	w.Pass(Day)
	office := a.acme.Admin()
	Equal(w.T, "how the domain stands after a day", kindsDomain(office, arrivalPosts).GetStatus(), arrivalWaiting)
	Do(w, office.RemoveDomain, &pb.RemoveDomainRequest{TenantId: a.acme.ID, DomainId: a.asked.GetDomain().GetId()})
	Equal(w.T, "whether the domain is still on the list", kindsDomain(office, arrivalPosts) != nil, false)
	a.asks()
}

// isVouchedFor has the staff look at it and say yes. They say why, which Bob is told. They need no record, as they
// looked for themselves. A public mail host is nobody's, whoever asks.
func (a *arrivalWide) isVouchedFor() {
	w := a.w
	w.T.Helper()
	w.DNS.Publish(a.asked.GetDnsTxtName())
	staff, saying := w.Product.Staff(identity.RoleAdmin), arrivalLooks(a.acme, a.asked.GetDomain())
	Refused(w, staff.VerifyDomain, saying, connect.CodeInvalidArgument, refusal.CallReasonInvalid)
	saying.Reason = arrivalWhy
	verified := Do(w, staff.VerifyDomain, saying).GetDomain()
	Equal(w.T, "how the domain stands once the staff said yes", verified.GetStatus(), domainVerified)
	Equal(w.T, "how it was verified", verified.GetVerificationMethod(), arrivalStaff)
	Equal(w.T, "how often the product heard of it", kindsHeard(w, "domain.verified", arrivalPosts), 1)

	letter := arrivalLetter(w, "bob@example.net", "staff_acted")
	Equal(w.T, "its subject", letter.Subject, "The staff of "+w.Product.Name+" changed something in “Acme”")
	arrivalSays(w, letter, "Reason: "+arrivalWhy)
	line := a.acme.Admin().Audited("staff_change", nil, nil)
	Equal(w.T, "the reason in Acme's own list", line.GetGivenReason(), arrivalWhy)

	public := arrivalAsking(a.acme, "example.com")
	Refused(w, a.acme.Admin().CreateDomain, public, connect.CodeInvalidArgument, refusal.DomainPublicMail)
	public.Reason = arrivalWhy
	Refused(w, staff.CreateDomain, public, connect.CodeInvalidArgument, refusal.DomainPublicMail)
}

// isAsAnyOther checks what follows once the domain is Acme's: whoever has an address there is told, Acme sees the
// addresses, and one that is proved again joins.
func (a *arrivalWide) isAsAnyOther() {
	w, office := a.w, a.acme.Admin()
	w.T.Helper()
	for _, reader := range a.readers {
		arrivalLetter(w, reader.Person.Names[0], "domain_claimed")
	}
	Equal(w.T, "how many addresses Acme sees now", len(office.addresses()), len(a.readers))
	reader := a.readers[1]
	name := reader.Person.Names[0]
	Equal(w.T, "whether an address is from before Acme", office.Sees(name).GetFromBefore(), true)
	Do(w, office.SetDomainJoin, &pb.SetDomainJoinRequest{
		TenantId: a.acme.ID, DomainId: a.asked.GetDomain().GetId(), AllowJoin: true,
	})

	w.Pass(codeEvery)
	reader.Renew()
	arrivalNotOffered(reader, a.acme)
	reader.Prove(reader.Person.Code(name))
	reader.Join(a.acme)
	reader.Enter(a.acme)
}

// arrivalOnlyByStaff refuses Bob a domain from the start, whoever uses it. The staff add it for Acme, and it is Acme's
// at once.
func arrivalOnlyByStaff(t *testing.T) {
	w := New(t, Set("ways.domains_verified_by", "staff"))
	acme := w.Company("Acme", w.Person("bob@example.net"))
	asking := arrivalAsking(acme, "acme.example")
	Refused(w, acme.Admin().CreateDomain, asking, connect.CodePermissionDenied, refusal.DomainWaitsForStaff)

	asking.Reason = arrivalWhy
	added := Do(w, w.Product.Staff(identity.RoleAdmin).CreateDomain, asking)
	Equal(t, "the record that a domain of the staff's word needs", added.GetDnsTxtValue(), "")
	seen := kindsDomain(acme.Admin(), "acme.example")
	Equal(t, "how the domain stands on Bob's list", seen.GetStatus(), domainVerified)
	Equal(t, "how it was verified", seen.GetVerificationMethod(), arrivalStaff)
}

// arrivalPaused is Alice, a guest of Beta's whose place is paused: Acme took back the address that it hung on.
type arrivalPaused struct {
	w          *World
	acme, beta *Company
	alice      *Person
	laptop     *Device
	// place is Alice's at Beta as it was before, and board an app of Beta's that was opened to Alice alone.
	place *pb.TenantMembership
	board *App
}

func newArrivalPaused(t *testing.T) *arrivalPaused {
	t.Helper()
	w := appWorld(t)
	a := &arrivalPaused{w: w, alice: w.Person("alice@example.com", arrivalAlices)}
	a.acme = w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	a.beta = w.Company("Beta", w.Person("dana@beta.example"), "beta.example")
	a.laptop = a.alice.SignUp()
	a.place = doorsJoins(a.beta.Admin(), a.laptop, arrivalAlices, guestPlace)
	a.board = a.beta.Admin().AddApp("Board", pb.AppKind_APP_KIND_OIDC, ToNobody, ToUser(a.alice.ID, "viewer"))
	in := a.laptop.Open(a.board)

	kindsTakesBack(a.acme, arrivalAlices)
	a.laptop.Renew()
	Equal(t, "whether Beta's app still has Alice signed in", appIsIn(in), false)
	return a
}

// TestAPausedGuestComesBackByAnotherAddress has a guest whose address is gone ask to come back by another, and the host
// decide.
func TestAPausedGuestComesBackByAnotherAddress(t *testing.T) {
	t.Parallel()
	kindsShow(t,
		kindsPart{"asked for, and restored", func(t *testing.T) {
			a := newArrivalPaused(t)
			a.isShownToBoth()
			a.asks()
			a.isRestored()
		}},
		kindsPart{"invited again", func(t *testing.T) {
			a := newArrivalPaused(t)
			a.isBack(doorsJoins(a.beta.Admin(), a.laptop, "alice@example.com", guestPlace))
		}},
		kindsPart{"asked for, and not wanted", arrivalNotWanted},
		kindsPart{"the last owner of a company", arrivalLastOwner},
	)
}

// isShownToBoth checks what Dana and Alice see of a place that is paused. Alice has one letter, and Dana the reason on
// the list, by the address Beta knew.
func (a *arrivalPaused) isShownToBoth() {
	w := a.w
	w.T.Helper()
	seen := a.beta.Admin().Place(a.alice)
	Equal(w.T, "which place Dana sees", seen.GetId(), a.place.GetId())
	Equal(w.T, "how it stands", seen.GetStatus(), identity.PlacePaused)
	Equal(w.T, "why it is paused", seen.GetPausedReason(), identity.PausedTakenBack)
	Equal(w.T, "by which address Dana knows whose it is", seen.GetThrough(), arrivalAlices)
	Equal(w.T, "by which address its holder asks to come back", seen.GetAskedThrough(), "")
	Equal(w.T, "how often the product heard of it", len(guestHeard(w, "member.paused", a.alice)), 1)

	arrivalSays(w, arrivalLetter(w, "alice@example.com", "place_paused"), "You cannot open “Beta”")
	own := a.laptop.Opens()[a.beta.ID]
	Equal(w.T, "whether Beta is paused on Alice's own list", own.GetPaused(), true)
	Equal(w.T, "why it is", own.GetPausedReason(), identity.PausedTakenBack)
	a.laptop.CannotEnter(a.beta, refusal.EntryAddressGone)
	a.laptop.CannotOpen(a.board)
}

// restoring is how Dana says yes.
func (a *arrivalPaused) restoring() *pb.RestoreTenantMemberRequest {
	return &pb.RestoreTenantMemberRequest{TenantId: a.beta.ID, UserId: a.alice.ID}
}

// asks has Alice ask to come back by their own address, from their own space. Until somebody asks there is no address
// to come back by, and one that is not theirs is no answer.
func (a *arrivalPaused) asks() {
	w := a.w
	w.T.Helper()
	Refused(w, a.beta.Admin().RestoreTenantMember, a.restoring(), connect.CodeFailedPrecondition, refusal.PlaceAddressGone)
	Refused(w, a.laptop.SetMembershipAddress, &pb.SetMembershipAddressRequest{
		TenantId: a.beta.ID, IdentifierId: a.beta.Founder.Has("dana@beta.example").GetId(),
	}, connect.CodeFailedPrecondition, refusal.PlaceAddressNotOwn)

	asking := kindsMoveTo(a.laptop, a.beta, "alice@example.com")
	asked := Do(w, a.laptop.SetMembershipAddress, asking)
	Equal(w.T, "the answer to an ask that is sent again", Do(w, a.laptop.SetMembershipAddress, asking), asked)
	Equal(w.T, "whether the place is still paused", asked.GetTenant().GetPaused(), true)
	seen := a.beta.Admin().Place(a.alice)
	Equal(w.T, "by which address Dana sees that Alice asks", seen.GetAskedThrough(), "alice@example.com")
	Equal(w.T, "how the place stands until Dana answers", seen.GetStatus(), identity.PlacePaused)
	a.laptop.CannotEnter(a.beta, refusal.EntryAddressGone)
}

// isRestored has Dana say yes. While Beta takes no guests, that is refused.
func (a *arrivalPaused) isRestored() {
	w := a.w
	w.T.Helper()
	takesGuests := func(yes bool) Change { return func(r *pb.TenantRule) { r.GuestsAllowed = yes } }
	a.beta.Admin().SetRule(takesGuests(false))
	Refused(w, a.beta.Admin().RestoreTenantMember, a.restoring(), connect.CodeFailedPrecondition, refusal.GuestsNotTaken)
	a.beta.Admin().SetRule(takesGuests(true))

	a.isBack(Do(w, a.beta.Admin().RestoreTenantMember, a.restoring()).GetMembership())
	arrivalSays(w, arrivalLetter(w, "alice@example.com", "place_restored"), "You can open “Beta”")
	a.beta.Admin().Audited("member_changed", a.alice, nil)
}

// isBack checks that Alice has the place they had, now by their own address, with what hung on it.
func (a *arrivalPaused) isBack(place *pb.TenantMembership) {
	w := a.w
	w.T.Helper()
	Equal(w.T, "which place Alice has", place.GetId(), a.place.GetId())
	Equal(w.T, "since when", place.GetCreatedAt(), a.place.GetCreatedAt())
	Equal(w.T, "as what", place.GetRole(), identity.RoleGuest)
	Equal(w.T, "how it stands", place.GetStatus(), identity.PlaceActive)
	Equal(w.T, "by which address", place.GetThrough(), "alice@example.com")
	Equal(w.T, "by which address its holder still asks", place.GetAskedThrough(), "")
	Equal(w.T, "how often the product heard that it is back", len(guestHeard(w, "member.restored", a.alice)), 1)

	a.laptop.Again()
	Equal(w.T, "how many companies are on Alice's list", len(a.laptop.Opens()), 1)
	Equal(w.T, "the address in a token for Beta", a.laptop.Enter(a.beta).Claims().Email, "alice@example.com")
	Equal(w.T, "Alice's role in Beta's app", a.laptop.Open(a.board).Role, "viewer")
}

// arrivalNotWanted has Dana answer an ask by ending the place. Alice cannot ask again, and an invitation gives them a
// new place.
func arrivalNotWanted(t *testing.T) {
	a := newArrivalPaused(t)
	w := a.w
	asking := kindsMoveTo(a.laptop, a.beta, "alice@example.com")
	Do(w, a.laptop.SetMembershipAddress, asking)
	Do(w, a.beta.Admin().RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: a.beta.ID, UserId: a.alice.ID})
	Equal(t, "how many companies are on Alice's list after a no", len(a.laptop.Opens()), 0)
	a.laptop.CannotEnter(a.beta, refusal.TenantNotMember)
	Refused(w, a.laptop.SetMembershipAddress, asking, connect.CodeNotFound, refusal.MemberUnknown)

	place := doorsJoins(a.beta.Admin(), a.laptop, "alice@example.com", guestPlace)
	Equal(t, "whether an invitation after a no gives the old place", place.GetId() == a.place.GetId(), false)
	a.laptop.Enter(a.beta)
}

// arrivalLastOwner takes back the address by which the last owner of a company belongs to it. Nobody else could let
// them in again. So the place is not paused, and they move it to an address of their own without a yes, also where
// Gamma keeps everybody to the one they belong by.
func arrivalLastOwner(t *testing.T) {
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	kim := w.Person("kim@example.com", "kim@acme.example")
	gamma := w.Company("Gamma", kim)
	desk := gamma.Founder
	desk.Add(kim.Code("kim@acme.example"))
	kindsMoves(desk, gamma, "kim@acme.example")
	gamma.Admin().SetRule(Members(func(d *pb.DoorRule) { d.Address = pb.AddressRule_ADDRESS_RULE_THE_ONE_THEY_BELONG_BY }))
	Refused(w, desk.SetMembershipAddress, kindsMoveTo(desk, gamma, "kim@example.com"),
		connect.CodeFailedPrecondition, refusal.PlaceAddressFixed)

	kindsTakesBack(acme, "kim@acme.example")
	Equal(t, "how often the product heard that the last owner's place was paused", len(guestHeard(w, "member.paused", kim)), 0)
	desk.Renew()
	desk.CannotEnter(gamma, refusal.EntryAddressGone)
	kindsMoves(desk, gamma, "kim@example.com")
	Equal(t, "the last owner's role", gamma.Admin().Place(kim).GetRole(), identity.RoleOwner)
}

// Passwords of the accounts whose only address is taken back.
const (
	arrivalOld   = "A ladder against the orchard wall! 7"
	arrivalLater = "Nine herons by the lower lock! 7"
)

// TestTheOnlyAddressOfAnAccountIsTakenBack takes back the only address an account has. What was the person's own stays
// theirs, and what was only ever the company's closes.
func TestTheOnlyAddressOfAnAccountIsTakenBack(t *testing.T) {
	t.Parallel()
	kindsShow(t,
		kindsPart{"an account from before the company", arrivalKeepsItsOwn},
		kindsPart{"one whose every way was the company's", arrivalCloses},
		kindsPart{"one the company let go before", arrivalLetGo},
		kindsPart{"one with a number of its own", arrivalHasANumber},
	)
}

// arrivalComes makes Acme, whose owner has an address elsewhere. Whoever has one on its domain may join.
func arrivalComes(w *World) *Company {
	w.T.Helper()
	return w.Company("Acme", w.Person("bob@example.net"), "acme.example")
}

// arrivalUnknown checks that an address and a password are answered as those of nobody.
func arrivalUnknown(w *World, key Password) {
	w.T.Helper()
	one := w.Person(key.Name).Device("Library").CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, key)
	nobodys := Password{Name: "nobody@acme.example", Secret: key.Secret}
	other := w.Person(nobodys.Name).Device("Library").
		CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, nobodys)
	Equal(w.T, "whether "+key.Name+" is refused as an address that nobody has", one.Alike(other), true)
}

// arrivalKeepsItsOwn takes the address back from Alice, who made a password and a passkey before Acme came. Both are
// Alice's own. The password finds the account by the old address for thirty days, and the passkey for good.
func arrivalKeepsItsOwn(t *testing.T) {
	w := New(t)
	alice := w.Person(arrivalAlices, "alice@example.com")
	laptop := alice.SignUp()
	laptop.SetPassword(arrivalOld)
	passkey := laptop.MakePasskey("Laptop")
	old := Password{Name: arrivalAlices, Secret: arrivalOld}
	w.Pass(Day)
	acme := arrivalComes(w)
	for _, key := range []Key{passkey, old} {
		Equal(t, "which company Alice is told holds the account", laptop.SignIn(key).GetHeldByTenantId(), "")
	}

	kindsTakesBack(acme, arrivalAlices)
	laptop.Works()
	phone := alice.Device("Phone")
	Equal(t, "whether the account asks for an address", phone.SignIn(passkey).GetNeedsAddress(), true)
	w.Pass(29 * Day)
	in := phone.SignIn(old)
	Equal(t, "what the password opens by the old address", in.GetOpens(), pb.SessionOpens_SESSION_OPENS_ACCOUNT)
	Equal(t, "whether the account still asks for an address", in.GetNeedsAddress(), true)
	arrivalUnknown(w, Password{Name: arrivalAlices, Secret: arrivalLater})
	w.Pass(2 * Day)
	arrivalUnknown(w, old)

	Equal(t, "whether the passkey opens an account that still needs an address", phone.SignIn(passkey).GetNeedsAddress(), true)
	phone.Add(alice.Code("alice@example.com"))
	w.Pass(codeEvery)
	in = alice.Device("Tablet").SignIn(alice.Code("alice@example.com"))
	Equal(t, "whether the account asks for an address once it has one", in.GetNeedsAddress(), false)
	alice.Device("Desk").SignIn(Password{Name: "alice@example.com", Secret: arrivalOld})
}

// arrivalCloses takes the address back from Carol, who made the account and its password once Acme had the domain.
// Nothing of it was ever Carol's own, as they were told. So nothing opens it any more, and it goes.
func arrivalCloses(t *testing.T) {
	w := New(t)
	acme := arrivalComes(w)
	carol := w.Person("carol@acme.example")
	desk := carol.SignUp()
	Equal(t, "which company Carol is told holds the account", desk.Session.GetHeldByTenantId(), acme.ID)
	desk.Join(acme)
	desk.SetPassword(arrivalLater)
	Equal(t, "which company holds it with a password", desk.Session.GetHeldByTenantId(), acme.ID)

	kindsTakesBack(acme, "carol@acme.example")
	signInNothingLeft(desk)
	arrivalUnknown(w, Password{Name: "carol@acme.example", Secret: arrivalLater})
	for _, kind := range []string{"user.deactivated", "user.deleted"} {
		Equal(t, "how often the product heard "+kind, len(guestHeard(w, kind, carol)), 1)
	}
	Equal(t, "whether Acme still has Carol among its people", acme.Admin().Place(carol) != nil, false)
	Equal(t, "how many accounts are kept of Carol's", w.Database.Kept("users", "id = '"+carol.ID+"'"), 0)
	Equal(t, "how many names are kept of it", w.Database.Kept("identifiers", "user_id = '"+carol.ID+"'"), 0)

	w.Pass(codeEvery)
	later := w.Person("carol@acme.example")
	phone := later.Device("Phone")
	phone.SignUp(later.Code("carol@acme.example"))
	Equal(t, "whether whoever has the address next gets Carol's account", later.ID == carol.ID, false)
	arrivalHasNothing(phone)
}

// arrivalLetGo takes the address back from Dave after Acme let the account go. It is Dave's by then, and stays.
func arrivalLetGo(t *testing.T) {
	w := New(t)
	acme := arrivalComes(w)
	dave := w.Person("dave@acme.example", "dave@example.com")
	desk := dave.SignUp()
	desk.Join(acme)
	own := desk.Add(dave.Code("dave@example.com"))
	w.Pass(codeEvery)
	attackedAsksRelease(desk, dave.Code("dave@example.com"), own.GetId())
	Do(w, acme.Admin().ReleaseAccount, &pb.ReleaseAccountRequest{TenantId: acme.ID, UserId: dave.ID, IdentifierId: own.GetId()})
	desk.Over("account_released")

	kindsTakesBack(acme, "dave@acme.example")
	w.Pass(codeEvery)
	in := desk.SignIn(dave.Code("dave@example.com"))
	Equal(t, "what Dave's own address opens", in.GetOpens(), pb.SessionOpens_SESSION_OPENS_ACCOUNT)
	Equal(t, "which company holds the account", in.GetHeldByTenantId(), "")
	Equal(t, "whether the account asks for an address", in.GetNeedsAddress(), false)
	Equal(t, "how often the product heard that it was deleted", len(guestHeard(w, "user.deleted", dave)), 0)
}

// arrivalHasANumber takes the only address back from Erin, whose account was made with a number. The number opens it as
// before, and it asks for no address.
func arrivalHasANumber(t *testing.T) {
	const number = "+447700900456"
	w := New(t)
	acme := arrivalComes(w)
	erin := w.Person(number, "erin@acme.example")
	desk := erin.SignUp()
	desk.Add(erin.Code("erin@acme.example"))
	desk.Join(acme)

	kindsTakesBack(acme, "erin@acme.example")
	Equal(t, "why Erin's place at Acme is paused", acme.Admin().Place(erin).GetPausedReason(), identity.PausedTakenBack)
	w.Pass(codeEvery)
	in := erin.Device("Phone").SignIn(erin.Code(number))
	Equal(t, "what the number opens", in.GetOpens(), pb.SessionOpens_SESSION_OPENS_ACCOUNT)
	Equal(t, "whether the account asks for an address", in.GetNeedsAddress(), false)
}
