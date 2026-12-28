//go:build e2e

package ways

import (
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// The numbers Sam has, one after the other, and the addresses of both.
const (
	productsSamsOldNumber = "+447700900101"
	productsSamsNewNumber = "+447700900102"
	productsSamAt         = "sam@example.com"
	productsAloneAt       = "alice@example.com"
)

// productsAlone is a product where everybody is on their own, and who uses it by now.
type productsAlone struct {
	w          *World
	sam, alice *Person
	samsPhone  *Device
	// The rest is Alice's.
	web, phone, borrowed *Device
}

// newProductsAlone makes a product that has no companies, where one signs in by a code, a passkey or one provider. ways
// takes the place of these.
func newProductsAlone(t *testing.T, ways ...string) *productsAlone {
	t.Helper()
	if len(ways) == 0 {
		ways = []string{identity.WayEmailCode, identity.WayPhoneCode, identity.WayPasskey, identity.WayProvider}
	}
	w := New(t, Set("ways.companies", "none"), Set("ways.company_sign_in", false), Set("ways.allowed", ways))
	w.Provider("google")
	return &productsAlone{w: w, sam: w.Person(productsSamsOldNumber), alice: w.Person(productsAloneAt)}
}

// productsAloneGoes tells the whole story of the product.
func productsAloneGoes(t *testing.T) {
	s := newProductsAlone(t)
	productsGoes(s.w, func() {},
		s.whatIsOffered, s.samSignsUp, s.aliceSignsUp, s.aliceIsOnHerPhone,
		s.samGetsANewNumber, s.theOldNumberIsAnothers,
		s.aliceForgetsEverything, s.aliceExports, s.aliceDeletes, s.aliceComesBack, s.aliceIsGone)
}

// offers are the ways somebody is shown who typed a name, or nothing.
func (s *productsAlone) offers(typed string) []*pb.WayOption {
	s.w.T.Helper()
	stranger := s.w.Person("stranger@example.org").Device("Browser")
	return Do(s.w, stranger.FindWays, &pb.FindWaysRequest{Address: typed, Product: s.w.Product.ID}).GetOptions()
}

func (s *productsAlone) whatIsOffered() {
	for typed, ways := range map[string][]pb.Way{
		productsAloneAt:       {pb.Way_WAY_EMAIL_CODE, pb.Way_WAY_PASSKEY, pb.Way_WAY_PROVIDER},
		productsSamsOldNumber: {pb.Way_WAY_PHONE_CODE, pb.Way_WAY_PASSKEY},
	} {
		var offered []pb.Way
		for _, option := range s.offers(typed) {
			offered = append(offered, option.GetWay())
			if option.GetWay() == pb.Way_WAY_PROVIDER {
				Equal(s.w.T, "the one provider of the product", option.GetProvider(), "google")
			}
		}
		slices.Sort(offered)
		slices.Sort(ways)
		Equal(s.w.T, "the ways for somebody who typed "+typed, offered, ways)
	}
}

func (s *productsAlone) samSignsUp() {
	s.samsPhone = s.sam.Device("Phone")
	in := s.samsPhone.SignUp(s.sam.Code(productsSamsOldNumber))
	Equal(s.w.T, "how many companies Sam is told of on the first day", len(in.GetTenants()), 0)
	Equal(s.w.T, "what Sam's account is called by", signInNames(s.samsPhone), []string{productsSamsOldNumber})
}

func (s *productsAlone) aliceSignsUp() { s.web = s.alice.SignUp() }

// aliceIsOnHerPhone lets the phone in from the web, by the picture the phone shows and the number beside it.
func (s *productsAlone) aliceIsOnHerPhone() {
	s.phone = s.alice.Device("Phone")
	shown := attackSignShows(s.phone, "Phone")
	Do(s.w, s.web.ApproveQrLogin, shown.approval(shown.asked.GetNumber()))
	Equal(s.w.T, "whose account the phone opens", shown.enters(), s.alice.ID)
	s.phone.Works()
	s.web.Works()
}

// samGetsANewNumber adds an address and another number, and takes the first number off. It names nobody from then on.
func (s *productsAlone) samGetsANewNumber() {
	s.sam.NowReads(productsSamAt)
	s.samsPhone.Add(s.sam.Code(productsSamAt))
	s.sam.NowReads(productsSamsNewNumber)
	s.samsPhone.Add(s.sam.Code(productsSamsNewNumber))

	s.w.Pass(codeEvery)
	s.samsPhone.SignIn(s.sam.Code(productsSamAt)) // The old number opened this session, and it would end with it.
	Do(s.w, s.samsPhone.RemoveIdentifier, signInRemoving(s.samsPhone, productsSamsOldNumber))
	s.sam.NoLongerReads(productsSamsOldNumber)
	s.samsPhone.Works()
	Equal(s.w.T, "what Sam's account is called by now", signInNames(s.samsPhone), []string{productsSamsNewNumber, productsSamAt})
}

// theOldNumberIsAnothers has a stranger sign up with the number Sam had. It opens an account of the stranger's own, in
// which nothing is Sam's.
func (s *productsAlone) theOldNumberIsAnothers() {
	s.w.Pass(60 * Day)
	kim := s.w.Person(productsSamsOldNumber)
	phone := kim.SignUp()
	if kim.ID == s.sam.ID {
		s.w.T.Fatal("whoever has the number now opened Sam's account with it")
	}
	Equal(s.w.T, "what the stranger's account is called by", signInNames(phone), []string{productsSamsOldNumber})
	productsSilent(s.w.T, "what the stranger can take away", Do(s.w, phone.ExportMyData, &pb.ExportMyDataRequest{}),
		s.sam.ID, productsSamAt, productsSamsNewNumber)

	for _, name := range s.sam.Names {
		s.sam.Device("Phone, after a while").SignIn(s.sam.Code(name))
		s.w.Pass(codeEvery)
	}
}

// aliceForgetsEverything has nothing left but her address, on a device that is new to the service. A code to it lets
// her in, and counts as a proof of now.
func (s *productsAlone) aliceForgetsEverything() {
	s.borrowed = s.alice.Device("Borrowed laptop")
	s.borrowed.SignIn(s.alice.Code(productsAloneAt))
	key := s.borrowed.MakePasskey("Borrowed laptop")
	s.w.Pass(codeEvery)
	s.phone = s.alice.Device("New phone")
	s.phone.SignIn(key)
}

func (s *productsAlone) aliceExports() {
	taken := Do(s.w, s.borrowed.ExportMyData, &pb.ExportMyDataRequest{})
	Equal(s.w.T, "whose data it is", taken.GetUser().GetId(), s.alice.ID)
	Equal(s.w.T, "how many passkeys are in it", len(taken.GetPasskeys()), 1)
	if !slices.ContainsFunc(taken.GetSessions(), func(one *pb.Session) bool { return one.GetCurrent() }) {
		s.w.T.Errorf("the data leaves out the session it was asked in: %s", inWords(taken))
	}
	names := make([]string, len(taken.GetIdentifiers()))
	for i, one := range taken.GetIdentifiers() {
		names[i] = one.GetValue()
	}
	Equal(s.w.T, "the names in it", names, []string{productsAloneAt})
	productsSilent(s.w.T, "what Alice can take away", taken, s.sam.ID, productsSamAt)
}

// aliceDeletes asks for the account to go, which ends every session at once and not only the one it was asked in.
func (s *productsAlone) aliceDeletes() {
	s.w.T.Helper()
	asked := Do(s.w, s.borrowed.DeleteMyAccount, &pb.DeleteMyAccountRequest{Reason: "It takes too much of my day"})
	Equal(s.w.T, "when the account goes", asked.GetDeletionScheduledAtMs(), s.w.Clock.Now().Add(productsKeptFor).UnixMilli())
	for _, d := range []*Device{s.borrowed, s.phone} {
		d.Over("account_closed")
	}
}

// productsKeptFor is how long a product keeps an account that is to be deleted, where it says nothing else.
const productsKeptFor = 30 * Day

func (s *productsAlone) aliceComesBack() {
	s.w.Pass(productsKeptFor - Day)
	s.borrowed = s.alice.Device("Laptop, back again")
	s.borrowed.SignIn(s.alice.Code(productsAloneAt))
	Equal(s.w.T, "what the account is called by after all", signInNames(s.borrowed), []string{productsAloneAt})
	s.w.Pass(productsKeptFor)
	s.phone = s.alice.Device("Phone, back again")
	s.phone.SignIn(s.alice.Code(productsAloneAt))
	s.w.Pass(codeEvery)
	s.borrowed = s.alice.Device("Laptop, once more")
	s.borrowed.SignIn(s.alice.Code(productsAloneAt))
}

// aliceIsGone lets the time pass. Her address is nobody's then, and somebody who has the mailbox starts from nothing.
func (s *productsAlone) aliceIsGone() {
	s.aliceDeletes()
	s.w.Pass(productsKeptFor + Day)
	Equal(s.w.T, "how many letters say that the account is closed", signInTold(s.w, productsAloneAt, "account_closed", "is closed"), 1)
	for table, where := range map[string]string{"users": "id", "identifiers": "user_id", "sessions": "user_id"} {
		Equal(s.w.T, "how much is left of the account in "+table, s.w.Database.Kept(table, where+" = '"+s.alice.ID+"'"), 0)
	}

	next := s.w.Person(productsAloneAt)
	laptop := next.SignUp()
	if next.ID == s.alice.ID {
		s.w.T.Error("an account that was deleted came back with its address")
	}
	productsSilent(s.w.T, "what the next one with the address can take away",
		Do(s.w, laptop.ExportMyData, &pb.ExportMyDataRequest{}), s.alice.ID)
	Equal(s.w.T, "how many passkeys the next one has",
		len(Do(s.w, laptop.ListPasskeys, &pb.ListPasskeysRequest{}).GetCredentials()), 0)
}

// productsNoWordOfCompanies collects everything somebody is shown in such a product, and tries every call that is about
// a company.
func productsNoWordOfCompanies(t *testing.T) {
	s := newProductsAlone(t)
	w := s.w
	laptop := s.alice.SignUp()
	laptop.MakePasskey("Laptop")

	shown := map[string]any{
		"what signing in answers":            laptop.Session,
		"the page of the account":            Do(w, laptop.GetCurrentUser, &pb.GetCurrentUserRequest{}),
		"the names of the account":           Do(w, laptop.ListIdentifiers, &pb.ListIdentifiersRequest{}),
		"the list of companies":              Do(w, laptop.ListMyTenants, &pb.ListMyTenantsRequest{}),
		"the companies one may join":         Do(w, laptop.ListJoinableTenants, &pb.ListJoinableTenantsRequest{}),
		"the apps of the account":            Do(w, laptop.ListMyApps, &pb.ListMyAppsRequest{}),
		"what the product looks like":        Do(w, laptop.GetLook, &pb.GetLookRequest{Product: w.Product.ID}),
		"the ways for an address":            s.offers(productsAloneAt),
		"the ways for a number":              s.offers(productsSamsOldNumber),
		"the ways at a company's own domain": s.offers("bob@acme.example"),
	}
	for what, one := range shown {
		productsSilent(t, what, one, "tenant", "TENANT", "company", "COMPANY")
	}
	claims := w.Product.Reads(laptop.Access)
	Equal(t, "the company in a token", []string{claims.Tenant, claims.TenantRole}, []string{"", ""})
	for _, letter := range w.Post.To(productsAloneAt) {
		if strings.Contains(strings.ToLower(letter.Subject+letter.Text+letter.HTML), "company") {
			t.Errorf("a %s letter speaks of companies: %s", letter.Kind, letter.Text)
		}
	}
	productsRefusesCompanies(w, laptop)
}

// productsRefusesCompanies tries every call about a company, those that would make one or let somebody into one first.
func productsRefusesCompanies(w *World, laptop *Device) {
	w.T.Helper()
	const denied = connect.CodePermissionDenied
	nobodys := identity.NewID()
	Refused(w, laptop.CreateTenant, &pb.CreateTenantRequest{Name: "Acme", ClientRequestId: randomHex(16)}, denied, refusal.TenantNotMadeHere)
	Refused(w, w.Staffed().AdminCreateTenant,
		&pb.AdminCreateTenantRequest{ProjectId: w.Product.ID, Name: "Acme", ClientRequestId: randomHex(16)}, denied, refusal.TenantNotMadeHere)
	Refused(w, laptop.JoinTenantByDomain, &pb.JoinTenantByDomainRequest{TenantId: nobodys}, denied, refusal.DomainJoinNotOffered)
	Refused(w, laptop.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: laptop.Refresh, TenantId: nobodys}, denied, refusal.TenantNotMember)
	Refused(w, laptop.AcceptTenantInvitation, &pb.AcceptTenantInvitationRequest{Token: randomHex(32)},
		connect.CodeNotFound, refusal.InvitationNotFound)

	alice, names := attackerOn(laptop, "Alice"), attackNobodys()
	for _, call := range attackCalls(w.T, identity.AskTenant) {
		alice.isRefused(call, attackRequest(w.T, call, names), denied, refusal.CallerOtherTenant)
	}
	laptop.Works()
}

// productsNumberOfAnother looks at the day a number changes hands: what was under way for it ends, and whoever has it
// now hears nothing of Sam's.
func productsNumberOfAnother(t *testing.T) {
	s := newProductsAlone(t)
	w := s.w
	s.samSignsUp()
	w.Pass(codeEvery)
	left := s.sam.Device("Old phone")
	left.SignIn(s.sam.Code(productsSamsOldNumber))
	w.Pass(codeEvery)
	tablet := s.sam.Device("Tablet")
	underWay := tablet.Begin(s.sam.Code(productsSamsOldNumber), pb.ProofUse_PROOF_USE_SIGN_IN).answering(nil)
	s.samGetsANewNumber()

	left.Over("ways_changed")
	if _, refused := Try(w, tablet.FinishProof, underWay); refused == nil {
		t.Error("a code that went to the old number before it was taken off still signs in")
	}

	heard := len(w.Texts.To(productsSamsOldNumber))
	s.samsPhone.MakePasskey("Phone")
	w.Settle()
	Equal(t, "how many texts of Sam's went to a number that is not Sam's any more", len(w.Texts.To(productsSamsOldNumber))-heard, 0)

	s.theOldNumberIsAnothers()
	Equal(t, "how many accounts have the number",
		w.Database.Kept("identifiers", "value = '"+productsSamsOldNumber+"' AND state <> 'taken_back'"), 1)
}

// productsDeletedAndBack looks at an account whose holder changes their mind: everything is as it was, and the day on
// which it would have gone passes.
func productsDeletedAndBack(t *testing.T) {
	s := newProductsAlone(t)
	w := s.w
	s.aliceSignsUp()
	w.Pass(codeEvery)
	s.aliceForgetsEverything()
	before := Do(w, s.borrowed.GetCurrentUser, &pb.GetCurrentUserRequest{}).GetUser()
	w.Pass(codeEvery)
	s.aliceDeletes()

	w.Pass(productsKeptFor - time.Hour)
	back := s.alice.Device("Laptop, back again")
	back.SignIn(s.alice.Code(productsAloneAt))
	after := Do(w, back.GetCurrentUser, &pb.GetCurrentUserRequest{}).GetUser()
	Equal(t, "what the account is called", []string{after.GetName(), after.GetEmail()}, []string{before.GetName(), before.GetEmail()})
	Equal(t, "how it stands once Alice is back", after.GetStatus(), before.GetStatus())
	Equal(t, "how many passkeys it has", len(Do(w, back.ListPasskeys, &pb.ListPasskeysRequest{}).GetCredentials()), 1)
	Equal(t, "what there is to call off", Do(w, back.CancelAccountDeletion, &pb.CancelAccountDeletionRequest{}).GetStatus(), before.GetStatus())
	s.phone.Over("account_closed")

	w.Pass(2 * time.Hour)
	back.Works()
	Equal(t, "how many letters say that the account is closed", signInTold(w, productsAloneAt, "account_closed", ""), 0)
}

// productsDeletedForGood looks at an account whose time is over. None of its ways in opens it, and a second look at the
// same day deletes nothing else.
func productsDeletedForGood(t *testing.T) {
	s := newProductsAlone(t)
	w := s.w
	s.samSignsUp()
	s.aliceSignsUp()
	key := s.web.MakePasskey("Laptop")
	s.borrowed, s.phone = s.web, s.alice.Device("Phone")
	s.phone.SignIn(key)
	s.aliceIsGone()

	s.phone.CannotSignIn(connect.CodeUnauthenticated, refusal.PasskeyWrong, key)
	w.Restart()
	w.Pass(Day)
	s.sam.Device("Phone, after a while").SignIn(s.sam.Code(productsSamsOldNumber))
}

// productsWithoutTexts runs a product that takes no code by phone. A number is not asked for, and none is sent a text.
func productsWithoutTexts(t *testing.T) {
	s := newProductsAlone(t, identity.WayEmailCode, identity.WayPasskey, identity.WayProvider)
	w := s.w
	Equal(t, "the ways for somebody who typed a number", signInWays(s.sam.Device("Phone"), productsSamsOldNumber), []pb.Way{pb.Way_WAY_PASSKEY})
	typed := &Typed{Name: productsSamsOldNumber}
	s.sam.Device("Phone").CannotBegin(typed, pb.ProofUse_PROOF_USE_SIGN_IN, connect.CodeFailedPrecondition, refusal.ProofWayNotAllowed)

	s.aliceSignsUp()
	s.web.CannotBegin(typed, pb.ProofUse_PROOF_USE_ONE_CALL, connect.CodeFailedPrecondition, refusal.ProofWayNotAllowed)
	dana := w.Person("dana@example.com")
	dana.Device("Laptop").SignUp(w.Provider("google").Account("dana@example.com"))
	Equal(t, "how many texts a product sends that sends none", len(w.Texts.To("")), 0)
}
