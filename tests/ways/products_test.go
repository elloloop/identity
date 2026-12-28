//go:build e2e

package ways

import (
	"net/http"
	"testing"
	"time"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// TestACompanysToolForPeopleAndNonHumans runs a product where companies work together with people and non-human
// identities, from the first sign-up to the day somebody leaves.
func TestACompanysToolForPeopleAndNonHumans(t *testing.T) {
	t.Parallel()
	kindsShow(t,
		kindsPart{"the whole story", func(t *testing.T) {
			productsToolGoes(appWorld(t), func() {})
		}},
		kindsPart{"the service stops and starts between every two steps", func(t *testing.T) {
			w := appWorld(t)
			productsToolGoes(w, w.Restart)
		}},
		kindsPart{"every call that changes something is sent twice", func(t *testing.T) {
			w := appWorld(t)
			productsTwice(w)
			productsToolGoes(w, func() {})
		}},
	)
}

// The address Acme gave to Alice, and the one that was hers before.
const (
	productsAliceAt   = "alice@acme.example"
	productsAliceHome = "alice@example.com"
)

// productsTool is a product where companies work together, and who is in it by now.
type productsTool struct {
	w                      *World
	acme, beta             *Company
	bob, dana, alice, omar *Person
	laptop, phone          *Device // Both are Alice's.
	billing, deploys       *NonHuman
	idp                    *CompanySignIn
	dashboards, notes      *App
	inBoards, inNotes      *Inside
	// lastVisit is what Alice has of Acme on the day she leaves.
	lastVisit *Visit
	// deployed is the token that her Deploys has of Acme on that day.
	deployed string
}

// productsToolGoes tells the whole story. between is what happens to the service between every two steps.
func productsToolGoes(w *World, between func()) {
	w.T.Helper()
	s := &productsTool{w: w}
	productsGoes(w, between,
		s.companiesBegin, s.aliceIsInvited, s.omarJoins, s.aDayInBoth, s.aNightAway,
		s.membersMayAdd, s.billingWorks, s.deploysWorks,
		s.acmeConnectsItsSignIn, s.acmeTakesNothingElse, s.aliceIsAsked,
		s.appsAreAdded, s.appsAreOpened,
		s.aliceMovesAtBeta, s.aliceLeaves, s.nothingOfAcmesIsLeft, s.theListsTellIt)
}

func (s *productsTool) companiesBegin() {
	s.bob, s.dana = s.w.Person("bob@acme.example"), s.w.Person("dana@beta.example")
	laptop := s.bob.Device("Laptop")
	laptop.SignUp(s.w.Provider("google").Account("bob@acme.example"))
	laptop.MakePasskey("Laptop")
	s.acme = s.w.Company("Acme", s.bob, "acme.example")
	s.beta = s.w.Company("Beta", s.dana, "beta.example")
}

func (s *productsTool) aliceIsInvited() {
	s.alice = s.w.Person(productsAliceHome, productsAliceAt)
	s.laptop = s.alice.SignUp()
	doorsJoins(s.acme.Admin(), s.laptop, productsAliceAt)
	guest := doorsJoins(s.beta.Admin(), s.laptop, productsAliceAt, guestPlace)
	Equal(s.w.T, "what Alice is at Beta", guest.GetRole(), identity.RoleGuest)
}

func (s *productsTool) omarJoins() {
	s.omar = s.w.Person("omar@acme.example")
	d := s.omar.SignUp()
	d.Join(s.acme)
	Equal(s.w.T, "what Omar is at Acme", d.Enter(s.acme).Claims().TenantRole, identity.RoleMember)
	Equal(s.w.T, "how many companies Omar has", len(d.Opens()), 1)
}

// aDayInBoth has Alice go back and forth between her companies on two devices. She proved everything in the morning, so
// nothing is asked of her again.
func (s *productsTool) aDayInBoth() {
	s.laptop.Recently()
	passkey := s.laptop.MakePasskey("Laptop")
	s.phone = s.alice.Device("Phone")
	s.phone.SignIn(passkey)
	for range 8 {
		s.w.Pass(time.Hour)
		for _, d := range []*Device{s.laptop, s.phone} {
			atAcme, atBeta := d.Enter(s.acme), d.Enter(s.beta)
			productsServes(atAcme, s.beta)
			productsServes(atBeta, s.acme)
			Equal(s.w.T, "her role in the token for Acme", atAcme.Claims().TenantRole, identity.RoleMember)
			Equal(s.w.T, "her role in the token for Beta", atBeta.Claims().TenantRole, identity.RoleGuest)
		}
	}
}

func (s *productsTool) aNightAway() {
	s.w.Pass(10 * time.Hour)
	s.phone.Works()
	s.phone.Enter(s.acme)
	s.phone.Enter(s.beta)
	Equal(s.w.T, "how many companies are on her phone's list", len(s.phone.Opens()), 2)
}

func (s *productsTool) membersMayAdd() {
	s.acme.Admin().SetRule(productsMembersMayAdd)
	s.beta.Admin().SetRule(productsMembersMayAdd)
}

func (s *productsTool) billingWorks() {
	t := s.w.T
	s.billing = s.acme.Admin().AddNonHuman("Billing")
	claims := s.billing.SignInTo(s.acme)
	Equal(t, "whether Billing's token opens Acme", s.w.Product.WouldServe(s.billing.Access, s.acme.ID), true)
	Equal(t, "the role of Billing at Acme", claims.TenantRole, identity.RoleMember)
	if refused := s.billing.TryTo(s.beta); refused == nil {
		t.Errorf("Billing is Acme's own, and Beta let it in")
	}
	Refused(s.w, s.billing.CreateTenant, &pb.CreateTenantRequest{Name: "Billing Ltd", ClientRequestId: randomHex(16)},
		connect.CodePermissionDenied, refusal.CallerIsNonHuman)
}

// deploysWorks has Alice bring something of her own to both companies. Beta lets its members do that and no guest, so
// Dana makes her a member first.
func (s *productsTool) deploysWorks() {
	s.deploys = doorsAt(s.laptop, s.acme).AddNonHuman("Deploys")
	bringing := &pb.AddNonHumanIdentityTenantMemberRequest{TenantId: s.beta.ID, NonHumanIdentityId: s.deploys.ID}
	asGuest := s.laptop.Enter(s.beta)
	Refused(s.w, asGuest.AddNonHumanIdentityTenantMember, bringing, connect.CodePermissionDenied, refusal.CallerTenantRole)
	doorsGivesRole(s.beta.Admin(), s.alice, identity.RoleMember)
	asMember := s.laptop.Enter(s.beta)
	Do(s.w, asMember.AddNonHumanIdentityTenantMember, bringing)

	for _, c := range []*Company{s.acme, s.beta} {
		claims := s.deploys.SignInTo(c)
		Equal(s.w.T, "the role of Deploys at "+c.Name, claims.TenantRole, identity.RoleMember)
		Equal(s.w.T, "whether its token opens "+c.Name, s.w.Product.WouldServe(s.deploys.Access, c.ID), true)
	}
}

func (s *productsTool) acmeConnectsItsSignIn() { s.idp = s.acme.Admin().OwnSignIn(false) }

func (s *productsTool) acmeTakesNothingElse() {
	connectionAdmin(s.idp).SetRule(kindsOurs(pb.Way_WAY_COMPANY), connectionPast(s.bob))
}

func (s *productsTool) aliceIsAsked() {
	s.laptop.Renew()
	s.laptop.Enter(s.beta)
	Asks(s.w.T, s.laptop.CannotEnter(s.acme, refusal.EntryMoreProof).Steps(), pb.Way_WAY_COMPANY)
	s.laptop.Prove(s.idp.Account(productsAliceAt))
	s.laptop.Enter(s.acme)
	s.laptop.Enter(s.beta)
	s.deploys.SignInTo(s.acme) // What Acme asks of people it asks of nobody else.
}

func (s *productsTool) appsAreAdded() {
	s.dashboards = connectionAdmin(s.idp).AddApp("Dashboards", pb.AppKind_APP_KIND_OIDC,
		ToRole(identity.RoleAdmin, "Admin"), ToUser(s.alice.ID, "Editor"))
	s.notes = s.w.Product.AddApp("Notes", pb.AppKind_APP_KIND_OIDC, ToEveryone("Writer"))
}

func (s *productsTool) appsAreOpened() {
	t := s.w.T
	s.laptop.Recently()
	s.inBoards = s.laptop.Open(s.dashboards)
	Equal(t, "what Alice is in the dashboards", s.inBoards.Role, "Editor")
	Equal(t, "the address the dashboards know her by", s.inBoards.Address, productsAliceAt)
	s.inNotes = s.laptop.Open(s.notes)
	Equal(t, "what Alice is in the product's own notes", s.inNotes.Role, "Writer")
	Equal(t, "the account that the notes know her by", s.inNotes.User, s.alice.ID)
}

func (s *productsTool) aliceMovesAtBeta() { kindsMoves(s.laptop, s.beta, productsAliceHome) }

func (s *productsTool) aliceLeaves() {
	t := s.w.T
	s.deploys.SignInTo(s.acme)
	s.deployed = s.deploys.Access
	s.lastVisit = s.laptop.Enter(s.acme)
	left := Do(s.w, s.lastVisit.RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: s.acme.ID, UserId: s.alice.ID})
	Equal(t, "the addresses that Acme took back", left.GetAddressesTakenBack(), int32(1))
	s.laptop.CannotEnter(s.acme, refusal.TenantNotMember)
	s.phone.CannotEnter(s.acme, refusal.TenantNotMember)
	Equal(t, "whether the dashboards still have her inside", appIsIn(s.inBoards), false)
}

// nothingOfAcmesIsLeft comes back when the last token of Acme's has run out.
func (s *productsTool) nothingOfAcmesIsLeft() {
	t, serves := s.w.T, s.w.Product.WouldServe
	s.w.Pass(5 * time.Minute)
	Equal(t, "whether the token she left with opens Acme", serves(s.lastVisit.Access, s.acme.ID), false)
	Equal(t, "whether the token of Deploys opens Acme", serves(s.deployed, s.acme.ID), false)
	Equal(t, "whether the dashboards let her load a page", appStatus(s.inBoards), http.StatusFound)
	if refused := s.deploys.TryTo(s.acme); refused == nil {
		t.Error("Alice left Acme, and her Deploys still gets in")
	}
	s.billing.SignInTo(s.acme) // It is Acme's and stays.

	for _, d := range []*Device{s.laptop, s.phone} {
		d.Works()
		Equal(t, "whether her account has the address of Acme's", kindsHolds(d, productsAliceAt), false)
		Equal(t, "how many companies she has", len(d.Opens()), 1)
	}
	Equal(t, "the address she is at Beta by", s.laptop.Enter(s.beta).Claims().Email, productsAliceHome)
	s.deploys.SignInTo(s.beta)
	Equal(t, "whether her notes let her load a page", appStatus(s.inNotes), http.StatusOK)
}

func (s *productsTool) theListsTellIt() {
	t := s.w.T
	atAcme := productsTells(connectionAdmin(s.idp),
		productsLine{"tenant_created", s.bob}, productsLine{"domain_join_set", s.bob},
		productsLine{"member_changed", s.alice}, productsLine{"member_changed", s.omar},
		productsLine{"entered", s.omar}, productsLine{"entered", s.alice},
		productsLine{"rule_changed", s.bob}, productsLine{"connection_changed", s.bob}, productsLine{"rule_changed", s.bob},
		productsLine{"refused", s.alice}, productsLine{"app_changed", s.bob}, productsLine{"app_opened", s.alice},
		productsLine{"member_changed", s.alice})
	productsSilent(t, "Acme's audit list", atAcme, s.beta.ID, s.dana.ID, "Beta", "dana@beta.example", "Notes")

	atBeta := productsTells(s.beta.Admin(),
		productsLine{"tenant_created", s.dana}, productsLine{"domain_join_set", s.dana},
		productsLine{"member_changed", s.alice}, productsLine{"entered", s.alice},
		productsLine{"rule_changed", s.dana}, productsLine{"member_changed", s.alice})
	productsSilent(t, "Beta's audit list", atBeta,
		s.acme.ID, s.bob.ID, s.omar.ID, s.billing.ID, "Acme", "Dashboards", "Notes")
}

// TestAProductThatHasNoCompanies runs a product with no companies at all, where one signs up with a number or an
// address.
func TestAProductThatHasNoCompanies(t *testing.T) {
	t.Parallel()
	kindsShow(t,
		kindsPart{"the whole story", productsAloneGoes},
		kindsPart{"nothing that is shown speaks of a company", productsNoWordOfCompanies},
		kindsPart{"the old number has a new owner", productsNumberOfAnother},
		kindsPart{"an account is deleted, and its holder comes back", productsDeletedAndBack},
		kindsPart{"an account is deleted, and its time is over", productsDeletedForGood},
		kindsPart{"a product sends no texts", productsWithoutTexts},
	)
}

// TestAFamilyUsesAProduct runs a product where a parent answers for a child.
func TestAFamilyUsesAProduct(t *testing.T) {
	t.Parallel()
	kindsShow(t,
		kindsPart{"the whole story", productsFamilyGoes},
		kindsPart{"the birthday", productsBirthday},
		kindsPart{"consent taken back", productsConsentTakenBack},
		kindsPart{"the parent who goes", productsParentGoes},
		kindsPart{"a second child of the same name", productsSameName},
		kindsPart{"a parent signs in where a child is signed in", productsSharedTablet},
	)
}

// TestASchoolUsesALearningProduct runs a product for learning, with schools the staff set up and pupils who have no
// mailbox.
func TestASchoolUsesALearningProduct(t *testing.T) {
	t.Parallel()
	kindsShow(t,
		kindsPart{"the whole story", productsSchoolGoes},
		kindsPart{"a class at one moment on one network", productsClassAtOnce},
		kindsPart{"the rule for pupils and the one for teachers", productsTeachersAndPupils},
		kindsPart{"the end of the year", productsEndOfYear},
		kindsPart{"a pupil who changes school", productsChangesSchool},
	)
}

// TestColleaguesTalkWithoutNames runs a product where a company's people talk to each other and the company must not
// learn who is who.
func TestColleaguesTalkWithoutNames(t *testing.T) {
	t.Parallel()
	kindsShow(t,
		kindsPart{"the whole story", productsTalkGoes},
		kindsPart{"each role's view", productsRoles},
		kindsPart{"the times", productsTimes},
		kindsPart{"a copy of the database", productsCopy},
		kindsPart{"an address that proves for a second account", productsSecondAccount},
		kindsPart{"a new digest key", productsNewKey},
		kindsPart{"the company that asks the staff", productsAsksTheStaff},
	)
}

// TestAFounderGetsADomainLater follows a company from one personal address to its own domain, sign-in and look.
func TestAFounderGetsADomainLater(t *testing.T) {
	t.Parallel()
	kindsShow(t,
		kindsPart{"the whole story", productsFounderGoes},
		kindsPart{"the one who kept the old address", productsKeepsTheOldAddress},
		kindsPart{"the day of the switch", productsDayOfTheSwitch},
		kindsPart{"the swap while somebody signs in", productsSwapMeanwhile},
		kindsPart{"a sign-in that was made for one domain", productsSwapsWithASignInForOne},
		kindsPart{"the sale", productsSale},
	)
}

// TestACompanyWithItsOwnSignInAndDirectory runs a company that governs its people from its own systems.
func TestACompanyWithItsOwnSignInAndDirectory(t *testing.T) {
	t.Parallel()
	kindsShow(t,
		kindsPart{"the whole story", productsConnectsAll},
		kindsPart{"the day it is connected", productsConnectsInADay},
		kindsPart{"a joiner, a mover and a leaver", productsJoinMoveAndLeave},
		kindsPart{"the outage", productsPageIsDown},
		kindsPart{"the change of provider", productsChangesProvider},
		kindsPart{"a directory that is quiet for a week", productsDirectoryIsQuiet},
	)
}

// TestSomebodyIsInFiveCompanies has one person at five companies that ask five different things.
func TestSomebodyIsInFiveCompanies(t *testing.T) {
	t.Parallel()
	kindsShow(t,
		kindsPart{"one list, and a proof that serves two doors", productsFiveList},
		kindsPart{"two tabs in two companies", productsFiveTabs},
		kindsPart{"two companies' ways together", productsFiveTwoWays},
		kindsPart{"one company's address taken back", productsFiveTakenBack},
		kindsPart{"signed out of all", productsFiveSignsOut},
	)
}
