//go:build e2e

package ways

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// Alice's names, and the networks Delta opens to.
const (
	productsFiveOwn    = "alice@example.com"
	productsFiveWork   = "alice@acme.example"
	productsFiveFay    = "alice@fay.example"
	productsFiveGamma  = "alice@gamma.example"
	productsFiveNumber = "+447700900123"
	productsFiveOther  = "alice.park@example.net"
	productsFiveOffice = "203.0.113.0/24"
)

// productsFiveScene is Alice at five companies that ask five different things.
type productsFiveScene struct {
	w                             *World
	acme, beta, fay, delta, gamma *Company
	idp                           *CompanySignIn
	alice                         *Person
	laptop                        *Device
	passkey                       Key
}

// productsFiveSets brings Alice into all five companies, and then lets each ask for what it asks.
func productsFiveSets(t *testing.T) *productsFiveScene {
	t.Helper()
	w := New(t, Set("ways.merge_accounts", true))
	s := &productsFiveScene{w: w}
	s.acme = w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	s.beta = w.Company("Beta", w.Person("bo@example.org"))
	s.fay = w.Company("Fay Ltd", w.Person("fay@fay.example"), "fay.example")
	s.delta = w.Company("Delta", w.Person("dora@example.org"))
	s.gamma = w.Company("Gamma", w.Person("gil@gamma.example"), "gamma.example")

	s.alice = w.Person(productsFiveOwn, productsFiveWork, productsFiveFay, productsFiveGamma, productsFiveNumber)
	s.laptop = s.alice.SignUp()
	s.passkey = s.laptop.MakePasskey("Laptop")
	s.laptop.Add(s.alice.Code(productsFiveNumber))
	doorsJoins(s.acme.Admin(), s.laptop, productsFiveWork)
	doorsJoins(s.beta.Admin(), s.laptop, productsFiveOwn, doorsAsGuest)
	doorsJoins(s.fay.Admin(), s.laptop, productsFiveFay)
	doorsJoins(s.delta.Admin(), s.laptop, productsFiveOwn)
	doorsJoins(s.gamma.Admin(), s.laptop, productsFiveGamma)

	s.idp = s.acme.Admin().OwnSignIn(false)
	s.acme.Admin().SetRule(Members(Ways(pb.Way_WAY_COMPANY)), connectionPast(s.acme.Founder.Person))
	s.beta.Admin().SetRule(Guests(TwoSteps, func(r *pb.DoorRule) { r.VerifiedPhone = true }))
	s.fay.Admin().SetRule(Members(Ways(pb.Way_WAY_EMAIL_CODE)))
	s.delta.Founder.Network = "203.0.113.1"
	s.delta.Admin().SetRule(Members(From(productsFiveOffice)))
	kindsTakesBack(s.gamma, productsFiveGamma)
	w.Pass(codeEvery)
	return s
}

// companies are all five.
func (s *productsFiveScene) companies() []*Company {
	return []*Company{s.acme, s.beta, s.fay, s.delta, s.gamma}
}

// open are the four whose doors she can pass.
func (s *productsFiveScene) open() []*Company {
	return []*Company{s.acme, s.beta, s.fay, s.delta}
}

// enters is a new device of Alice's in her office, with the three proofs that open four doors.
func (s *productsFiveScene) enters(name string) *Device {
	s.w.T.Helper()
	s.w.Pass(codeEvery)
	d := s.alice.Device(name)
	d.Network = "203.0.113.7"
	d.SignIn(s.passkey)
	d.Prove(s.alice.Code(productsFiveFay))
	d.Prove(s.idp.Account(productsFiveWork))
	return d
}

// productsFiveLines are the entries of a list by company, as far as a company's door goes.
func productsFiveLines(d *Device) map[string][]any {
	d.w.T.Helper()
	lines := map[string][]any{}
	for id, one := range d.Opens() {
		lines[id] = []any{one.GetThrough(), one.GetPaused(), one.GetPausedReason(), inWords(one.GetSteps())}
	}
	return lines
}

// productsFiveList shows all five on one list, each with what it asks now, and counts the proofs.
func productsFiveList(t *testing.T) {
	s := productsFiveSets(t)
	w := s.w
	w.Pass(codeEvery)
	phone := s.alice.Device("Phone")
	phone.SignIn(s.passkey)

	// Her passkey is one proof. Beta is open by it, as her account has a phone number. The others say what they ask.
	list := phone.Opens()
	assert.Len(t, list, len(s.companies()))
	assert.Empty(t, list[s.beta.ID].GetSteps(), "Beta asks for nothing more")
	Asks(t, list[s.acme.ID].GetSteps(), pb.Way_WAY_COMPANY)
	Asks(t, list[s.fay.ID].GetSteps(), pb.Way_WAY_EMAIL_CODE)
	assert.True(t, nothingWouldDo(list[s.delta.ID].GetSteps()), "no proof opens Delta from here")
	assert.True(t, list[s.gamma.ID].GetPaused())
	assert.Equal(t, identity.PausedTakenBack, list[s.gamma.ID].GetPausedReason())
	phone.CannotEnter(s.delta, refusal.EntryNetwork)
	phone.CannotEnter(s.gamma, refusal.EntryAddressGone)

	// Two more proofs, and her office network, open the other three.
	phone.Network = "203.0.113.7"
	phone.Prove(s.alice.Code(productsFiveFay))
	phone.Prove(s.idp.Account(productsFiveWork))
	for _, c := range s.open() {
		phone.Enter(c)
	}
	w.Pass(12 * time.Hour)
	phone.Renew()
	for _, c := range s.open() {
		phone.Enter(c)
	}
}

// productsFiveTabs has two tabs in two companies at once.
func productsFiveTabs(t *testing.T) {
	s := productsFiveSets(t)
	phone := s.enters("Phone")
	atAcme, atBeta := phone.Enter(s.acme), phone.Enter(s.beta)
	for tab, c := range map[*Visit]*Company{atAcme: s.acme, atBeta: s.beta} {
		assert.Equal(t, c.ID, tab.Claims().Tenant)
		assert.True(t, s.w.Product.WouldServe(tab.Access, c.ID), "the token of %s serves it", c.Name)
	}
	assert.False(t, s.w.Product.WouldServe(atAcme.Access, s.beta.ID))
	assert.False(t, s.w.Product.WouldServe(atBeta.Access, s.acme.ID))

	// What she did at Beta and elsewhere is in no list of Acme's.
	admin := s.acme.Admin()
	productsSilent(t, "Acme's audit list", doorsAudit(admin, ""), s.beta.ID, s.fay.ID, productsFiveOwn, productsFiveFay)
	productsSilent(t, "Acme's address list", admin.addresses(), productsFiveOwn, productsFiveFay)
	productsSilent(t, "Beta's audit list", doorsAudit(s.beta.Admin(), ""), s.acme.ID, productsFiveWork)
}

// productsFiveTwoWays proves what two companies control, which opens her own space only where she has no other way.
func productsFiveTwoWays(t *testing.T) {
	s := productsFiveSets(t)
	w := s.w
	w.Pass(codeEvery)
	desk := s.alice.Device("Desk")
	alone := desk.SignIn(s.idp.Account(productsFiveWork))
	assert.Equal(t, pb.SessionOpens_SESSION_OPENS_TENANTS, alone.GetOpens())
	assert.Equal(t, []string{s.acme.ID}, doorsIDs(alone.GetTenants()))
	for _, c := range []*Company{s.beta, s.fay, s.delta, s.gamma} {
		assert.NotContains(t, strings.ToLower(inWords(alone)), strings.ToLower(c.Name))
	}
	desk.CannotEnter(s.beta, refusal.TenantNotMember)

	desk.Prove(s.alice.Code(productsFiveFay))
	both := Do(w, desk.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: desk.Refresh})
	desk.holds(both.GetAccessToken(), both.GetRefreshToken())
	assert.Equal(t, pb.SessionOpens_SESSION_OPENS_TENANTS, both.GetOpens(), "she has a passkey and her own address")

	// Nora has no way but the two companies' addresses.
	nora := w.Person("nora@acme.example", "nora@fay.example")
	first := nora.SignUp()
	first.Join(s.acme)
	doorsJoins(s.fay.Admin(), first, "nora@fay.example")
	w.Pass(codeEvery)
	hers := nora.Device("Desk")
	hers.SignIn(s.idp.Account("nora@acme.example"))
	hers.Prove(nora.Code("nora@fay.example"))
	opened := Do(w, hers.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: hers.Refresh})
	hers.holds(opened.GetAccessToken(), opened.GetRefreshToken())
	assert.Equal(t, pb.SessionOpens_SESSION_OPENS_ACCOUNT, opened.GetOpens(), "every way of hers is one of theirs")
}

// productsFiveTakenBack has Acme take its address back, and then joins her second account to this one.
func productsFiveTakenBack(t *testing.T) {
	s := productsFiveSets(t)
	w := s.w
	other := w.Person(productsFiveOther)
	doorsJoins(s.beta.Admin(), other.SignUp(), productsFiveOther, doorsAsGuest)
	phone := s.enters("Phone")
	before := productsFiveLines(phone)

	kindsTakesBack(s.acme, productsFiveWork)
	phone.Renew()
	after := productsFiveLines(phone)
	assert.Equal(t, true, after[s.acme.ID][1], "her place at Acme waits")
	phone.CannotEnter(s.acme, refusal.EntryAddressGone)
	for _, c := range []*Company{s.beta, s.fay, s.delta, s.gamma} {
		assert.Equal(t, before[c.ID], after[c.ID], "what her list says of %s", c.Name)
	}

	Do(w, s.laptop.MergeAccounts, &pb.MergeAccountsRequest{ProofId: mergeShows(s.laptop, other, productsFiveOther)})
	s.alice.NowReads(productsFiveOther)
	s.laptop.Renew()
	assert.Len(t, s.laptop.Opens(), len(s.companies()), "Beta is in the list once")
	s.beta.Admin().Place(s.alice)
}

// productsFiveSignsOut signs out of everything, which ends all five and their apps.
func productsFiveSignsOut(t *testing.T) {
	s := productsFiveSets(t)
	w := s.w
	atBeta := s.beta.Admin().AddApp("Plans", pb.AppKind_APP_KIND_OIDC, ToUser(s.alice.ID, "Viewer"))
	atFay := s.fay.Admin().AddApp("Rota", pb.AppKind_APP_KIND_OIDC, ToUser(s.alice.ID, "Viewer"))
	phone := s.enters("Phone")
	inBeta, inFay := phone.Open(atBeta), phone.Open(atFay)

	phone.Recently()
	Do(w, phone.SignOutEverywhere, &pb.SignOutEverywhereRequest{})
	w.Settle()
	for _, c := range s.companies() {
		_, refused := Try(w, phone.RefreshToken, phone.entering(c))
		assert.NotNil(t, refused, "%s is still open to her", c.Name)
	}
	phone.Over("signed_out_everywhere")
	s.laptop.Over("signed_out_everywhere")
	assert.Contains(t, atBeta.Told(), Notice{Session: inBeta.Session, User: s.alice.ID})
	assert.Contains(t, atFay.Told(), Notice{Session: inFay.Session, User: s.alice.ID})
}
