//go:build e2e

package ways

import (
	"slices"
	"testing"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

const (
	// productsFays is the domain that Fay's company gets first, and productsFaysNew the one it buys later.
	productsFays, productsFaysNew = "fay.example", "fay.test"

	productsFaysMark = "https://marks.example.com/fay.png"

	// productsLong is most of a year. Every session has run out by then, and the company's list still goes back to it.
	productsLong = 330 * Day
)

// productsColleague is somebody at Fay Ltd, on their laptop.
type productsColleague struct {
	*Device
	// user is the part before the "@" of every address of theirs, and own the address they came with.
	user, own string
	// work is the address the company gave them, by its first spelling. It is empty for whoever took none.
	work    string
	passkey *Passkey
}

// productsFounder is Fay Ltd: a company that Fay began without a domain, and three who work there.
type productsFounder struct {
	w                    *World
	company              *Company
	idp                  *CompanySignIn
	fay, dana, omar, eve *productsColleague
	// before is what Fay's account was on the day she began.
	before productsAccount
}

// newProductsFounder has Fay start her company, and the others join it on addresses of their own.
func newProductsFounder(t *testing.T) *productsFounder {
	w := New(t, Set("look.logo_hosts", []string{"marks.example.com"}))
	f := &productsFounder{w: w}
	laptop := w.Person("fay@example.com").SignUp()
	f.company = kindsFounded(laptop, "Fay Ltd")
	f.fay = productsHired(laptop, "fay")
	f.before = productsAccountOf(laptop)
	f.dana = productsHired(kindsJoins(f.company, w.Person("dana@example.net")), "dana")
	f.omar = productsHired(kindsJoins(f.company, w.Person("omar@example.net")), "omar")
	f.eve = productsHired(kindsJoins(f.company, w.Person("eve@example.org")), "eve")
	for _, one := range f.everybody() {
		one.Enter(f.company)
	}
	return f
}

// productsHired is somebody who has just come, with a passkey on their laptop.
func productsHired(d *Device, user string) *productsColleague {
	return &productsColleague{Device: d, user: user, own: d.Person.Names[0], passkey: d.MakePasskey("Laptop")}
}

// everybody is all four, and atWork are those who are at the company by an address it gave them.
func (f *productsFounder) everybody() []*productsColleague {
	return []*productsColleague{f.fay, f.dana, f.omar, f.eve}
}

func (f *productsFounder) atWork() []*productsColleague {
	return slices.DeleteFunc(f.everybody(), func(one *productsColleague) bool { return one.work == "" })
}

// goesOn checks that every session is open and is its holder's.
func (f *productsFounder) goesOn() {
	f.w.T.Helper()
	for _, one := range f.everybody() {
		one.Works()
	}
}

// account is somebody's account at the company's own provider, which asks everybody for two steps. It stays the same one
// there, whichever address it says.
func (f *productsFounder) account(one *productsColleague, address string) *Account {
	account := f.idp.Account(address)
	account.Subject, account.Strong = "u-"+one.work, true
	return account
}

// aYearOn lets most of a year go by. Nobody is signed in any more. Each comes back the way they came before, and is
// where they were.
func (f *productsFounder) aYearOn() {
	f.w.T.Helper()
	f.w.Pass(productsLong)
	for _, one := range f.everybody() {
		one.SignIn(one.passkey)
		if one.work != "" {
			one.Prove(f.account(one, one.work))
		}
		one.Enter(f.company)
	}
}

// productsStanding is where somebody stands: the session they are in, their names, and the address they are at the
// company by.
type productsStanding struct {
	session, through string
	names            []string
}

// standing is where each of them stands now.
func (f *productsFounder) standing() map[string]productsStanding {
	f.w.T.Helper()
	all := map[string]productsStanding{}
	for _, one := range f.everybody() {
		one.Renew()
		all[one.Person.ID] = productsStanding{
			session: doorsSession(one.Device), through: one.Opens()[f.company.ID].GetThrough(), names: signInNames(one.Device),
		}
	}
	return all
}

// getsADomain verifies the company's first domain. It changes nothing for anybody.
func (f *productsFounder) getsADomain() {
	w := f.w
	w.T.Helper()
	before := f.standing()
	f.company.Admin().Verify(productsFays)
	Equal(w.T, "where everybody stands on the day the company got a domain", f.standing(), before)
	for _, one := range f.everybody() {
		one.Enter(f.company)
	}
}

// givesOut offers everybody an address. Dana and Omar take theirs and move to it, as Fay does with her own. Eve leaves
// hers where it is.
func (f *productsFounder) givesOut() {
	w := f.w
	w.T.Helper()
	before := f.standing()
	admin := f.company.Admin()
	for _, one := range []*productsColleague{f.dana, f.omar, f.eve} {
		offered := kindsGives(admin, one.Person, one.user+"@"+productsFays)
		Equal(w.T, "whether "+offered.GetAddress()+" is only offered until it is taken", offered.GetOffered(), true)
	}
	f.fay.work = f.fay.user + "@" + productsFays
	Equal(w.T, "whether what she gives herself is only offered", kindsGives(admin, f.fay.Person, f.fay.work).GetOffered(), false)
	f.fay.Person.NowReads(f.fay.work)
	for _, one := range []*productsColleague{f.dana, f.omar} {
		one.work = one.user + "@" + productsFays
		kindsTakes(one.Device, one.work)
	}
	for _, one := range f.atWork() {
		one.Prove(one.Person.Code(one.work))
		kindsMoves(one.Device, f.company, one.work)
	}

	// All of it went on in the sessions they had, and each address is with the account it was meant for.
	after := f.standing()
	for _, one := range f.everybody() {
		Equal(w.T, "the session of "+one.user+" on the day of the addresses", after[one.Person.ID].session, before[one.Person.ID].session)
	}
	admin = f.company.Admin()
	for _, one := range f.atWork() {
		Equal(w.T, "who has "+one.work, admin.Sees(one.work).GetUserId(), one.Person.ID)
		Equal(w.T, "whether "+one.user+" still has the address they came with", kindsHolds(one.Device, one.own), true)
	}
	Equal(w.T, "the address that Eve is at the company by", admin.Place(f.eve.Person).GetThrough(), f.eve.own)
}

// connects has Fay connect the company's own sign-in and try it, for one of its domains or, where none is named, for
// every one.
func (f *productsFounder) connects(domain string) {
	w := f.w
	w.T.Helper()
	admin := f.company.Admin()
	f.idp = f.company.signIn(false)
	f.idp.Connection = Do(w, admin.SetSignInConnection,
		connectionSaving(f.idp, kindsDomain(admin, domain).GetId())).GetConnection()
	f.idp.tries(admin)
}

// asksEach has the door ask people on the company's addresses for its own sign-in, and everybody else for a passkey.
func (f *productsFounder) asksEach() *pb.SetTenantRuleResponse {
	f.w.T.Helper()
	passkey := Ways(pb.Way_WAY_PASSKEY)
	saved := f.company.Admin().SetRule(
		Members(passkey), Guests(passkey), kindsOurs(pb.Way_WAY_COMPANY), connectionPast(f.fay.Person))
	f.company.AtWork = f.account(f.fay, f.fay.work)
	return saved
}

// switches connects the company's own sign-in, has the door ask for it, and puts the mark there.
func (f *productsFounder) switches() {
	w := f.w
	w.T.Helper()
	f.connects("")
	saved := f.asksEach()
	Equal(w.T, "how many the rule leaves no way in",
		saved.GetMembersWithoutAWay()+saved.GetGuestsWithoutAWay()+saved.GetOthersWithoutAWay(), int32(0))
	Do(w, f.company.Admin().SetTenantLook, &pb.SetTenantLookRequest{
		TenantId: f.company.ID, Look: &pb.TenantLook{LogoUrl: productsFaysMark, Help: "Ask Fay, extension 7"},
	})
	f.looks(productsFays)

	// Dana and Omar have just shown their passkeys, which is not what the company asks of them any more.
	for _, one := range []*productsColleague{f.dana, f.omar} {
		one.Recently()
		Equal(w.T, "what "+one.user+" is asked for", kindsAsked(one.CannotEnter(f.company, refusal.EntryMoreProof).Steps()),
			[]pb.Way{pb.Way_WAY_COMPANY})
		one.Prove(f.account(one, one.work))
		one.Enter(f.company)
		Equal(w.T, "the ways that "+one.work+" leads to", signInWays(one.Device, one.work), []pb.Way{pb.Way_WAY_COMPANY})
	}
	f.eve.Recently()
	f.eve.Enter(f.company)
}

// looks checks what a page shows of the company, before anybody signs in and on somebody's own list.
func (f *productsFounder) looks(domain string) {
	w := f.w
	w.T.Helper()
	door := Do(w, f.dana.Person.Device("Kiosk").GetLook,
		&pb.GetLookRequest{Product: w.Product.ID, TenantId: f.company.ID}).GetLook().GetTenant()
	Equal(w.T, "the name, the domain and the mark on the door",
		[]string{door.GetName(), door.GetDomain(), door.GetLogoUrl()}, []string{f.company.Name, domain, productsFaysMark})
	listed := f.dana.Opens()[f.company.ID]
	Equal(w.T, "the domain and the mark on Dana's list",
		[]string{listed.GetDomain(), listed.GetLogoUrl()}, []string{domain, productsFaysMark})
}

// addsASpelling verifies the second domain and makes it another spelling of the first.
func (f *productsFounder) addsASpelling() {
	w := f.w
	w.T.Helper()
	f.company.Admin().Verify(productsFaysNew)
	admin := f.company.Admin()
	aliased := Do(w, admin.SetDomainAlias, kindsAlias(admin, productsFaysNew, productsFays))
	Equal(w.T, "how many accounts had one name on both", aliased.GetJoined(), int32(0))
	for _, one := range f.atWork() {
		one.Person.NowReads(one.user + "@" + productsFaysNew)
	}
	f.comeByEither(productsFays)
}

// swapping is the call that makes the second domain the main one.
func (f *productsFounder) swapping(admin *Visit) *pb.SetDomainAliasRequest {
	f.w.T.Helper()
	swap := kindsAlias(admin, productsFaysNew, productsFays)
	swap.Swap = true
	return swap
}

// swaps makes the second domain the main one. Everybody goes on in the session they had.
func (f *productsFounder) swaps() {
	w := f.w
	w.T.Helper()
	before := f.standing()
	admin := f.company.Admin()
	Do(w, admin.SetDomainAlias, f.swapping(admin))
	f.isSwapped(before)
}

// isSwapped checks that everybody is where they were before the swap, by the other spelling of their address.
func (f *productsFounder) isSwapped(before map[string]productsStanding) {
	w := f.w
	w.T.Helper()
	admin := f.company.Admin()
	Equal(w.T, "what the new main domain stands for", kindsDomain(admin, productsFaysNew).GetAliasOfDomainId(), "")
	Equal(w.T, "what the old one stands for",
		kindsDomain(admin, productsFays).GetAliasOfDomainId(), kindsDomain(admin, productsFaysNew).GetId())
	after := f.standing()
	for _, one := range f.everybody() {
		was, is := before[one.Person.ID], after[one.Person.ID]
		through := one.own
		if one.work != "" {
			through = one.user + "@" + productsFaysNew
		}
		Equal(w.T, "the session of "+one.user+" after the swap", is.session, was.session)
		Equal(w.T, "how many names "+one.user+" has after the swap", len(is.names), len(was.names))
		Equal(w.T, "the address that "+one.user+" is at the company by", is.through, through)
		Equal(w.T, "the same address on the company's list", admin.Place(one.Person).GetThrough(), through)
	}
	f.looks(productsFaysNew)
	f.comeByEither(productsFaysNew)
}

// comeByEither has everybody with an address of the company's come in on their phone by each spelling of it. Each is
// themselves, and is shown by the main one.
func (f *productsFounder) comeByEither(main string) {
	f.w.T.Helper()
	for _, one := range f.atWork() {
		phone := one.Person.Device("Phone")
		for _, domain := range []string{productsFays, productsFaysNew} {
			typed := one.user + "@" + domain
			phone.SignIn(f.account(one, typed))
			Equal(f.w.T, "the address in the token of whoever is "+typed+" at the provider",
				phone.Enter(f.company).Claims().Email, one.user+"@"+main)
		}
	}
}

// productsAccount is what somebody's account is without any company.
type productsAccount struct {
	id, address, name string
	names             []string
	passkeys          int
}

// productsAccountOf reads it. An address that is only offered, or that was taken back, is not theirs.
func productsAccountOf(d *Device) productsAccount {
	d.w.T.Helper()
	d.Renew()
	me := Do(d.w, d.GetCurrentUser, &pb.GetCurrentUserRequest{}).GetUser()
	account := productsAccount{
		id: me.GetId(), address: me.GetEmail(), name: me.GetName(), passkeys: len(doorsHerWays(d).GetPasskeys()),
	}
	for _, i := range d.identifiers() {
		if !i.GetOffered() && i.GetTakenBackAt() == nil {
			account.names = append(account.names, i.GetValue())
		}
	}
	slices.Sort(account.names)
	return account
}

// sells hands the company to Dana. Fay leaves, and has what she had before she began.
func (f *productsFounder) sells() {
	w := f.w
	w.T.Helper()
	handed := Do(w, f.company.Admin().TransferTenantOwnership,
		&pb.TransferTenantOwnershipRequest{TenantId: f.company.ID, UserId: f.dana.Person.ID})
	Equal(w.T, "what the two are now", []string{handed.GetOwner().GetRole(), handed.GetPreviousOwner().GetRole()},
		[]string{identity.RoleOwner, identity.RoleAdmin})
	left := Do(w, f.company.Admin().RemoveTenantMember,
		&pb.RemoveTenantMemberRequest{TenantId: f.company.ID, UserId: f.fay.Person.ID})
	Equal(w.T, "the addresses that go with her place", left.GetAddressesTakenBack(), int32(1))
	f.company.Founder, f.company.AtWork = f.dana.Device, f.account(f.dana, f.dana.work)

	f.fay.CannotEnter(f.company, refusal.TenantNotMember)
	Equal(w.T, "how many companies she is in", len(f.fay.Opens()), 0)
	Equal(w.T, "her account", productsAccountOf(f.fay.Device), f.before)

	admin := f.company.Admin()
	Equal(w.T, "who is at the company now", doorsRoles(admin), map[string]string{
		f.dana.Person.ID: identity.RoleOwner, f.omar.Person.ID: identity.RoleMember, f.eve.Person.ID: identity.RoleMember,
	})
	Equal(w.T, "who may come in on a day the sign-in is broken", admin.rule().GetBreakGlassUserIds(), []string{f.dana.Person.ID})
}

// productsFounderGoes is the whole story.
func productsFounderGoes(t *testing.T) {
	f := newProductsFounder(t)
	productsGoes(f.w, f.goesOn,
		f.aYearOn, f.getsADomain, f.givesOut, f.switches, f.addsASpelling, f.aYearOn, f.swaps, f.sells)

	// Dana reads how it came to be hers.
	fay, dana, omar := f.fay.Person, f.dana.Person, f.omar.Person
	productsTells(f.company.Admin(),
		productsLine{"domain_changed", fay}, productsLine{"address_given", dana}, productsLine{"address_given", omar},
		productsLine{"connection_changed", fay}, productsLine{"rule_changed", fay}, productsLine{"look_changed", fay},
		productsLine{"domain_changed", fay}, productsLine{"domain_changed", fay},
		productsLine{"tenant_ownership_transferred", dana}, productsLine{"member_changed", fay},
	)
}

// productsKeepsTheOldAddress is Eve's side of it. She never takes the address that is offered to her.
func productsKeepsTheOldAddress(t *testing.T) {
	f := newProductsFounder(t)
	w := f.w
	const hers = "eve@" + productsFays
	was := productsAccountOf(f.eve.Device)
	productsGoes(w, f.goesOn, f.getsADomain, f.givesOut, f.switches, f.addsASpelling, f.aYearOn, f.swaps)

	// It is still only offered. It opens nothing by either spelling, and nobody else is given it.
	Equal(t, "her account", productsAccountOf(f.eve.Device), was)
	reader := w.Person(hers, "eve@"+productsFaysNew)
	for _, name := range reader.Names {
		w.Pass(codeEvery) // The two are one address, and it gets one code a minute.
		reader.Device("Mail reader's").CannotSignIn(
			connect.CodeFailedPrecondition, refusal.ProofAddressOffered, reader.Code(name))
	}
	admin := f.company.Admin()
	Refused(w, admin.GiveAddress, &pb.GiveAddressRequest{TenantId: f.company.ID, UserId: f.omar.Person.ID, Address: hers},
		connect.CodeAlreadyExists, refusal.AddressHeld)

	// Where she signs in she is led to her passkey, and never to the company's page.
	if ways := signInWays(f.eve.Device, f.eve.own); !slices.Contains(ways, pb.Way_WAY_PASSKEY) || slices.Contains(ways, pb.Way_WAY_COMPANY) {
		t.Errorf("Eve's address must lead to her passkey and not to the company's sign-in, and leads to %v", ways)
	}
	tablet := f.eve.Person.Device("Tablet")
	tablet.SignIn(f.eve.Person.Code(f.eve.own))
	Equal(t, "what the door asks of her", kindsAsked(tablet.CannotEnter(f.company, refusal.EntryMoreProof).Steps()),
		[]pb.Way{pb.Way_WAY_PASSKEY})

	// A rule that takes nobody but people on the company's own addresses would shut out her, and only her. Fay sees that
	// before she saves it.
	Equal(t, "how many such a rule would shut out",
		f.company.Admin().TryRule(Members(doorsOwnAddresses)).GetMembersWithoutAWay(), int32(1))

	// The offer is withdrawn. Her place never hung on it.
	kindsTakesBack(f.company, hers)
	f.eve.Renew()
	f.eve.Enter(f.company)
	Equal(t, "her account once the offer is gone", productsAccountOf(f.eve.Device), was)
	w.Pass(codeEvery)
	next := w.Person("eve@" + productsFaysNew)
	Equal(t, "how many companies the next Eve is in", len(next.SignUp().Opens()), 0)
	if next.ID == f.eve.Person.ID {
		t.Error("the address that Eve never took opens her account")
	}
}

// productsDayOfTheSwitch is the day the door begins to ask for the company's own sign-in.
func productsDayOfTheSwitch(t *testing.T) {
	f := newProductsFounder(t)
	w := f.w
	productsGoes(w, f.goesOn, f.getsADomain, f.givesOut)
	f.connects("")

	// Fay looks first. Dana and Omar never used the new sign-in, and can, so the rule leaves nobody outside.
	danas, eves := doorsAt(f.dana.Device, f.company), doorsAt(f.eve.Device, f.company)
	passkey := Ways(pb.Way_WAY_PASSKEY)
	tried := f.company.Admin().TryRule(
		Members(passkey), Guests(passkey), kindsOurs(pb.Way_WAY_COMPANY), connectionPast(f.fay.Person))
	Equal(t, "how many the rule would leave no way in", tried.GetMembersWithoutAWay(), int32(0))
	f.dana.Renew()
	f.dana.Enter(f.company) // It was only tried.
	before := f.standing()
	f.asksEach()

	// Whoever is inside stays until their token ends, and nobody's session ends. The next time they come in they are
	// asked, each for their own.
	productsServes(danas)
	productsServes(eves)
	Equal(t, "where everybody stands after the switch", f.standing(), before)
	for _, one := range f.everybody() {
		Equal(t, "how many letters say that the door is closed to "+one.user,
			len(doorsLetters(w, one.own, "door_closed"))+len(doorsLetters(w, one.user+"@"+productsFays, "door_closed")), 0)
	}
	Equal(t, "what Dana is asked for", kindsAsked(f.dana.CannotEnter(f.company, refusal.EntryMoreProof).Steps()),
		[]pb.Way{pb.Way_WAY_COMPANY})
	f.eve.Enter(f.company)
	f.dana.Prove(f.account(f.dana, f.dana.work))
	f.dana.Enter(f.company)
	Equal(t, "whether Dana is in the session she had", doorsSession(f.dana.Device), before[f.dana.Person.ID].session)

	// Gil comes that afternoon, by an invitation to an address of their own. So a passkey is asked, as of Eve. Somebody
	// with an address of the company's and no account yet is led to its page.
	gil := kindsJoins(f.company, w.Person("gil@example.org"))
	Asks(t, gil.CannotEnter(f.company, refusal.EntryMoreProof).Steps(), pb.Way_WAY_PASSKEY)
	gil.Prove(gil.MakePasskey("Laptop"))
	gil.Enter(f.company)
	Equal(t, "the ways that an address nobody has yet leads to", signInWays(gil, "hana@"+productsFays),
		[]pb.Way{pb.Way_WAY_COMPANY})
}

// productsSwapMeanwhile swaps the two domains while Dana is on her way in by the old spelling, and Omar by the new one.
func productsSwapMeanwhile(t *testing.T) {
	f := newProductsFounder(t)
	w := f.w
	productsGoes(w, f.goesOn, f.getsADomain, f.givesOut, f.switches, f.addsASpelling)
	const signIn = pb.ProofUse_PROOF_USE_SIGN_IN
	before := f.standing()
	w.Pass(codeEvery)
	underWay := []*Proof{
		f.dana.Person.Device("Tablet").Begin(f.account(f.dana, "dana@"+productsFays), signIn),
		f.omar.Person.Device("Tablet").Begin(f.omar.Person.Code("omar@"+productsFaysNew), signIn),
	}
	admin := f.company.Admin()
	swap := f.swapping(admin)

	type outcome struct {
		account string
		refused *Refusal
	}
	came := AtOnce(w, 1+len(underWay), func(i int) outcome {
		if i == 0 {
			_, refused := Try(w, admin.SetDomainAlias, swap)
			return outcome{refused: refused}
		}
		in, refused := underWay[i-1].Try()
		return outcome{account: in.GetSignedIn().GetUser().GetId(), refused: refused}
	})
	for _, one := range came {
		if one.refused != nil {
			t.Fatalf("a swap and two who sign in must not hinder each other, and one was refused: %+v", one.refused)
		}
	}
	Equal(t, "the accounts that were opened", []string{came[1].account, came[2].account},
		[]string{f.dana.Person.ID, f.omar.Person.ID})
	f.isSwapped(before)
}

// productsSwapsWithASignInForOne is the company whose sign-in was made for its one domain. It is made again for every
// domain before the two can be swapped, and the door asks for a passkey until that is done.
func productsSwapsWithASignInForOne(t *testing.T) {
	f := newProductsFounder(t)
	w := f.w
	productsGoes(w, f.goesOn, f.getsADomain, f.givesOut)
	f.connects(productsFays)
	f.asksEach()
	for _, one := range f.atWork() {
		one.Renew()
		one.Prove(f.account(one, one.work))
	}
	f.addsASpelling() // The one sign-in speaks for both spellings.
	admin := f.company.Admin()
	Refused(w, admin.SetDomainAlias, f.swapping(admin), connect.CodeFailedPrecondition, refusal.DomainAliasInvalid)
	Refused(w, admin.RemoveSignInConnection,
		&pb.RemoveSignInConnectionRequest{TenantId: f.company.ID, ConnectionId: f.idp.Connection.GetId()},
		connect.CodeFailedPrecondition, refusal.ConnectionLastWayIn)

	admin.SetRule(func(r *pb.TenantRule) { r.Ours = nil })
	f.company.AtWork = nil
	Do(w, admin.RemoveSignInConnection,
		&pb.RemoveSignInConnectionRequest{TenantId: f.company.ID, ConnectionId: f.idp.Connection.GetId()})
	f.dana.Recently()
	f.dana.Enter(f.company)
	f.connects("")
	f.asksEach()
	Do(w, f.company.Admin().SetTenantLook,
		&pb.SetTenantLookRequest{TenantId: f.company.ID, Look: &pb.TenantLook{LogoUrl: productsFaysMark}})
	f.swaps()
}

// productsSale is the day the company is sold, and what is left of it to whoever sold it.
func productsSale(t *testing.T) {
	f := newProductsFounder(t)
	w := f.w
	productsGoes(w, f.goesOn, f.getsADomain, f.givesOut, f.switches)
	company := f.company
	phone := f.fay.Person.Device("Phone")
	phone.SignIn(f.account(f.fay, f.fay.work))
	phone.Enter(company)

	// Fay cannot walk out of a company that has no other owner, nor hand it to somebody who is not in it.
	admin := company.Admin()
	Refused(w, admin.RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: company.ID, UserId: f.fay.Person.ID},
		connect.CodeFailedPrecondition, refusal.MemberLastOwner)
	stranger := w.Person("mallory@example.org")
	stranger.SignUp()
	Refused(w, admin.TransferTenantOwnership,
		&pb.TransferTenantOwnershipRequest{TenantId: company.ID, UserId: stranger.ID},
		connect.CodeNotFound, refusal.RoleTargetUnknown)
	f.sells()

	// What was opened by the company's own sign-in alone is over. What she opened herself is not.
	phone.Over("way_taken_back")
	f.fay.Works()
	w.Pass(codeEvery)
	tablet := f.fay.Person.Device("Tablet")
	tablet.SignIn(f.fay.Person.Code(f.fay.own))
	tablet.SignIn(f.fay.passkey)
	Equal(t, "what else her account asks for before it opens", len(tablet.Session.GetOwnSteps()), 0)

	// Her address there goes to whoever comes next, who has nothing of hers.
	next := w.Person(f.fay.work)
	Equal(t, "how many companies the next one to have "+f.fay.work+" is in", len(next.SignUp().Opens()), 0)
	if next.ID == f.fay.Person.ID {
		t.Error("the address she left behind opens her account")
	}

	// The company is Dana's: she may do what only an owner may. Fay begins another one, by the address she always had.
	last := company.Admin()
	Do(w, last.SetSignInConnection, connectionSaving(f.idp, kindsDomain(last, productsFays).GetId()))
	f.fay.Recently()
	again := kindsFounded(f.fay.Device, "Fay Again Ltd")
	Equal(t, "the address she has her next company by", f.fay.Opens()[again.ID].GetThrough(), f.fay.own)
}
