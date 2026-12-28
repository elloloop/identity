//go:build e2e

package ways

import (
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// TestAFounderRunsACompanyWithNoDomain starts, rules and fills a company that has no domain.
func TestAFounderRunsACompanyWithNoDomain(t *testing.T) {
	t.Parallel()
	kindsShow(t,
		kindsPart{"it is started, ruled, filled and handed on", kindsNoDomain},
		kindsPart{"a product whose people make no companies", kindsNotMadeHere},
		kindsPart{"a child makes none", kindsNotByAChild},
		kindsPart{"an account that a company made makes none", kindsNotByAMadeAccount},
		kindsPart{"one person makes no more than the product lets them", kindsNotSoMany},
	)
}

func kindsNoDomain(t *testing.T) {
	w := New(t)
	const hers = "fay@example.com"

	// Fay comes in with Google and names a company. She owns it by the address she came with, and has given no domain.
	fay := w.Person(hers)
	laptop := fay.Device("Laptop")
	laptop.SignUp(w.Provider("google").Account(hers))
	company := kindsFounded(laptop, "Fay Ltd")
	listed := laptop.Opens()
	Equal(t, "how many companies she has once she asked twice for one", len(listed), 1)
	Equal(t, "her role there", listed[company.ID].GetRole(), identity.RoleOwner)
	Equal(t, "the address she belongs by", listed[company.ID].GetThrough(), hers)
	laptop.MakePasskey("Laptop")
	Equal(t, "the domains of a company that never named one", len(company.Admin().domains()), 0)

	// Everybody needs two steps. Her passkey is both.
	company.Admin().SetRule(Members(TwoSteps), Guests(TwoSteps))

	// People join by addresses of three kinds, and prove each. The door then asks them for the second step.
	dana, alice := w.Person("dana@beta.example"), w.Person("alice@example.com")
	omar := w.Person("+447700900123", "omar@example.net")
	devices := map[string]*Device{}
	for _, who := range []*Person{dana, alice, omar} {
		d := kindsJoins(company, who)
		address := who.Names[len(who.Names)-1]
		devices[address] = d
		Asks(t, d.CannotEnter(company, refusal.EntryMoreProof).Steps(), pb.Way_WAY_PASSKEY)
		d.Prove(d.MakePasskey("Phone"))
		d.Enter(company)
		Equal(t, "the address that "+address+" belongs by", company.Admin().Place(who).GetThrough(), address)
	}

	// None of the addresses is the company's. It has nothing to list and nothing to take back.
	Equal(t, "the addresses a company without a domain lists", len(company.Admin().addresses()), 0)
	admin := company.Admin()
	Refused(w, admin.TakeBackAddress,
		&pb.TakeBackAddressRequest{TenantId: company.ID, Address: alice.Names[0], ClientRequestId: "take-back-1"},
		connect.CodeFailedPrecondition, refusal.TakeBackNotOurs)
	removed := Do(w, admin.RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: company.ID, UserId: alice.ID})
	Equal(t, "the addresses that went with Alice's place", removed.GetAddressesTakenBack(), int32(0))
	alices := devices[alice.Names[0]]
	alices.CannotEnter(company, refusal.TenantNotMember)
	Equal(t, "whether her address is hers still", kindsHolds(alices, alice.Names[0]), true)
	alices.Works()

	// A rule about the company's own addresses would keep everybody out, and nobody joins by a domain that is not there.
	admin.CannotSetRule(refusal.RuleCallerShutOut, Members(doorsOwnAddresses))
	Equal(t, "the companies Alice may join by a domain",
		len(Do(w, alices.ListJoinableTenants, &pb.ListJoinableTenantsRequest{}).GetTenants()), 0)
	Refused(w, alices.JoinTenantByDomain, &pb.JoinTenantByDomainRequest{TenantId: company.ID},
		connect.CodePermissionDenied, refusal.DomainJoinNotOffered)

	// She hands the company on to Dana, and leaves.
	handed := Do(w, company.Admin().TransferTenantOwnership,
		&pb.TransferTenantOwnershipRequest{TenantId: company.ID, UserId: dana.ID})
	Equal(t, "the role of whoever has it now", handed.GetOwner().GetRole(), identity.RoleOwner)
	Equal(t, "the role of whoever had it", handed.GetPreviousOwner().GetRole(), identity.RoleAdmin)
	Do(w, company.Admin().RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: company.ID, UserId: fay.ID})
	laptop.CannotEnter(company, refusal.TenantNotMember)
	Equal(t, "how many companies Fay has once she left", len(laptop.Opens()), 0)
	company.Founder = devices[dana.Names[0]]
	last := company.Admin()
	Equal(t, "what Dana's token says she is", last.Claims().TenantRole, identity.RoleOwner)
	Equal(t, "who is in the company at the end", doorsRoles(last), map[string]string{
		dana.ID: identity.RoleOwner, omar.ID: identity.RoleMember,
	})
	last.Audited("tenant_ownership_transferred", dana, func(line *pb.TenantAuditEvent) {
		Equal(t, "who handed the company on, as the list has it", line.GetActorUserId(), fay.ID)
	})
}

func kindsNotMadeHere(t *testing.T) {
	w := New(t, Set("ways.companies", "staff"))
	laptop := w.Person("fay@example.com").SignUp()
	Refused(w, laptop.CreateTenant, &pb.CreateTenantRequest{Name: "Fay Ltd", ClientRequestId: "make-1"},
		connect.CodePermissionDenied, refusal.TenantNotMadeHere)
	Equal(t, "the companies of somebody who may make none", len(laptop.Opens()), 0)
	laptop.Works()
}

func kindsNotByAChild(t *testing.T) {
	w := New(t,
		Host(func(c *identityserver.Config) { c.AgeGateEnabled = true }),
		Set("ways.default_rule", map[string]any{
			"members":  map[string]any{"ways": []string{identity.WayPasskey}},
			"children": map[string]any{"ways": []string{identity.WayPassword, identity.WayPasskey}},
		}))
	family := productParent(w, "pat@example.com")
	robin := family.child("robin")
	before := len(robin.Opens())
	Refused(w, robin.CreateTenant, &pb.CreateTenantRequest{Name: "Robin's", ClientRequestId: "make-1"},
		connect.CodePermissionDenied, refusal.CallerIsChild)
	Equal(t, "the companies of a child who asked for one", len(robin.Opens()), before)
}

func kindsNotByAMadeAccount(t *testing.T) {
	w := New(t, attackedMayMakeAccounts()...)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	lena := kindsMakes(acme, "lena")
	phone := lena.Device("Phone")
	kindsSetsUp(phone, kindsSetUp(lena.token, "", "Four slow herons wade! 7"))
	Refused(w, phone.CreateTenant, &pb.CreateTenantRequest{Name: "Lena's", ClientRequestId: "make-1"},
		connect.CodePermissionDenied, refusal.TenantNotMadeHere)
	Equal(t, "how many companies a made account is in", len(phone.Opens()), 1)
}

func kindsNotSoMany(t *testing.T) {
	const most = 2
	w := New(t, Host(func(c *identityserver.Config) { c.SelfServiceTenantsMaxPerUser = most }))
	laptop := w.Person("fay@example.com").SignUp()
	first := kindsFounded(laptop, "Fay Ltd")
	kindsFounded(laptop, "Fay and Sons")
	Refused(w, laptop.CreateTenant, &pb.CreateTenantRequest{Name: "Fay Abroad", ClientRequestId: "make-3"},
		connect.CodeResourceExhausted, refusal.TenantTooManyMade)
	Equal(t, "how many companies she made", len(laptop.Opens()), most)
	laptop.Enter(first)
}

// TestAFounderGivesOutAddressesOnANewDomain offers each member an address on a domain the company added later. It
// signs in only once its holder takes it.
func TestAFounderGivesOutAddressesOnANewDomain(t *testing.T) {
	t.Parallel()
	kindsShow(t,
		kindsPart{"offered, taken, declined, withdrawn and taken back", kindsGivesOut},
		kindsPart{"an address that is not the company's to give", kindsGivesNot},
		kindsPart{"the place moves with it", kindsGivesWithThePlace},
		kindsPart{"to an account the company made", kindsGivesToMade},
	)
}

func kindsGivesOut(t *testing.T) {
	w := New(t)
	const private, work = "alice@example.com", "alice@fay.example"
	fay, alice, dana := w.Person("fay@example.com", "fay@fay.example"), w.Person(private), w.Person("dana@beta.example")
	company := w.Company("Fay Ltd", fay)
	laptop, danas := kindsJoins(company, alice), kindsJoins(company, dana)
	company.Admin().Verify("fay.example")

	// Fay is the admin who gives and the holder who takes. She has hers at once.
	own := kindsGives(company.Admin(), fay, "fay@fay.example")
	Equal(t, "whether the address she gave herself waits to be taken", own.GetOffered(), false)
	Equal(t, "whether she has it", kindsHolds(company.Founder, "fay@fay.example"), true)

	// Alice is offered one. She is told where she belongs, and nothing is sent to the new address. Giving it twice is
	// giving it once.
	offer := kindsGives(company.Admin(), alice, work)
	Equal(t, "whether Alice's waits to be taken", offer.GetOffered(), true)
	Equal(t, "whether she belongs by it already", offer.GetIsMember(), false)
	Equal(t, "what giving it again answers", kindsGives(company.Admin(), alice, work), offer)
	Equal(t, "how often listeners heard of the offer", kindsHeard(w, "address.offered", work), 1)
	Equal(t, "the letters that tell her", signInTold(w, private, "address_offered", work), 1)
	Equal(t, "the letters to an address that nobody took", len(w.Post.To(work)), 0)
	laptop.Renew()
	Equal(t, "whether her own list has it as an offer", laptop.Has(work).GetOffered(), true)

	// Until she takes it, whoever reads its mail opens nothing of hers.
	taker := w.Person(work)
	taker.Device("Mail reader's").CannotSignIn(connect.CodeFailedPrecondition, refusal.ProofAddressOffered, taker.Code(work))
	w.Pass(codeEvery)

	// She takes it. It opens the company for her, and by itself nothing that is hers alone.
	kindsTakes(laptop, work)
	Equal(t, "how often listeners heard that it was taken", kindsHeard(w, "address.given", work), 1)
	phone := alice.Device("Phone")
	Equal(t, "what a session opens that the company's address signed in",
		phone.SignIn(alice.Code(work)).GetOpens(), pb.SessionOpens_SESSION_OPENS_TENANTS)
	Refused(w, phone.Enter(company).ListIdentifiers, &pb.ListIdentifiersRequest{},
		connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
	Equal(t, "whose account it is", company.Admin().Place(alice).GetAccountKind(), pb.AccountKind_ACCOUNT_KIND_PERSONAL)

	// The company's list tells the one that was taken from the one that waits. An offer is withdrawn as an address is
	// taken back, and it can be declined.
	const danasWork = "dana@fay.example"
	kindsGives(company.Admin(), dana, danasWork)
	admin := company.Admin()
	Equal(t, "whether the list has Alice's as an offer", admin.Sees(work).GetOffered(), false)
	Equal(t, "whether the list has Dana's as an offer", admin.Sees(danasWork).GetOffered(), true)
	Equal(t, "what withdrawing an offer ended", kindsTakesBack(company, danasWork), &pb.TakeBackAddressResponse{})
	withdrawn := danas.Has(danasWork)
	Equal(t, "whether Dana's list says that an offer was taken back", withdrawn.GetTakenBackAt() != nil, true)
	Equal(t, "whether it still is an offer", withdrawn.GetOffered(), false)
	w.Pass(time.Second)
	kindsGives(company.Admin(), dana, danasWork)
	danas.Recently()
	Do(w, danas.RemoveIdentifier, signInRemoving(danas, danasWork))
	Equal(t, "whether Dana has an offer that she declined", danas.Has(danasWork) != nil, false)
	Equal(t, "whether the company lists it", company.Admin().Sees(danasWork) != nil, false)
	danas.Enter(company)

	// Fay takes Alice's back. What it alone opened is over, and Alice belongs by her own address, as she always did.
	kindsTakesBack(company, work)
	phone.Over("way_taken_back")
	laptop.Enter(company)
	Equal(t, "the address Alice belongs by", company.Admin().Place(alice).GetThrough(), private)
	Equal(t, "whether she may use the one that was taken back", kindsHolds(laptop, work), false)
	Equal(t, "how often listeners heard that it was taken back", kindsHeard(w, "address.taken_back", work), 1)
}

func kindsGivesNot(t *testing.T) {
	w := New(t)
	const lees = "lee@fay.example"
	lee := w.Person(lees).SignUp() // Before the company came to the domain.
	alice, dana := w.Person("alice@example.com"), w.Person("dana@example.org")
	company := w.Company("Fay Ltd", w.Person("fay@example.com"))
	w.Company("Beta", w.Person("carol@beta.example"), "beta.example")
	laptop := kindsJoins(company, alice)
	kindsJoins(company, dana)
	company.Admin().Verify("fay.example")
	const offered = "team@fay.example"
	kindsGives(company.Admin(), dana, offered)

	admin := company.Admin()
	had := attackedHolds(laptop)
	for _, not := range []struct {
		to      *Person
		address string
		code    connect.Code
		reason  refusal.Reason
	}{
		{alice, "alice@gamma.example", connect.CodeFailedPrecondition, refusal.AddressNotOurs},
		{alice, "alice@beta.example", connect.CodeFailedPrecondition, refusal.AddressNotOurs},
		{alice, lees, connect.CodeAlreadyExists, refusal.AddressHeld},
		{alice, offered, connect.CodeAlreadyExists, refusal.AddressHeld},
		{lee.Person, "lee.new@fay.example", connect.CodeNotFound, refusal.AddressTargetUnknown},
	} {
		Refused(w, admin.GiveAddress,
			&pb.GiveAddressRequest{TenantId: company.ID, UserId: not.to.ID, Address: not.address}, not.code, not.reason)
	}
	Equal(t, "what Alice has after all that was not given to her", attackedHolds(laptop), had)
	Equal(t, "whether the stranger has his address still", kindsHolds(lee, lees), true)
	Equal(t, "whether Dana's offer stands", admin.Sees(offered).GetOffered(), true)
}

func kindsGivesWithThePlace(t *testing.T) {
	w := New(t)
	const private, work = "omar@example.net", "omar@fay.example"
	company := w.Company("Fay Ltd", w.Person("fay@example.com"))
	omar := w.Person(private)
	laptop := kindsJoins(company, omar)
	company.Admin().Verify("fay.example")
	Do(w, company.Admin().GiveAddress, &pb.GiveAddressRequest{
		TenantId: company.ID, UserId: omar.ID, Address: work, MovePlace: true,
	})
	Equal(t, "the address he belongs by until he takes the new one", company.Admin().Place(omar).GetThrough(), private)

	// The company spoke for its domain, and he for himself. Nobody asks for a code to it: somebody who is given an address
	// may have no mailbox there.
	kindsTakes(laptop, work)
	Equal(t, "the address he belongs by once he took it", company.Admin().Place(omar).GetThrough(), work)
	Equal(t, "the address in his token", laptop.Enter(company).Claims().Email, work)
	Equal(t, "whether his own address is still his", kindsHolds(laptop, private), true)
}

func kindsGivesToMade(t *testing.T) {
	w := New(t, attackedMayMakeAccounts()...)
	const more = "lena.park@acme.example"
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	carols := attackMember(acme, "carol@example.com", identity.RoleAdmin, identity.DutyPeople)
	lena := kindsMakes(acme, "lena")
	phone := lena.Device("Phone")
	kindsSetsUp(phone, kindsSetUp(lena.token, "", "Four slow herons wade! 7"))

	// An address on a made account is a way in to it. So it is given by the same people who may reset the account. She
	// reads mail at her name, so she may be an admin.
	lena.Device("Desk").SignIn(lena.Code(lena.name))
	doorsGivesRole(acme.Admin(), lena.Person, identity.RoleAdmin)
	Refused(w, doorsAt(carols, acme).GiveAddress,
		&pb.GiveAddressRequest{TenantId: acme.ID, UserId: lena.ID, Address: more},
		connect.CodePermissionDenied, refusal.NamedAboveCaller)
	Equal(t, "whether she has what an admin below her gave", acme.Admin().Sees(more) != nil, false)

	// The account is the company's, so there is nobody to ask first.
	given := kindsGives(acme.Admin(), lena.Person, more)
	Equal(t, "whether it waits to be taken", given.GetOffered(), false)
	Equal(t, "whose account it is", given.GetAccountKind(), pb.AccountKind_ACCOUNT_KIND_MANAGED)
	Equal(t, "what giving it again answers", kindsGives(acme.Admin(), lena.Person, more), given)
	Equal(t, "how often listeners heard of it", kindsHeard(w, "address.given", more), 1)
	lena.NowReads(more)
	lena.Device("Tablet").SignIn(lena.Code(more))
}

// TestAMemberMovesToTheCompanysAddressAndBack changes the address somebody belongs to a company by, in both
// directions.
func TestAMemberMovesToTheCompanysAddressAndBack(t *testing.T) {
	t.Parallel()
	kindsShow(t,
		kindsPart{"to the company's address and back", kindsMovesAndBack},
		kindsPart{"the address goes while the place hangs on it", kindsMovesFromWhatWent},
		kindsPart{"a company that keeps everybody to one address", kindsMovesNot},
		kindsPart{"somebody the directory manages", kindsMovesFromTheDirectory},
	)
}

func kindsMovesAndBack(t *testing.T) {
	w := New(t)
	const own, work, alicesOwn, alicesWork = "fay@example.com", "fay@fay.example", "alice@example.com", "alice@fay.example"
	fay, alice := w.Person(own, work), w.Person(alicesOwn, alicesWork)
	company := w.Company("Fay Ltd", fay)
	laptop, desk := kindsJoins(company, alice), company.Founder
	company.Admin().Verify("fay.example")
	board := company.Admin().AddApp("Board", pb.AppKind_APP_KIND_OIDC)
	kindsGives(company.Admin(), fay, work)

	// A place hangs on an address of one's own. Hers counts by the company's word, so nobody asks her for a code to it.
	Refused(w, desk.SetMembershipAddress,
		&pb.SetMembershipAddressRequest{TenantId: company.ID, IdentifierId: laptop.Has(alicesOwn).GetId()},
		connect.CodeFailedPrecondition, refusal.PlaceAddressNotOwn)

	// Fay is the last owner, and moves. Whatever the company and its apps are told from now on has the new address. A
	// visit that began before goes on.
	before := desk.Enter(company)
	Equal(t, "the address in her token before", before.Claims().Email, own)
	kindsMoves(desk, company, work)
	Equal(t, "the address in her token after", desk.Enter(company).Claims().Email, work)
	Equal(t, "the address the company's app is told", desk.Open(board).Address, work)
	Do(w, before.ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: company.ID})
	company.Admin().Audited("member_changed", fay, func(line *pb.TenantAuditEvent) {
		Equal(t, "who moved her, as the list has it", line.GetActorUserId(), fay.ID)
	})

	// Alice keeps hers, which the rule allows.
	Equal(t, "the address in Alice's token", laptop.Enter(company).Claims().Email, alicesOwn)

	// The company wants its own addresses from now on. The try counts her, and the door sends her to get one.
	tried := company.Admin().TryRule(Members(doorsOwnAddresses))
	Equal(t, "the members a rule would shut out", tried.GetMembersWithoutAWay(), int32(1))
	company.Admin().SetRule(Members(doorsOwnAddresses))
	laptop.CannotEnter(company, refusal.EntryAddressGone)
	kindsGives(company.Admin(), alice, alicesWork)
	kindsTakes(laptop, alicesWork)
	laptop.Prove(alice.Code(alicesWork))
	kindsMoves(laptop, company, alicesWork)
	Equal(t, "the address in her token once she moved", laptop.Enter(company).Claims().Email, alicesWork)

	// Nobody goes back while the rule takes only the company's. Both do once it takes any.
	for _, d := range []*Device{desk, laptop} {
		Refused(w, d.SetMembershipAddress, kindsMoveTo(d, company, d.Person.Names[0]),
			connect.CodeFailedPrecondition, refusal.PlaceAddressNotTaken)
	}
	company.Admin().SetRule(Members(func(d *pb.DoorRule) { d.Address = pb.AddressRule_ADDRESS_RULE_ANY }))
	for _, d := range []*Device{desk, laptop} {
		kindsMoves(d, company, d.Person.Names[0])
		Equal(t, "the address in a token once its holder moved back", d.Enter(company).Claims().Email, d.Person.Names[0])
	}
}

func kindsMovesFromWhatWent(t *testing.T) {
	w := New(t)
	const own, work = "alice@example.com", "alice@acme.example"
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	alice := w.Person(own, work)
	laptop := alice.SignUp()
	doorsJoins(acme.Admin(), laptop, work)

	// The place waits. It does not go over to her other address by itself.
	kindsTakesBack(acme, work)
	place := acme.Admin().Place(alice)
	Equal(t, "what became of her place", place.GetStatus(), identity.PlacePaused)
	Equal(t, "why", place.GetPausedReason(), identity.PausedTakenBack)
	laptop.CannotEnter(acme, refusal.EntryAddressGone)

	// She says by which address she would come back. That is a question to the company, and it says yes.
	Do(w, laptop.SetMembershipAddress, kindsMoveTo(laptop, acme, own))
	Equal(t, "the address she asks to come back by", acme.Admin().Place(alice).GetAskedThrough(), own)
	laptop.CannotEnter(acme, refusal.EntryAddressGone)
	Do(w, acme.Admin().RestoreTenantMember, &pb.RestoreTenantMemberRequest{TenantId: acme.ID, UserId: alice.ID})
	laptop.Again()
	Equal(t, "the address in her token once she is back", laptop.Enter(acme).Claims().Email, own)
	Equal(t, "whether the company still waits for an answer", acme.Admin().Place(alice).GetAskedThrough(), "")
}

func kindsMovesNot(t *testing.T) {
	w := New(t)
	const own, work = "fay@example.com", "fay@fay.example"
	alice := w.Person("alice@example.com", "alice@fay.example")
	fay := w.Person(own, work)
	company := w.Company("Fay Ltd", fay)
	laptop, desk := kindsJoins(company, alice), company.Founder
	company.Admin().Verify("fay.example")
	w.Pass(codeEvery)
	desk.Recently()
	desk.Add(fay.Code(work))
	kindsMoves(desk, company, work)
	company.Admin().SetRule(Members(func(d *pb.DoorRule) {
		d.Address = pb.AddressRule_ADDRESS_RULE_THE_ONE_THEY_BELONG_BY
	}))

	laptop.Recently()
	laptop.Add(alice.Code("alice@fay.example"))
	Refused(w, laptop.SetMembershipAddress, kindsMoveTo(laptop, company, "alice@fay.example"),
		connect.CodeFailedPrecondition, refusal.PlaceAddressFixed)

	// An owner who took back the very address they belong by is held to it no longer. Nobody else could say yes to them.
	kindsTakesBack(company, work)
	desk.CannotEnter(company, refusal.EntryAddressGone)
	Do(w, desk.SetMembershipAddress, kindsMoveTo(desk, company, own))
	Equal(t, "the address of the last owner once theirs was gone", desk.Enter(company).Claims().Email, own)
}

func kindsMovesFromTheDirectory(t *testing.T) {
	w := New(t)
	const own, work = "alice@example.com", "alice@acme.example"
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	alice := w.Person(own, work)
	laptop := alice.SignUp()
	doorsJoins(acme.Admin(), laptop, work)
	directory := acme.Admin().ConnectDirectory(Okta)
	listed := Listed{ExternalID: "7", Address: work, Name: "Alice Park", Active: true}
	directory.Sends(listed)

	// It says who is in the company, and not by which of their addresses. She moves, and it goes on speaking for her.
	kindsMoves(laptop, acme, own)
	directory.Sends(listed)
	Equal(t, "the address she belongs by once the directory sent her again", laptop.Enter(acme).Claims().Email, own)
	listed.Active = false
	directory.Sends(listed)
	laptop.CannotEnter(acme, refusal.TenantNotMember)
	listed.Active = true
	directory.Sends(listed)
	laptop.Again()
	Equal(t, "the address she belongs by once she was switched on again", laptop.Enter(acme).Claims().Email, own)
}

// TestACompanyAddsAnAliasDomain makes a second domain another spelling of the first: one name on either is one
// address.
func TestACompanyAddsAnAliasDomain(t *testing.T) {
	t.Parallel()
	kindsShow(t,
		kindsPart{"one name on either is one address", kindsAliases},
		kindsPart{"a company sign-in and a directory that say the other spelling", kindsAliasElsewhere},
		kindsPart{"the two are swapped, and it is ended", kindsAliasSwapped},
		kindsPart{"what cannot be an alias", kindsAliasNot},
		kindsPart{"while somebody signs up with the other spelling", kindsAliasMeanwhile},
	)
}

// kindsAlias asks for one of a company's domains to stand for another. An empty other ends that.
func kindsAlias(admin *Visit, domain, other string) *pb.SetDomainAliasRequest {
	admin.w.T.Helper()
	return &pb.SetDomainAliasRequest{
		TenantId: admin.Company.ID, DomainId: kindsDomain(admin, domain).GetId(), AliasOfDomainId: kindsDomain(admin, other).GetId(),
	}
}

func kindsAliases(t *testing.T) {
	w := New(t)
	const domain, second, private = "acme.example", "acme.test", "alice@example.com"
	const work, spelled = "alice@acme.example", "alice@acme.test"
	acme := w.Company("Acme", w.Person("bob@acme.example"), domain, second)
	beta := w.Company("Beta", w.Person("erin@beta.example"), "beta.example")
	alice, carol := w.Person(private, work), w.Person("carol@acme.example", "carol@acme.test")
	laptop, carols := alice.SignUp(), carol.SignUp()
	laptop.Add(alice.Code(work))
	laptop.Join(acme)
	carols.Add(carol.Code("carol@acme.test"))
	stays, goes := w.Person("lee@acme.example").SignUp(), w.Person("lee@acme.test").SignUp()

	// Two people have one name. It is named, and nothing is changed: neither for them nor for Carol, who has both of hers.
	admin := acme.Admin()
	refused := Refused(w, admin.SetDomainAlias, kindsAlias(admin, second, domain),
		connect.CodeFailedPrecondition, refusal.DomainAliasNamesHeld)
	named, _ := refused.Detail.(*pb.DomainAliasRefusedDetails)
	Equal(t, "the names that two people have", named.GetAddresses(), []string{"lee@acme.test"})
	Equal(t, "what the domain stands for", kindsDomain(admin, second).GetAliasOfDomainId(), "")
	Equal(t, "Carol's names", signInNames(carols), []string{"carol@acme.example", "carol@acme.test"})

	// One of the two is taken back, and it goes through. Whoever had one name on both has it once.
	kindsTakesBack(acme, "lee@acme.test")
	signInNothingLeft(goes) // Nothing else opened that account, so it was closed.
	admin = acme.Admin()
	aliased := Do(w, admin.SetDomainAlias, kindsAlias(admin, second, domain))
	Equal(t, "what the domain stands for", aliased.GetDomain().GetAliasOfDomainId(), kindsDomain(admin, domain).GetId())
	Equal(t, "how many accounts had one name on both", aliased.GetJoined(), int32(1))
	again := Do(w, admin.SetDomainAlias, kindsAlias(admin, second, domain))
	Equal(t, "what asking twice answers", again.GetDomain(), aliased.GetDomain())
	Equal(t, "how many names Carol has now", len(signInNames(carols)), 1)
	stays.Works()

	// Nobody ever added the other spelling. The code goes where Alice types it, and she is in her account, at Acme. So is
	// Carol by either of hers.
	w.Pass(codeEvery)
	alice.NowReads(spelled)
	tablet := alice.Device("Tablet")
	tablet.SignIn(alice.Code(spelled))
	tablet.Enter(acme)
	for _, name := range carol.Names {
		w.Pass(codeEvery)
		carol.Device("Phone").SignIn(carol.Code(name))
	}

	// Beta invites the spelling it knows her by. It is hers, and she still has one name at Acme.
	laptop.Renew()
	had := signInNames(laptop)
	doorsJoins(beta.Admin(), laptop, spelled)
	Equal(t, "her names once she took an invitation to the other spelling", signInNames(laptop), had)
	laptop.Enter(beta)

	// What is taken back by one spelling is gone by both, whichever is named.
	kindsTakesBack(acme, work)
	kindsTakesBack(acme, "carol@acme.test")
	tablet.Over("way_taken_back")
	laptop.CannotEnter(acme, refusal.EntryAddressGone)
	laptop.CannotEnter(beta, refusal.EntryAddressGone)
	Equal(t, "whether she has the address that was named", kindsHolds(laptop, work), false)
	w.Pass(codeEvery)
	for _, address := range []string{spelled, "carol@acme.example"} {
		next := w.Person(address)
		Equal(t, "the companies of whoever has "+address+" next", len(next.SignUp().Opens()), 0)
	}
}

func kindsAliasElsewhere(t *testing.T) {
	w := New(t)
	const domain, second, spelled = "acme.example", "acme.test", "alice@acme.test"
	acme := w.Company("Acme", w.Person("bob@acme.example"), domain, second)
	alice := w.Person("alice@example.com", "alice@acme.example")
	laptop := alice.SignUp()
	laptop.Add(alice.Code("alice@acme.example"))
	laptop.Join(acme)
	admin := acme.Admin()
	Do(w, admin.SetDomainAlias, kindsAlias(admin, second, domain))

	// The company's own sign-in says the spelling its people use now. It is the same Alice.
	sign := acme.Admin().OwnSignIn(false)
	desk := alice.Device("Desk")
	desk.SignIn(sign.Account(spelled))
	desk.Enter(acme)

	// So does its directory. It finds her where she is, and makes nobody new.
	directory := acme.Admin().ConnectDirectory(Okta)
	listed := Listed{ExternalID: "7", Address: spelled, Name: "Alice Park", Active: true}
	directory.Sends(listed)
	Equal(t, "who is in the company", doorsRoles(acme.Admin()), map[string]string{
		acme.Founder.Person.ID: identity.RoleOwner, alice.ID: identity.RoleMember,
	})
	listed.Active = false
	directory.Sends(listed)
	laptop.Renew()
	laptop.CannotEnter(acme, refusal.TenantNotMember)
}

func kindsAliasSwapped(t *testing.T) {
	w := New(t)
	const domain, second = "acme.example", "acme.test"
	acme := w.Company("Acme", w.Person("bob@acme.example"), domain, second)
	alice := w.Person("alice@acme.example")
	laptop := alice.SignUp()
	laptop.Join(acme)
	admin := acme.Admin()
	Do(w, admin.SetDomainAlias, kindsAlias(admin, second, domain))

	// The company changes its main domain. What it is shown of its people changes with it, and nobody's address changes
	// hands.
	swap := kindsAlias(admin, second, domain)
	swap.Swap = true
	Do(w, admin.SetDomainAlias, swap)
	Equal(t, "what the new main domain stands for", kindsDomain(admin, second).GetAliasOfDomainId(), "")
	Equal(t, "what the old one stands for", kindsDomain(admin, domain).GetAliasOfDomainId(), kindsDomain(admin, second).GetId())
	alice.NowReads("alice@acme.test")
	Equal(t, "the address on her own list", laptop.Opens()[acme.ID].GetThrough(), "alice@acme.test")
	Equal(t, "the address on the company's list", acme.Admin().Place(alice).GetThrough(), "alice@acme.test")
	Equal(t, "the address in her token", laptop.Enter(acme).Claims().Email, "alice@acme.test")
	for _, name := range alice.Names {
		w.Pass(codeEvery)
		alice.Device("Phone").SignIn(alice.Code(name))
	}

	// Dora comes while the two are one, and Bob ends it. She stays with the main domain. Alice has the address she gave.
	// The other spelling of each is free.
	dora := w.Person("dora@acme.test")
	doras := dora.SignUp()
	doras.Join(acme)
	admin = acme.Admin()
	Do(w, admin.SetDomainAlias, kindsAlias(admin, domain, ""))
	Equal(t, "what the domain stands for once it is ended", kindsDomain(admin, domain).GetAliasOfDomainId(), "")
	laptop.Renew()
	Equal(t, "the address in Alice's token", laptop.Enter(acme).Claims().Email, "alice@acme.example")
	Equal(t, "the address in Dora's token", doras.Enter(acme).Claims().Email, "dora@acme.test")
	w.Pass(codeEvery)
	for _, address := range []string{"alice@acme.test", "dora@acme.example"} {
		next := w.Person(address)
		Equal(t, "the companies of whoever has "+address+" now", len(next.SignUp().Opens()), 0)
	}
}

func kindsAliasNot(t *testing.T) {
	w := New(t)
	const domain, second, third, unproved = "acme.example", "acme.test", "acme-mail.example", "acme-shop.example"
	acme := w.Company("Acme", w.Person("bob@acme.example"), domain, second, third)
	beta := w.Company("Beta", w.Person("erin@beta.example"), "beta.example")
	carols := attackMember(acme, "carol@example.com", identity.RoleAdmin, identity.DutyPeople)
	betas := kindsDomain(beta.Admin(), "beta.example").GetId()
	admin := acme.Admin()
	Do(w, admin.CreateDomain, &pb.CreateDomainRequest{TenantId: acme.ID, Domain: unproved, VerificationMethod: byRecord})
	Do(w, admin.SetDomainAlias, kindsAlias(admin, second, domain))

	Refused(w, doorsAt(carols, acme).SetDomainAlias, kindsAlias(admin, third, domain),
		connect.CodePermissionDenied, refusal.CallerTenantDuty)
	Refused(w, admin.SetDomainAlias,
		&pb.SetDomainAliasRequest{TenantId: acme.ID, DomainId: kindsDomain(admin, third).GetId(), AliasOfDomainId: betas},
		connect.CodeNotFound, refusal.DomainUnknown)
	Refused(w, admin.SetDomainAlias, kindsAlias(admin, unproved, domain), connect.CodeFailedPrecondition, refusal.DomainNotVerified)
	for what, not := range map[string][2]string{
		"an alias of an alias":            {third, second},
		"a domain that has one already":   {domain, third},
		"a domain that stands for itself": {third, third},
	} {
		if refused := doorsRefusal(w, admin.SetDomainAlias, kindsAlias(admin, not[0], not[1])); refused.Reason != refusal.DomainAliasInvalid {
			t.Errorf("%s is refused with %q", what, refused.Reason)
		}
	}
	for _, name := range []string{domain, third, unproved} {
		Equal(t, "what "+name+" stands for after all that", kindsDomain(admin, name).GetAliasOfDomainId(), "")
	}
}

// kindsAliasMeanwhile lets somebody finish signing up with a name on the second domain while the second becomes an
// alias of the first, where another has that name. Whichever is first, one address never opens two accounts.
func kindsAliasMeanwhile(t *testing.T) {
	w := New(t)
	const domain, second = "acme.example", "acme.test"
	acme := w.Company("Acme", w.Person("bob@acme.example"), domain, second)
	sam, other := w.Person("sam@acme.example"), w.Person("sam@acme.test")
	sam.SignUp()
	proof := other.Device("Phone").Begin(other.Code("sam@acme.test"), pb.ProofUse_PROOF_USE_SIGN_IN)
	admin := acme.Admin()
	asked := kindsAlias(admin, second, domain)

	type outcome struct {
		account string
		refused *Refusal
	}
	came := AtOnce(w, 2, func(i int) outcome {
		if i == 0 {
			_, refused := Try(w, admin.SetDomainAlias, asked)
			return outcome{refused: refused}
		}
		in, refused := proof.Try(MakingAnAccount)
		return outcome{account: in.GetSignedIn().GetUser().GetId(), refused: refused}
	})
	aliased, signedIn := came[0], came[1]
	if signedIn.refused != nil || signedIn.account == "" {
		t.Fatalf("whoever typed the code did not get in: %+v", signedIn.refused)
	}
	switch {
	case aliased.refused == nil:
		Equal(t, "the account that the code opened once the two domains were one", signedIn.account, sam.ID)
	case aliased.refused.Reason != refusal.DomainAliasNamesHeld:
		t.Errorf("the alias is refused with %q", aliased.refused.Reason)
	case signedIn.account == sam.ID:
		t.Error("the two domains are apart, and a code to one opened the account of the other")
	}
}

// TestACompanyGivesUpADomain lets a domain go when nobody belongs by it, and leaves nothing for its next owner.
func TestACompanyGivesUpADomain(t *testing.T) {
	t.Parallel()
	kindsShow(t,
		kindsPart{"in use, then free and gone, and its next owner", kindsGivesUp},
		kindsPart{"the main domain, which has an alias", kindsGivesUpTheMain},
		kindsPart{"the last one, with a rule and a sign-in that hang on it", kindsGivesUpTheLast},
		kindsPart{"its record is gone from the DNS", kindsKeepsWithoutARecord},
	)
}

// kindsGoing asks for a company's domain to go.
func kindsGoing(admin *Visit, domain string) *pb.RemoveDomainRequest {
	admin.w.T.Helper()
	return &pb.RemoveDomainRequest{TenantId: admin.Company.ID, DomainId: kindsDomain(admin, domain).GetId()}
}

func kindsGivesUp(t *testing.T) {
	w := New(t)
	const domain, going = "acme.example", "acme.test"
	const old, work, eves, private = "alice@acme.test", "alice@acme.example", "eve@acme.test", "eve@example.com"
	acme := w.Company("Acme", w.Person("bob@acme.example"), domain, going)
	alice, eve := w.Person(old, work), w.Person(private, eves)
	laptop, desk := alice.SignUp(), eve.SignUp()
	laptop.Join(acme)
	laptop.Add(alice.Code(work))
	desk.Add(eve.Code(eves)) // She is nobody at Acme. She only has the address.
	open := acme.Admin().Invite("team@acme.test")
	carols := attackMember(acme, "carol@example.com", identity.RoleAdmin, identity.DutyDomains)

	// Only an owner gives a domain up, and not while somebody belongs by it. The list shows Bob whom to move.
	asked := kindsGoing(acme.Admin(), going)
	Refused(w, doorsAt(carols, acme).RemoveDomain, asked, connect.CodePermissionDenied, refusal.CallerTenantRole)
	admin := acme.Admin()
	refused := Refused(w, admin.RemoveDomain, asked, connect.CodeFailedPrecondition, refusal.DomainInUse)
	Equal(t, "who belongs by it", refused.Detail, &pb.DomainInUseDetails{Members: 1})
	Equal(t, "whether the list says that Alice does", admin.Sees(old).GetIsMember(), true)
	Equal(t, "whether the list says that Eve does", admin.Sees(eves).GetIsMember(), false)

	// Alice moves, and it goes. What anybody still had there is taken back, and Eve is told on the screen and by mail.
	w.Pass(codeEvery)
	laptop.Renew()
	laptop.Prove(alice.Code(work))
	kindsMoves(laptop, acme, work)
	admin = acme.Admin()
	removed := Do(w, admin.RemoveDomain, asked)
	Equal(t, "how many addresses went with it", removed.GetAddressesTakenBack(), int32(2))
	Equal(t, "what giving it up twice answers", Do(w, admin.RemoveDomain, asked), removed)
	Equal(t, "whether the company has the domain", kindsDomain(admin, going) != nil, false)
	desk.Renew()
	Equal(t, "whether Eve may use her address there", kindsHolds(desk, eves), false)
	Equal(t, "whether her list says that it was taken back", desk.Has(eves).GetTakenBackAt() != nil, true)
	Equal(t, "how often listeners heard of the domain", kindsHeard(w, "domain.removed", going), 1)
	Equal(t, "the letters that tell Eve", signInTold(w, private, "address_taken_back", "“Acme” took back"), 1)
	gone := w.Events.Heard("domain.removed")[0]
	for _, address := range []string{old, eves} {
		Equal(t, "how often listeners heard of "+address, kindsHeard(w, "address.taken_back", address), 1)
	}
	for _, taken := range w.Events.Heard("address.taken_back") {
		if taken.AtMs > gone.AtMs {
			t.Errorf("listeners heard that %s was taken back after its domain was removed", taken.Address)
		}
	}
	laptop.Enter(acme)
	desk.Works()

	// Beta has the domain next. Nothing of Acme's comes with it: no address, no place, no invitation and no account.
	dan := w.Person("dan@beta.example")
	beta := w.Company("Beta", dan, "beta.example")
	next := beta.Admin()
	next.Verify(going)
	for _, address := range []string{old, eves} {
		Equal(t, "whether Beta sees somebody at "+address, next.Sees(address) != nil, false)
	}
	Equal(t, "who is at Beta", doorsRoles(next), map[string]string{dan.ID: identity.RoleOwner})
	Equal(t, "the companies of whoever is eve@acme.test now", len(w.Person(eves).SignUp().Opens()), 0)
	team := w.Person("team@acme.test").SignUp()
	Refused(w, team.AcceptTenantInvitation, &pb.AcceptTenantInvitationRequest{Token: open.Token},
		connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
}

func kindsGivesUpTheMain(t *testing.T) {
	w := New(t)
	const domain, second, work = "fay.example", "fay.test", "alice@fay.test"
	company := w.Company("Fay Ltd", w.Person("fay@example.com"), domain, second)
	admin := company.Admin()
	Do(w, admin.SetDomainAlias, kindsAlias(admin, second, domain))
	alice := w.Person("alice@example.com", work)
	laptop := alice.SignUp()
	laptop.Add(alice.Code(work))
	laptop.Join(company)

	// The alias ends first. Whoever belongs by a name on it keeps that name, and is not in the way.
	Do(w, admin.RemoveDomain, kindsGoing(admin, domain))
	left := Do(w, admin.ListTenantDomains, &pb.ListTenantDomainsRequest{TenantId: company.ID}).GetDomains()
	if len(left) != 1 {
		t.Fatalf("%d domains are left, and must be one", len(left))
	}
	Equal(t, "the domain that is left", left[0].GetDomain(), second)
	Equal(t, "what it stands for", left[0].GetAliasOfDomainId(), "")
	Equal(t, "the address in Alice's token", laptop.Enter(company).Claims().Email, work)
	w.Pass(codeEvery) // The other spelling of it had a code a moment ago.
	stranger := w.Person("alice@fay.example")
	Equal(t, "the companies of whoever has the other spelling now", len(stranger.SignUp().Opens()), 0)
}

func kindsGivesUpTheLast(t *testing.T) {
	w := New(t)
	const own, work, domain = "fay@example.com", "fay@fay.example", "fay.example"
	fay := w.Person(own, work)
	company := w.Company("Fay Ltd", fay)
	verified := company.Admin().Verify(domain)
	Do(w, company.Admin().SetDomainJoin, &pb.SetDomainJoinRequest{
		TenantId: company.ID, DomainId: verified.GetId(), AllowJoin: true,
	})
	desk := company.Founder
	desk.Recently()
	desk.Add(fay.Code(work))
	company.Admin().OwnSignIn(false)
	kindsMoves(desk, company, work)
	lees := w.Person("lee@fay.example").SignUp()
	company.Admin().SetRule(Members(doorsOwnAddresses))

	// The rule wants an address on the domain, so nobody can belong by another, and the domain cannot go.
	admin := company.Admin()
	Refused(w, admin.RemoveDomain, kindsGoing(admin, domain), connect.CodeFailedPrecondition, refusal.DomainInUse)
	Refused(w, desk.SetMembershipAddress, kindsMoveTo(desk, company, own),
		connect.CodeFailedPrecondition, refusal.PlaceAddressNotTaken)

	// Once the rule takes any address she moves, and it goes: with the join by domain and the sign-in that named it.
	admin.SetRule(Members(func(d *pb.DoorRule) { d.Address = pb.AddressRule_ADDRESS_RULE_ANY }))
	kindsMoves(desk, company, own)
	admin = company.Admin()
	Do(w, admin.RemoveDomain, kindsGoing(admin, domain))
	Equal(t, "the domains that are left", len(admin.domains()), 0)
	Equal(t, "the addresses that are listed", len(admin.addresses()), 0)
	Equal(t, "the sign-ins that are left",
		len(Do(w, admin.ListSignInConnections, &pb.ListSignInConnectionsRequest{TenantId: company.ID}).GetConnections()), 0)
	Equal(t, "the address in her token", desk.Enter(company).Claims().Email, own)
	signInNothingLeft(lees) // Nothing else opened that account, so it was closed.
	w.Pass(codeEvery)
	next := w.Person("lee@fay.example").SignUp()
	Equal(t, "the companies that whoever has the address now may join",
		len(Do(w, next.ListJoinableTenants, &pb.ListJoinableTenantsRequest{}).GetTenants()), 0)
}

func kindsKeepsWithoutARecord(t *testing.T) {
	w := New(t)
	const domain = "acme.example"
	acme := w.Company("Acme", w.Person("bob@acme.example"), domain)
	laptop := w.Person("alice@acme.example").SignUp()
	laptop.Join(acme)

	// Somebody tidied the DNS. That is no word of the company's, and nobody loses their address over it.
	w.DNS.Publish(domain)
	w.Pass(Day)
	w.Settle()
	laptop.Renew()
	laptop.Enter(acme)
	Equal(t, "what the domain is once its record is gone", kindsDomain(acme.Admin(), domain).GetStatus(), domainVerified)
	Equal(t, "how often listeners heard that it was removed", kindsHeard(w, "domain.removed", domain), 0)
}

// TestOneCompanyAsksDifferentPeopleForDifferentThings has one rule for people on the company's own addresses and
// another for the rest.
func TestOneCompanyAsksDifferentPeopleForDifferentThings(t *testing.T) {
	t.Parallel()
	kindsShow(t,
		kindsPart{"each is asked for their own, and for another once they move", kindsAsksEach},
		kindsPart{"whom a try counts, and who may save it", kindsAsksTried},
	)
}

// kindsOurs is what a company asks of everybody who belongs to it by an address on its own domains.
func kindsOurs(ways ...pb.Way) Change {
	return func(r *pb.TenantRule) { r.Ours = &pb.DoorRule{Ways: ways} }
}

// kindsAsked is every way that some steps take, each once.
func kindsAsked(steps []*pb.ProofStep) []pb.Way {
	var ways []pb.Way
	for _, step := range steps {
		for _, option := range step.GetAnyOf() {
			if !slices.Contains(ways, option.GetWay()) {
				ways = append(ways, option.GetWay())
			}
		}
	}
	return ways
}

func kindsAsksEach(t *testing.T) {
	w := New(t)
	const (
		aliceAt, erinAt  = "alice@acme.example", "erin@beta.example"
		omarAt, omarWork = "omar@example.net", "omar@acme.example"
	)
	finn, alice, omar, erin := w.Person("finn@acme.example"), w.Person(aliceAt), w.Person(omarAt, omarWork), w.Person(erinAt)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	laptop, phone := kindsJoins(acme, alice), kindsJoins(acme, omar)
	kindsJoins(acme, finn)
	connectionOwner(acme, finn)
	laptop.Recently()
	hers := laptop.MakePasskey("Laptop")
	phone.Recently()
	his := phone.MakePasskey("Phone")
	tablet := w.Company("Beta", erin, "beta.example").Founder
	doorsJoins(acme.Admin(), tablet, erinAt, doorsAsGuest)

	// The rule takes nothing but Acme's own sign-in from some. So it names an owner who can come in without it, and
	// Finn has no second step for that.
	idp := acme.Admin().OwnSignIn(false)
	admin := acme.Admin()
	passkeys, codes := Members(Ways(pb.Way_WAY_PASSKEY)), Guests(Ways(pb.Way_WAY_EMAIL_CODE))
	alone := kindsOurs(pb.Way_WAY_COMPANY)
	admin.CannotSetRule(refusal.RuleNeedsBreakGlass, passkeys, codes, alone, connectionPast(finn))
	admin.SetRule(passkeys, codes, alone, connectionPast(acme.Founder.Person))

	// Each is asked for their own, and CannotEnter looks that their list of companies says the same. A passkey is not
	// what Acme asks of Alice, although she has just shown one.
	onlyCompany, onlyPasskey := []pb.Way{pb.Way_WAY_COMPANY}, []pb.Way{pb.Way_WAY_PASSKEY}
	laptop.Renew()
	laptop.Prove(hers)
	Equal(t, "what Alice is asked for", kindsAsked(laptop.CannotEnter(acme, refusal.EntryMoreProof).Steps()), onlyCompany)
	Equal(t, "what Omar is asked for", kindsAsked(phone.CannotEnter(acme, refusal.EntryMoreProof).Steps()), onlyPasskey)
	tablet.Renew()
	tablet.Enter(acme) // Erin is a guest, and proved her address at Beta by a code.

	// So it is where they type who they are.
	Equal(t, "the ways that Alice's address leads to", signInWays(laptop, aliceAt), onlyCompany)
	if ways := signInWays(phone, omarAt); !slices.Contains(ways, pb.Way_WAY_PASSKEY) || slices.Contains(ways, pb.Way_WAY_COMPANY) {
		t.Errorf("Omar's address must lead to his passkey and not to Acme's sign-in, and leads to %v", ways)
	}
	acme.AtWork = idp.Account(aliceAt)
	acme.AtWork.Strong = true // What only an admin may change takes two steps.
	laptop.Prove(acme.AtWork)
	laptop.Enter(acme)
	phone.Prove(his)
	phone.Enter(acme)

	// Omar's place moves to an address of Acme's. From the next entry on he is one of its own.
	kindsGives(acme.Admin(), omar, omarWork)
	kindsTakes(phone, omarWork)
	phone.Prove(omar.Code(omarWork))
	kindsMoves(phone, acme, omarWork)
	Equal(t, "what Omar is asked for once he moved",
		kindsAsked(phone.CannotEnter(acme, refusal.EntryMoreProof).Steps()), onlyCompany)
	Equal(t, "the ways that his new address leads to", signInWays(phone, omarWork), onlyCompany)
	phone.Prove(idp.Account(omarWork))
	Equal(t, "the address in his token", phone.Enter(acme).Claims().Email, omarWork)

	// Without a part for its own people, Acme asks them what it asks everybody else.
	acme.Admin().SetRule(func(r *pb.TenantRule) { r.Ours = nil })
	acme.AtWork = nil
	watch := alice.Device("Watch")
	watch.SignIn(idp.Account(aliceAt))
	Equal(t, "what Alice is asked for when nothing is said of Acme's own people",
		kindsAsked(watch.CannotEnter(acme, refusal.EntryMoreProof).Steps()), onlyPasskey)
	watch.Prove(hers)
	watch.Enter(acme)
}

func kindsAsksTried(t *testing.T) {
	w := New(t)
	const erinAt = "erin@beta.example"
	bob := w.Person("bob@acme.example")
	acme := w.Company("Acme", bob, "acme.example")
	kindsJoins(acme, w.Person("alice@acme.example"))
	kindsJoins(acme, w.Person("omar@example.net"))
	doorsJoins(acme.Admin(), w.Company("Beta", w.Person(erinAt), "beta.example").Founder, erinAt, doorsAsGuest)
	acme.Admin().OwnSignIn(false)
	admin := acme.Admin()
	alone := kindsOurs(pb.Way_WAY_COMPANY)

	// Every one is counted by the part that fits them, with what they have now. Bob has a passkey, and nobody else at
	// Acme does. Nobody has a number.
	for _, try := range []struct {
		what            string
		changes         []Change
		members, guests int32
	}{
		{"a passkey from all but its own", []Change{Members(Ways(pb.Way_WAY_PASSKEY)), alone}, 1, 0},
		{"a passkey from its own", []Change{kindsOurs(pb.Way_WAY_PASSKEY)}, 1, 0},
		{"a passkey from every member", []Change{Members(Ways(pb.Way_WAY_PASSKEY))}, 2, 0},
		{"a number from guests", []Change{Guests(Ways(pb.Way_WAY_PHONE_CODE)), alone}, 0, 1},
		{"a passkey from members and a number from guests", []Change{
			Members(Ways(pb.Way_WAY_PASSKEY)), Guests(Ways(pb.Way_WAY_PHONE_CODE)), alone,
		}, 1, 1},
	} {
		tried := admin.TryRule(try.changes...)
		Equal(t, "the members without a way when Acme asks for "+try.what, tried.GetMembersWithoutAWay(), try.members)
		Equal(t, "the guests without a way when Acme asks for "+try.what, tried.GetGuestsWithoutAWay(), try.guests)
	}

	// Bob comes from another device with his passkey. That is what he would ask of everybody else, and not what he would
	// ask of himself.
	passkey, _ := newestKey[*Passkey](bob)
	home := bob.Device("Home")
	home.SignIn(passkey)
	refused := home.Enter(acme).CannotSetRule(refusal.RuleCallerShutOut, Members(Ways(pb.Way_WAY_PASSKEY)), alone)
	Equal(t, "what Bob must prove before he may save it", kindsAsked(refused.Steps()), []pb.Way{pb.Way_WAY_COMPANY})

	// The other way round it is saved: nobody asks him for what the rest are asked for.
	saved := admin.SetRule(Members(Ways(pb.Way_WAY_PHONE_CODE)), alone)
	Equal(t, "the members a rule left without a way", saved.GetMembersWithoutAWay(), int32(1))
	acme.Admin()
}

// TestTheProductsStaffMakeACompanyWithItsDomain is a product where only its staff make companies and say whose a
// domain is.
func TestTheProductsStaffMakeACompanyWithItsDomain(t *testing.T) {
	t.Parallel()
	kindsShow(t,
		kindsPart{"it is made, joined by its domain and given an owner", kindsStaffMake},
		kindsPart{"a product whose companies cannot change their rule", kindsStaffRule},
		kindsPart{"what is refused to the staff too", kindsStaffNot},
		kindsPart{"two of the staff at once", kindsStaffAtOnce},
	)
}

// kindsByStaff are the settings of a product where nobody but its staff makes a company or says whose a domain is.
func kindsByStaff(more ...Option) []Option {
	return append([]Option{Set("ways.companies", "staff"), Set("ways.domains_verified_by", "staff")}, more...)
}

// kindsWhy is the reason that the staff give for what they do here.
const kindsWhy = "They signed the order"

// kindsVouches is the call by which the staff say that a domain is a company's.
func kindsVouches(companyID, domain, reason string) *pb.CreateDomainRequest {
	return &pb.CreateDomainRequest{TenantId: companyID, Domain: domain, VerificationMethod: byRecord, Reason: reason}
}

// kindsAppoints makes somebody the first owner of a company, on the word of the staff.
func kindsAppoints(staff *Device, c *Company, d *Device) {
	c.w.T.Helper()
	place := Do(c.w, staff.AdminAddTenantAdmin, &pb.AdminAddTenantAdminRequest{
		ProjectId: c.product.ID, TenantId: c.ID, UserId: d.Person.ID, Role: identity.RoleOwner, Reason: kindsWhy,
	}).GetMembership()
	Equal(c.w.T, "what somebody is whom the staff appointed", place.GetRole(), identity.RoleOwner)
	c.Founder = d
}

func kindsStaffMake(t *testing.T) {
	w := New(t, kindsByStaff()...)
	const bobAt, aliceAt = "bob@acme.example", "alice@acme.example"

	// Bob wants to start a company. The refusal tells him who does that here.
	bob := w.Person(bobAt)
	desk := bob.SignUp()
	refused := Refused(w, desk.CreateTenant,
		&pb.CreateTenantRequest{Name: "Acme", IdentifierId: desk.Has(bobAt).GetId(), ClientRequestId: "make-acme"},
		connect.CodePermissionDenied, refusal.TenantNotMadeHere)
	if !strings.Contains(refused.Says, "staff") {
		t.Errorf("only the product's staff make companies here, and Bob is told %q", refused.Says)
	}
	Equal(t, "the companies Bob has once he was refused one", len(desk.Opens()), 0)

	// One of the staff makes it, and vouches for its domain. Each call is sent twice.
	staff := w.Product.Staff(identity.RoleAdmin)
	making := &pb.AdminCreateTenantRequest{
		ProjectId: w.Product.ID, Name: "Acme", PrimaryDomain: "acme.example", ClientRequestId: "order-7",
	}
	id := Do(w, staff.AdminCreateTenant, making).GetTenantId()
	Equal(t, "the company that the same order made", Do(w, staff.AdminCreateTenant, making).GetTenantId(), id)
	all := Do(w, staff.AdminListTenants, &pb.AdminListTenantsRequest{ProjectId: w.Product.ID}).GetTenants()
	Equal(t, "how many companies the product has", len(all), 1)
	acme := &Company{w: w, product: w.Product, ID: id, Name: "Acme", Domains: []string{"acme.example"}}

	vouching := kindsVouches(id, "acme.example", kindsWhy)
	domain := Do(w, staff.CreateDomain, vouching).GetDomain()
	Equal(t, "the state of a domain that the staff vouched for", domain.GetStatus(), domainVerified)
	Refused(w, staff.CreateDomain, vouching, connect.CodeAlreadyExists, refusal.DomainAlreadyAdded)
	joining := &pb.SetDomainJoinRequest{DomainId: domain.GetId(), TenantId: id, AllowJoin: true, Reason: kindsWhy}
	for range 2 {
		Equal(t, "whether people join by the domain", Do(w, staff.SetDomainJoin, joining).GetDomain().GetAllowJoin(), true)
	}

	// Both have an address on it and join by that. Bob proved his before anybody said whose the domain is.
	w.Pass(codeEvery)
	alice := w.Person(aliceAt)
	laptop := alice.SignUp()
	desk.Renew()
	desk.Prove(bob.Code(bobAt))
	for _, d := range []*Device{laptop, desk} {
		Equal(t, "what somebody is who joined by the domain", d.Join(acme).GetRole(), identity.RoleMember)
		d.Enter(acme)
	}

	// Nobody is an owner yet, so the staff name the first one.
	staff.Recently()
	kindsAppoints(staff, acme, desk)
	admin := acme.Admin()
	Equal(t, "what everybody is at Acme", doorsRoles(admin),
		map[string]string{bob.ID: identity.RoleOwner, alice.ID: identity.RoleMember})
	Equal(t, "the domains of Acme", admin.domains(), []string{"acme.example"})

	// Bob owns the company and still says of no domain that it is Acme's. The refusal tells him who does.
	asking := kindsVouches(id, "acme.test", "")
	refused = Refused(w, admin.CreateDomain, asking, connect.CodePermissionDenied, refusal.DomainWaitsForStaff)
	if !strings.Contains(refused.Says, "staff") {
		t.Errorf("only the product's staff verify domains here, and Bob is told %q", refused.Says)
	}
	if kindsDomain(admin, "acme.test") != nil {
		t.Error("Bob was refused a domain, and Acme's list has it")
	}

	// How people come in is Acme's own to say, as this product lets companies do so.
	desk.Prove(desk.MakePasskey("Office"))
	acme.Admin().SetRule(Members(TwoSteps))
	Asks(t, laptop.CannotEnter(acme, refusal.EntryMoreProof).Steps(), pb.Way_WAY_PASSKEY)

	// Acme reads what the staff did and why, and not which of them. The product's list says who it was.
	admin = acme.Admin()
	byStaff := func(line *pb.TenantAuditEvent) {
		t.Helper()
		Equal(t, "who did it, as Acme reads it", line.GetActorAddress(), staffActor)
		Equal(t, "why, as Acme reads it", line.GetGivenReason(), kindsWhy)
	}
	admin.Audited("owner_appointed", bob, byStaff)
	for _, kind := range []string{"domain_changed", "domain_join_set"} {
		admin.Audited(kind, nil, byStaff)
	}
	Equal(t, "how many times people were let in by the domain", len(doorsAudit(admin, "domain_join_set")), 1)
	for kind, target := range map[string]string{"owner_appointed": bob.ID, "tenant_created": id} {
		lines := Do(w, staff.ListAuditEvents, &pb.ListAuditEventsRequest{EventType: kind}).GetEvents()
		if len(lines) != 1 {
			t.Errorf("the product's list has %d lines %q, and it happened once", len(lines), kind)
			continue
		}
		Equal(t, "who is behind the line "+kind, lines[0].GetActorUserId(), staff.Person.ID)
		Equal(t, "whom the line "+kind+" is about", lines[0].GetTargetUserId(), target)
	}
}

func kindsStaffRule(t *testing.T) {
	w := New(t, kindsByStaff(Set("ways.admins_may_change", []string{}))...)
	staff := w.Product.Staff(identity.RoleAdmin)
	acme := doorsMadeByStaff(w, staff, "Acme", "acme.example")
	w.Pass(codeEvery)
	desk := w.Person("bob@acme.example").SignUp()
	desk.Join(acme)
	staff.Recently()
	kindsAppoints(staff, acme, desk)
	desk.Prove(desk.MakePasskey("Office"))

	// The owner reads the rule, and that none of it is theirs to change.
	admin := acme.Admin()
	shown := Do(w, admin.GetTenantRule, &pb.GetTenantRuleRequest{TenantId: acme.ID})
	Equal(t, "how much of the rule Acme may change", len(shown.GetAdminsMayChange()), 0)
	admin.CannotSetRule(refusal.RuleFieldFixed, Members(TwoSteps))

	// The staff do it for them, and say why.
	changed := &pb.SetTenantRuleRequest{
		TenantId: acme.ID, Rule: proto.CloneOf(shown.GetRule()), ExpectedVersion: shown.GetRule().GetVersion(),
	}
	TwoSteps(changed.GetRule().GetMembers())
	Refused(w, staff.SetTenantRule, changed, connect.CodeInvalidArgument, refusal.CallReasonInvalid)
	changed.Reason = kindsWhy
	Equal(t, "whether the staff's change was saved", Do(w, staff.SetTenantRule, changed).GetSaved(), true)
	admin = desk.Enter(acme)
	Equal(t, "whether Acme's members need two steps", admin.rule().GetMembers().GetTwoSteps(), true)
	admin.Audited("rule_changed", nil, func(line *pb.TenantAuditEvent) {
		Equal(t, "who changed the rule, as Acme reads it", line.GetActorAddress(), staffActor)
		Equal(t, "why, as Acme reads it", line.GetGivenReason(), kindsWhy)
	})
}

func kindsStaffNot(t *testing.T) {
	w := New(t)
	beta := w.Company("Beta", w.Person("dana@beta.example"), "beta.example")
	staff, reader := w.Product.Staff(identity.RoleAdmin), w.Product.Staff(identity.RoleMember)
	making := &pb.AdminCreateTenantRequest{ProjectId: w.Product.ID, Name: "Acme", ClientRequestId: "order-7"}
	Refused(w, reader.AdminCreateTenant, making, connect.CodePermissionDenied, refusal.CallerProjectRole)
	id := Do(w, staff.AdminCreateTenant, making).GetTenantId()

	// Somebody of the product who is none of its admins does nothing to a company.
	Refused(w, reader.CreateDomain, kindsVouches(id, "acme.example", kindsWhy),
		connect.CodePermissionDenied, refusal.CallerOtherTenant)

	// Nobody has a public mail host, whoever vouches for it. Beta showed a record for its domain, and it is there still.
	Refused(w, staff.CreateDomain, kindsVouches(id, "gmail.com", kindsWhy),
		connect.CodeInvalidArgument, refusal.DomainPublicMail)
	Refused(w, staff.CreateDomain, kindsVouches(id, "beta.example", kindsWhy),
		connect.CodeAlreadyExists, refusal.DomainElsewhere)
	Equal(t, "the domains of Beta after somebody vouched for it as another's", beta.Admin().domains(), []string{"beta.example"})

	// Without a reason nothing is done.
	Refused(w, staff.CreateDomain, kindsVouches(id, "acme.example", ""), connect.CodeInvalidArgument, refusal.CallReasonInvalid)
	domain := Do(w, staff.CreateDomain, kindsVouches(id, "acme.example", kindsWhy)).GetDomain()
	Refused(w, staff.SetDomainJoin, &pb.SetDomainJoinRequest{DomainId: domain.GetId(), TenantId: id, AllowJoin: true},
		connect.CodeInvalidArgument, refusal.CallReasonInvalid)

	// Without that, nobody joins by the domain.
	w.Pass(codeEvery)
	laptop := w.Person("alice@acme.example").SignUp()
	Equal(t, "the companies Alice may join",
		len(Do(w, laptop.ListJoinableTenants, &pb.ListJoinableTenantsRequest{}).GetTenants()), 0)
	Refused(w, laptop.JoinTenantByDomain, &pb.JoinTenantByDomainRequest{TenantId: id},
		connect.CodePermissionDenied, refusal.DomainJoinNotOffered)
	Refused(w, staff.AdminAddTenantAdmin,
		&pb.AdminAddTenantAdminRequest{ProjectId: w.Product.ID, TenantId: id, UserId: laptop.Person.ID, Role: identity.RoleOwner},
		connect.CodeInvalidArgument, refusal.CallReasonInvalid)
	Equal(t, "the companies Alice has", len(laptop.Opens()), 0)
}

func kindsStaffAtOnce(t *testing.T) {
	w := New(t, kindsByStaff(Servers(2))...)
	both := []*Device{w.Product.Staff(identity.RoleAdmin), w.Product.Staff(identity.RoleAdmin)}

	// One sends an order and sends it again before the answer is there.
	ids := AtOnce(w, 6, func(int) string {
		return Do(w, both[0].AdminCreateTenant, &pb.AdminCreateTenantRequest{
			ProjectId: w.Product.ID, Name: "Acme", PrimaryDomain: "acme.example", ClientRequestId: "order-7",
		}).GetTenantId()
	})
	slices.Sort(ids)
	Equal(t, "the companies one order made", len(slices.Compact(ids)), 1)

	// Both vouch for its domain. One of them does, and the other is told that it is there.
	refusals := AtOnce(w, len(both), func(i int) *Refusal {
		_, refused := Try(w, both[i].CreateDomain, kindsVouches(ids[0], "acme.example", kindsWhy))
		return refused
	})
	done := 0
	for _, refused := range refusals {
		if refused == nil {
			done++
			continue
		}
		Equal(t, "why the second could not vouch for a domain", refused.Reason, refusal.DomainAlreadyAdded)
	}
	Equal(t, "how many vouched for the domain", done, 1)

	// It is the company's once, whoever was first.
	w.Pass(codeEvery)
	desk := w.Person("bob@acme.example").SignUp()
	acme := &Company{w: w, product: w.Product, ID: ids[0], Name: "Acme", Domains: []string{"acme.example"}}
	both[0].Recently()
	kindsAppoints(both[0], acme, desk)
	Equal(t, "the domains of Acme", acme.Admin().domains(), []string{"acme.example"})
}

// TestSomebodyWithNoMailboxIsSetUp hands somebody a code instead of mailing one.
func TestSomebodyWithNoMailboxIsSetUp(t *testing.T) {
	t.Parallel()
	kindsShow(t,
		kindsPart{"a name and a code set the account up, and set it up again", kindsHandsOver},
		kindsPart{"a code ends", kindsCodeEnds},
		kindsPart{"whom no code is made for", kindsNoCode},
	)
}

// kindsSecret is the password somebody chooses who was handed a code.
const kindsSecret = "Six quiet otters swim home! 7"

// kindsHands has an admin reset an account, and returns the code they hand over.
func kindsHands(admin *Visit, made *kindsMade) string {
	w := admin.w
	w.T.Helper()
	reset := Do(w, admin.ResetManagedAccount, kindsHanding(admin.Company, made.Person))
	w.secret("the code that sets an account up", reset.GetSetupCode())
	if sent := reset.GetEmailSendStatus(); sent != pb.EmailSendStatus_EMAIL_SEND_STATUS_UNSPECIFIED {
		w.T.Errorf("a code is handed over and not mailed, and the answer says %s of its mail", sent)
	}
	return reset.GetSetupCode()
}

// kindsHanding asks for a code that sets an account of a company's up.
func kindsHanding(c *Company, who *Person) *pb.ResetManagedAccountRequest {
	return &pb.ResetManagedAccountRequest{TenantId: c.ID, UserId: who.ID, HandOver: true}
}

// kindsWrongCode tries to set an account up, and must hear that the name and the code do not belong together.
func kindsWrongCode(d *Device, name, code string) *Refusal {
	d.w.T.Helper()
	return Refused(d.w, d.SignUpWithTenantInvitation, kindsSetUp(code, name, kindsSecret),
		connect.CodeUnauthenticated, refusal.SetupCodeWrong)
}

func kindsHandsOver(t *testing.T) {
	w := New(t, attackedMayMakeAccounts()...)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	lena := kindsMakes(acme, "lena")
	bob := acme.Founder.Person
	w.Post.Refuses(lena.name) // There is no such mailbox.

	code := kindsHands(acme.Admin(), lena)
	w.Settle()
	for _, letter := range w.Post.To("") {
		if strings.Contains(letter.Subject+letter.Text+letter.HTML, code) {
			t.Errorf("the code that is handed over was mailed to %s as well", letter.To)
		}
	}
	acme.Admin().Audited("member_changed", lena.Person, func(line *pb.TenantAuditEvent) {
		Equal(t, "who made a code for Lena, as the list says", line.GetActorUserId(), bob.ID)
	})

	// The link that was mailed before is over. The code opens nothing without the name, and a password that is too weak
	// leaves it as it was.
	desk := lena.Device("Classroom")
	Refused(w, desk.SignUpWithTenantInvitation, kindsSetUp(lena.token, "", kindsSecret),
		connect.CodeFailedPrecondition, refusal.SetupNotOpen)
	Refused(w, desk.SignUpWithTenantInvitation, kindsSetUp(code, "", kindsSecret),
		connect.CodeNotFound, refusal.InvitationNotFound)
	Refused(w, desk.SignUpWithTenantInvitation, kindsSetUp(code, lena.name, "short"),
		connect.CodeInvalidArgument, refusal.PasswordTooWeak)

	// She types it as it stands on the paper: in groups, and in small letters.
	onPaper := strings.ToLower(code[:4] + "-" + code[4:8] + " " + code[8:])
	w.secret("the code that sets an account up, in groups", onPaper)
	kindsSetsUp(desk, kindsSetUp(onPaper, lena.name, kindsSecret))
	Equal(t, "Lena's role at Acme", desk.Enter(acme).Claims().TenantRole, identity.RoleMember)
	password := Password{lena.name, kindsSecret}
	home := lena.Device("Home")
	home.SignIn(password)
	home.Enter(acme)

	// It was good for once, and after that it is like the code of a name that nobody has.
	other := w.Person().Device("Library")
	used := kindsWrongCode(other, lena.name, code)
	attackAlike(w, "a code that was used", used, kindsWrongCode(other, "nobody@acme.example", code))
	home.Works()

	// She forgets the password. Asking for a mail brings none, as there is no such mailbox, and does not say so.
	w.Settle()
	letters := len(w.Post.To(""))
	hers := Do(w, other.RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: lena.name})
	nobodys := Do(w, other.RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: "nobody@acme.example"})
	Same(t, "the answer to somebody who forgot a password", hers, nobodys)
	w.Settle()
	Equal(t, "the letters that arrived for a name with no mailbox", len(w.Post.To(""))-letters, 0)

	// Bob hands her another code. That ends what was open, and the old password with it.
	again := kindsHands(acme.Admin(), lena)
	desk.Over("account_reset")
	home.Over("account_reset")
	home.CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, password)
	kindsSetsUp(desk, kindsSetUp(again, lena.name, "Eleven otters came back home! 7"))
	Equal(t, "Lena's role at Acme after a reset", desk.Enter(acme).Claims().TenantRole, identity.RoleMember)
	home.CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, password)
}

func kindsCodeEnds(t *testing.T) {
	w := New(t, attackedMayMakeAccounts()...)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	thief := w.Person().Device("Library")

	// A new code ends the one before.
	lena := kindsMakes(acme, "lena")
	first, second := kindsHands(acme.Admin(), lena), kindsHands(acme.Admin(), lena)
	replaced := kindsWrongCode(thief, lena.name, first)

	// Two type the same one at once, and one of them has the account.
	devices := []*Device{lena.Device("Classroom"), lena.Device("Library")}
	w.secret("the password of an account a company made", kindsSecret)
	type tried struct {
		in      *pb.SignUpWithTenantInvitationResponse
		refused *Refusal
	}
	at := slices.IndexFunc(AtOnce(w, len(devices), func(i int) tried {
		in, refused := Try(w, devices[i].SignUpWithTenantInvitation, kindsSetUp(second, lena.name, kindsSecret))
		if refused == nil {
			devices[i].holds(in.GetAccessToken(), in.GetRefreshToken())
		} else if refused.Reason != refusal.SetupCodeWrong && refused.Reason != refusal.SetupNotOpen {
			t.Errorf("the code was used by somebody else a moment ago, and the refusal is %v (%s)", refused.Code, refused.Reason)
		}
		return tried{in, refused}
	}), func(one tried) bool { return one.refused == nil })
	if at < 0 {
		t.Fatal("two typed a code at once, and neither has the account")
	}
	if loser := devices[1-at]; loser.Refresh != "" {
		t.Error("one code opened two sessions")
	}
	devices[at].Renew()
	devices[at].Enter(acme)

	// The fifth wrong one ends it. Whoever has the right one then hears nothing else, also when the name is not locked
	// any more.
	omar := kindsMakes(acme, "omar")
	code := kindsHands(acme.Admin(), omar)
	var guessed *Refusal
	for range signInTries {
		guessed = kindsWrongCode(thief, omar.name, signInWrong(code))
	}
	kindsWrongCode(omar.Device("Classroom"), omar.name, code)
	w.Pass(config.DefaultLoginLockoutSeconds*time.Second + time.Second)
	kindsWrongCode(omar.Device("Library"), omar.name, code)

	// It is good for an hour.
	robin, kim := kindsMakes(acme, "robin"), kindsMakes(acme, "kim")
	early, late := kindsHands(acme.Admin(), robin), kindsHands(acme.Admin(), kim)
	w.Pass(59 * time.Minute)
	kindsSetsUp(robin.Device("Classroom"), kindsSetUp(early, robin.name, kindsSecret))
	w.Pass(time.Minute)
	expired := kindsWrongCode(kim.Device("Classroom"), kim.name, late)

	// Whoever was switched off meanwhile is not set up with the code they were handed before.
	stopped := kindsHands(acme.Admin(), kim)
	Do(w, acme.Admin().SuspendTenantMember, &pb.SuspendTenantMemberRequest{TenantId: acme.ID, UserId: kim.ID})
	kindsWrongCode(kim.Device("Library"), kim.name, stopped)

	// Whatever the cause, it is said as it is of a name that nobody has.
	nobodys := kindsWrongCode(thief, "nobody@acme.example", signInWrong(code))
	attackAlike(w, "a code that another one replaced", replaced, nobodys)
	attackAlike(w, "a wrong code", guessed, nobodys)
	attackAlike(w, "a code that is too old", expired, nobodys)
}

func kindsNoCode(t *testing.T) {
	w := New(t, attackedMayMakeAccounts()...)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	beta := w.Company("Beta", w.Person("dana@beta.example"), "beta.example")

	// Nina reads mail at the name that Acme made for her. A code would let whoever made it in, so she gets a letter.
	nina := kindsMakes(acme, "nina")
	kindsSetsUp(nina.Device("Laptop"), kindsSetUp(nina.token, "", kindsSecret))
	phone := nina.Device("Phone")
	phone.SignIn(nina.Code(nina.name))
	handing := kindsHanding(acme, nina.Person)
	Refused(w, acme.Admin().ResetManagedAccount, handing, connect.CodeFailedPrecondition, refusal.MadeCodeForProved)
	phone.Works()

	// An admin who does not look after people makes no code, and one who has a part of the work makes none for an admin
	// who has all of it.
	domains := attackMember(acme, "omar@example.com", identity.RoleAdmin, identity.DutyDomains)
	people := attackMember(acme, "eve@example.com", identity.RoleAdmin, identity.DutyPeople)
	member := attackMember(acme, "kim@example.com", identity.RoleMember)
	lena := kindsMakes(acme, "lena")
	forLena := kindsHanding(acme, lena.Person)
	Refused(w, doorsAt(domains, acme).ResetManagedAccount, forLena, connect.CodePermissionDenied, refusal.CallerTenantDuty)
	Refused(w, doorsAt(member, acme).ResetManagedAccount, forLena, connect.CodePermissionDenied, refusal.CallerTenantRole)
	doorsGivesRole(acme.Admin(), nina.Person, identity.RoleAdmin)
	Refused(w, doorsAt(people, acme).ResetManagedAccount, handing, connect.CodePermissionDenied, refusal.NamedAboveCaller)
	kindsHands(doorsAt(people, acme), lena)

	// To Acme an account that is somebody's own is like one that is at another company, and like none at all.
	atBeta := kindsMakes(beta, "lena")
	own := Refused(w, acme.Admin().ResetManagedAccount, kindsHanding(acme, member.Person),
		connect.CodeNotFound, refusal.MadeAccountUnknown)
	elsewhere := Refused(w, acme.Admin().ResetManagedAccount, kindsHanding(acme, atBeta.Person),
		connect.CodeNotFound, refusal.MadeAccountUnknown)
	nobodys := Refused(w, acme.Admin().ResetManagedAccount, kindsHanding(acme, &Person{ID: identity.NewID()}),
		connect.CodeNotFound, refusal.MadeAccountUnknown)
	attackAlike(w, "a code for somebody's own account", own, nobodys)
	attackAlike(w, "a code for an account of another company", elsewhere, nobodys)
	Refused(w, acme.Admin().ResetManagedAccount, kindsHanding(beta, atBeta.Person),
		connect.CodePermissionDenied, refusal.CallerOtherTenant)

	// Nina's letter comes to her, and she sets a new password with it.
	const next = "Ten herons stand in the reeds! 7"
	Do(w, acme.Admin().ResetManagedAccount, &pb.ResetManagedAccountRequest{
		TenantId: acme.ID, UserId: nina.ID, DeliveryAddress: nina.name,
	})
	letters := slices.DeleteFunc(w.Post.To(nina.name), func(l Letter) bool { return l.Kind != "set_up_account" })
	if len(letters) != 1 {
		t.Fatalf("a reset must send one letter that sets the account up, and %d came to %s", len(letters), nina.name)
	}
	link := signInToken(w, letters[0].Link(w))
	w.secret("the link that sets an account up", link)
	phone.Over("account_reset")
	kindsSetsUp(phone, kindsSetUp(link, "", next))
	phone.Enter(acme)
}
