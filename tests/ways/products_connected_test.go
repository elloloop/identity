//go:build e2e

package ways

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// Of the forty people whom Acme's directory sends on the first day, these many have accounts from before. A reader's
// has the address at Acme alone, and a writer's has an address and a passkey of their own beside it.
const (
	productsForty   = 40
	productsReaders = 8
	productsWriters = 4
)

// The two groups that Acme's directory sends, and somebody who starts later.
const (
	productsEngineers = "Engineers"
	productsSellers   = "Sales"
	productsNinas     = "nina@acme.example"
)

// productsEarlier is somebody whose account is older than Acme. The Device is the one they made it on.
type productsEarlier struct {
	*Device
	work    string
	passkey *Passkey // Nil for a reader.
}

// productsConnected is Acme, which connects its own sign-in and its directory on one day.
type productsConnected struct {
	w    *World
	acme *Company
	sign *CompanySignIn
	list *Directory

	readers, writers []*productsEarlier
	crew             []Listed // Nobody knows them before the first day. The first is Evan.
	evan, nina       *Device

	engineers, sellers             string // The ids of the groups.
	dashboards, sources, customers *App
	board, page                    *Inside // What Nina has open.
}

// newProductsConnected has twelve people make accounts before there is an Acme. Then Bob makes Acme, and connects its
// sign-in and its directory, which sends forty people. Evan, who has nothing but what Acme gives him, is at his desk.
func newProductsConnected(t *testing.T, saml bool, writes Dialect) *productsConnected {
	t.Helper()
	w := appWorld(t, attackedMayMakeAccounts()...)
	p := &productsConnected{w: w}
	for _, laptop := range arrivalReaders(w, productsReaders, "acme.example") {
		p.readers = append(p.readers, &productsEarlier{Device: laptop, work: laptop.Person.Names[0]})
	}
	for i := range productsWriters {
		user := "writer" + strconv.Itoa(i+1)
		who := w.Person(user+"@example.com", user+"@acme.example")
		laptop := who.SignUp()
		passkey := laptop.MakePasskey("Laptop")
		laptop.Add(who.Code(who.Names[1]))
		p.writers = append(p.writers, &productsEarlier{Device: laptop, work: who.Names[1], passkey: passkey})
	}
	w.Pass(time.Second)

	p.acme = w.Company("Acme", w.Person(directoryBobs), "acme.example")
	p.sign = p.acme.Admin().OwnSignIn(saml)
	p.list = p.acme.Admin().ConnectDirectory(writes)
	for _, one := range p.earlier() {
		p.list.Sends(Listed{ExternalID: "hr-" + one.work, Address: one.work, Name: "Sam " + one.work, Active: true})
	}
	p.crew = append([]Listed{directoryEvan()}, directoryCrew("crew", productsForty-len(p.earlier())-1)...)
	p.list.Sends(p.crew...)
	p.evan = p.starts(directoryEvans)
	return p
}

// earlier are the twelve who had accounts before Acme came.
func (p *productsConnected) earlier() []*productsEarlier { return slices.Concat(p.readers, p.writers) }

// bob is Acme's owner at its door with two steps at its own page. Once the rule takes nothing else, no change there
// takes less.
func (p *productsConnected) bob() *Visit {
	p.w.T.Helper()
	return connectionAdmin(p.sign)
}

// goesOn checks that who is inside notices nothing of what else happens.
func (p *productsConnected) goesOn() {
	p.w.T.Helper()
	p.acme.Founder.Works()
	p.evan.Works()
}

// starts is the first day of somebody who has an account because the directory sent them. They were told nothing, and
// sign in at Acme's own page.
func (p *productsConnected) starts(address string) *Device {
	w := p.w
	w.T.Helper()
	place := directoryPlace(p.acme.Admin(), address)
	if place == nil {
		w.T.Fatalf("the directory sent %s, who has no place at Acme", address)
	}
	who := w.Person(address)
	who.ID = place.GetUserId()
	desk := who.Device("Desk")
	desk.SignIn(p.sign.Account(address))
	directoryIsIn(desk, p.acme, identity.RoleMember)
	return desk
}

// isConnected checks what came of the forty. Whom nobody knew has an account of Acme's and is in, and nobody of them
// was given one that was there. The twelve are told that Acme waits for them, and Bob sees why.
func (p *productsConnected) isConnected() {
	w := p.w
	w.T.Helper()
	w.Settle()
	admin := p.acme.Admin()
	members := Do(w, admin.ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: p.acme.ID}).GetMembers()
	Equal(w.T, "how many are at Acme on the first day, with Bob", len(members), len(p.crew)+1)
	places := map[string]*pb.TenantMembership{}
	for _, place := range members {
		places[place.GetThrough()] = place
	}

	whose := map[string]string{p.acme.Founder.Person.ID: directoryBobs}
	for _, one := range p.earlier() {
		whose[one.Person.ID] = one.work
	}
	for _, one := range p.crew {
		place := places[one.Address]
		Equal(w.T, "how the place of "+one.Address+" stands", place.GetStatus(), identity.PlaceActive)
		Equal(w.T, "whose account "+one.Address+" has", place.GetAccountKind(), pb.AccountKind_ACCOUNT_KIND_MANAGED)
		if other, taken := whose[place.GetUserId()]; taken {
			w.T.Errorf("%s was given the account of %s", one.Address, other)
		}
		whose[place.GetUserId()] = one.Address
	}
	for _, one := range p.earlier() {
		Equal(w.T, "whether "+one.work+" has a place before proving the address again", places[one.work] == nil, true)
		Equal(w.T, "the company that waits for "+one.work, leavingHeard(w, "directory.waits", one.Person).TenantID, p.acme.ID)
		arrivalSays(w, arrivalLetter(w, one.work, "directory_waits"), "Acme")
		Equal(w.T, "whether Bob sees that the address is from before", admin.Sees(one.work).GetFromBefore(), true)
	}
}

// comeBack has all of the twelve who are still to come sign in the next time.
func (p *productsConnected) comeBack() {
	p.w.T.Helper()
	for _, one := range p.earlier() {
		p.comesBack(one)
	}
}

// comesBack has one of the twelve prove the address again, at Acme's page and on another device. Whoever has ways of
// their own shows one of those as well, as the address may have changed hands. The account is the one they had, and what
// is theirs alone stays in it.
func (p *productsConnected) comesBack(one *productsEarlier) {
	w := p.w
	w.T.Helper()
	phone := one.Person.Device("Phone")
	if one.passkey == nil {
		phone.SignIn(p.sign.Account(one.work))
	} else {
		arrivalSignsIn(phone, p.sign.Account(one.work), one.passkey)
	}
	directoryIsIn(phone, p.acme, identity.RoleMember)
	guestHeardJoined(p.acme, one.Person, identity.RoleMember)
	place := p.acme.Admin().Place(one.Person)
	Equal(w.T, "whose account "+one.work+" has", place.GetAccountKind(), pb.AccountKind_ACCOUNT_KIND_PERSONAL)
	Equal(w.T, "the address they belong by", place.GetThrough(), one.work)
	if one.passkey != nil {
		p.keepsTheirs(one)
	}
}

// keepsTheirs checks that a writer's own address is in their account, which is open on the laptop as ever.
func (p *productsConnected) keepsTheirs(one *productsEarlier) {
	p.w.T.Helper()
	one.Works()
	Equal(p.w.T, "whether "+one.Person.Names[0]+" is in the account it was in", one.Has(one.Person.Names[0]) != nil, true)
}

// isAnothers has somebody come whom Acme gave an address that a writer had long ago. Acme's page says that it is
// theirs, and it does not open the writer's account. They get one of their own, and the writer loses the address alone.
func (p *productsConnected) isAnothers(once *productsEarlier) {
	w := p.w
	w.T.Helper()
	who := w.Person(once.work)
	asked := who.Device("Phone").Begin(p.sign.Account(once.work), pb.ProofUse_PROOF_USE_SIGN_IN)
	held := asked.Finish().GetUnheld()
	Equal(w.T, "whether they are told that somebody has the address from before", held.GetHeldFromBefore(), true)
	Equal(w.T, "whether they are told that Acme waits for them", held.GetJoinerWaits(), true)
	Asks(w.T, held.GetOwnSteps(), pb.Way_WAY_PASSKEY)
	attackedLearns(w, "the page that asks whose an address is", inWords(held), once.Person.ID, once.Person.Names[0])

	answer := asked.Finish(MakingAnAccount)
	if answer.GetSignedIn() == nil {
		w.T.Fatalf("somebody new whom Acme waits for must get an account, and was led to %s", ledTo(answer))
	}
	who.ID = answer.GetSignedIn().GetUser().GetId()
	Equal(w.T, "whether they are in the account of whoever had the address", who.ID == once.Person.ID, false)
	tablet := who.Device("Tablet")
	tablet.SignIn(p.sign.Account(once.work))
	directoryIsIn(tablet, p.acme, identity.RoleMember)
	p.keepsTheirs(once)
	directoryKeptOut(once.Device, p.acme)
}

// opensApps has the directory send two groups, and Bob open three apps to them.
func (p *productsConnected) opensApps() {
	p.w.T.Helper()
	p.engineers = directoryAddsGroup(p.list, productsEngineers, p.crew[1].Address)
	p.sellers = directoryAddsGroup(p.list, productsSellers, p.crew[2].Address)
	admin := p.bob()
	p.dashboards = admin.AddApp("Dashboards", pb.AppKind_APP_KIND_GATE, ToGroup(p.engineers, "Editor"), ToGroup(p.sellers, "Viewer"))
	p.sources = admin.AddApp("Sources", pb.AppKind_APP_KIND_OIDC, ToGroup(p.engineers, "Writer"))
	p.customers = admin.AddApp("Customers", pb.AppKind_APP_KIND_OIDC, ToGroup(p.sellers, "Keeper"))
}

// puts has the directory put somebody into a group.
func (p *productsConnected) puts(group, address string) {
	p.w.T.Helper()
	directoryChangesGroup(p.list, group, inSCIM{
		"op": "Add", "path": "members", "value": []inSCIM{{"value": p.list.idOf(address)}},
	})
}

// joins has the directory send Nina in the morning. By noon she is at Acme, and in the apps of the engineers alone.
func (p *productsConnected) joins() {
	w := p.w
	w.T.Helper()
	p.list.Sends(Listed{ExternalID: "hr-nina", Address: productsNinas, Name: "Nina Reyes", Active: true})
	p.puts(p.engineers, productsNinas)
	w.Pass(4 * time.Hour)
	p.nina = p.starts(productsNinas)
	guestHeardJoined(p.acme, p.nina.Person, identity.RoleMember)

	p.board, p.page = p.nina.Open(p.dashboards), p.nina.Open(p.sources)
	Equal(w.T, "what an engineer is in the dashboards", p.board.Role, "Editor")
	Equal(w.T, "what an engineer is in the sources", p.page.Role, "Writer")
	Equal(w.T, "the groups the sources are told of", directoryToldGroups(p.page), productsEngineers)
	Equal(w.T, "whether the customers are open to an engineer", p.nina.CannotOpen(p.customers).GetFits(), false)
}

// moves has the directory take Nina from the engineers to the sellers. What the one group opened is over, and the
// dashboards know her in her new role.
func (p *productsConnected) moves(t *testing.T) {
	w := p.w
	t.Helper()
	p.puts(p.sellers, productsNinas)
	directoryTakesOut(p.list, p.engineers, productsNinas)
	w.Settle()
	Equal(t, "whether she is in the dashboards as an engineer", appIsIn(p.board), false)
	Equal(t, "whether she is still in the sources", appIsIn(p.page), false)
	appHeardOf(t, p.sources, p.page)
	w.Pass(time.Minute + productsMoment)
	Equal(t, "how the dashboards answer her a minute later", appStatus(p.board), http.StatusFound)

	p.nina.Renew()
	Equal(t, "whether the sources are open to a seller", p.nina.CannotOpen(p.sources).GetFits(), false)
	p.board, p.page = p.nina.Open(p.dashboards), p.nina.Open(p.customers)
	Equal(t, "what a seller is in the dashboards", p.board.Role, "Viewer")
	Equal(t, "what a seller is in the customers", p.page.Role, "Keeper")
	Equal(t, "the groups the customers are told of", directoryToldGroups(p.page), productsSellers)
	directoryIsIn(p.nina, p.acme, identity.RoleMember)
}

// leaves has the directory switch two people off: a seller whose account Acme made, and a writer whose account is
// their own. Both are out of Acme's apps within a minute and out of all that is Acme's within five. The writer's own
// account goes on.
func (p *productsConnected) leaves(t *testing.T) {
	w := p.w
	t.Helper()
	leaver, writer := p.crew[2].Address, p.writers[1]
	desk := p.starts(leaver)
	board, page := desk.Open(p.dashboards), desk.Open(p.customers)
	writer.Renew()
	writer.Prove(p.sign.Account(writer.work))
	visits := []*Visit{desk.Enter(p.acme), writer.Enter(p.acme)}
	for _, visit := range visits {
		productsServes(visit)
	}

	Equal(t, "the answer when a seller is switched off", p.list.Drops(false, leaver).Status, http.StatusOK)
	Equal(t, "the answer when a writer is switched off", p.list.Drops(false, writer.work).Status, http.StatusOK)
	w.Settle()
	Equal(t, "whether the seller is still in the dashboards", appIsIn(board), false)
	Equal(t, "whether the seller is still in the customers", appIsIn(page), false)
	appHeardOf(t, p.customers, page)
	desk.Over(directorySwitchedOff)
	directoryKeptOut(writer.Device, p.acme)
	p.keepsTheirs(writer)

	w.Pass(time.Minute + productsMoment)
	Equal(t, "how the dashboards answer the seller a minute later", appStatus(board), http.StatusFound)
	w.Pass(4 * time.Minute)
	for _, visit := range visits {
		Equal(t, "whether a token of "+visit.Device.Person.Names[0]+" still opens Acme",
			w.Product.WouldServe(visit.Access, p.acme.ID), false)
		leavingHeard(w, "member.suspended", visit.Device.Person)
		p.acme.Admin().Audited("member_changed", visit.Device.Person, nil)
	}
	Equal(t, "whether a seller who stayed is still in the customers", appIsIn(p.page), true)
}

// losesHisPhone has Evan, who has no mail at work, attach his phone to the account Acme made for him. He loses it, and
// Bob takes it off. His desk goes on.
func (p *productsConnected) losesHisPhone() {
	w, evan := p.w, p.evan.Person
	w.T.Helper()
	p.bob().SetRule(attachedKinds(true, false), Members(Ways(pb.Way_WAY_COMPANY, pb.Way_WAY_PHONE_CODE)))
	evan.NowReads(attachedNumber)
	p.evan.Renew()
	p.evan.Prove(p.sign.Account(directoryEvans))
	number := p.evan.Add(evan.Code(attachedNumber))
	Equal(w.T, "whether the phone is only attached to Evan's account", number.GetAttached(), true)
	w.Pass(codeEvery)
	lost := evan.Device("Lost phone")
	lost.SignIn(evan.Code(attachedNumber))
	directoryIsIn(lost, p.acme, identity.RoleMember)

	admin := p.bob()
	attached := admin.Sees(directoryEvans).GetAttached()
	if len(attached) != 1 || attached[0].GetId() != number.GetId() || strings.Contains(attached[0].GetShown(), attachedNumber[2:]) {
		w.T.Fatalf("Bob must see one phone at Evan's address, and not its number, and sees %s", inWords(attached))
	}
	Do(w, admin.RemoveAttachedLogin, &pb.RemoveAttachedLoginRequest{
		TenantId: p.acme.ID, UserId: evan.ID, AttachedLoginId: number.GetId(),
	})
	lost.Over("attached_removed")
	directoryIsIn(p.evan, p.acme, identity.RoleMember)
	arrivalLetter(w, directoryEvans, "way_removed")
	line := p.acme.Admin().Audited("attached_removed", evan, nil)
	Equal(w.T, "who took Evan's phone off", line.GetActorUserId(), p.acme.Founder.Person.ID)
}

// takesNothingElse is the rule of a company whose people come by its own sign-in alone. Bob may come past it.
func (p *productsConnected) takesNothingElse() {
	p.w.T.Helper()
	p.bob().SetRule(attachedKinds(false, false), Members(Ways(pb.Way_WAY_COMPANY)), connectionPast(p.acme.Founder.Person))
}

// isDown has Acme's page get new keys, and then answer nothing for an hour. Who is inside goes on. Who comes reads
// why they cannot, and comes in once it answers again. Bob comes in past the rule, as he was named for it.
func (p *productsConnected) isDown() {
	w, reader, writer := p.w, p.readers[0], p.writers[0]
	w.T.Helper()
	p.takesNothingElse()
	w.Pass(time.Minute) // The service reads the keys of a server no more often.
	p.sign.Rotates()
	reader.Person.Device("Tablet").SignIn(p.sign.Account(reader.work))

	// The service starts again in that hour, and has nothing of the page in its memory.
	p.sign.Server.Is(Gone)
	w.Restart()
	p.evan.Works()
	directoryIsIn(p.evan, p.acme, identity.RoleMember)
	kiosk := reader.Person.Device("Kiosk")
	broken := kiosk.CannotBegin(p.sign.Account(reader.work), pb.ProofUse_PROOF_USE_SIGN_IN,
		connect.CodeUnavailable, refusal.ConnectionBroken)
	if !strings.Contains(broken.Says, "sign-in does not work") || len(broken.Steps()) > 0 {
		w.T.Errorf("whoever comes must read that Acme's sign-in does not work, and nothing to do instead: %q, %v",
			broken.Says, broken.Steps())
	}
	home := writer.Person.Device("Home")
	home.SignIn(writer.passkey)
	Asks(w.T, home.CannotEnter(p.acme, refusal.EntryMoreProof).Steps(), pb.Way_WAY_COMPANY)
	p.comesPast()

	w.Pass(time.Hour)
	p.sign.Server.Is(Well)
	kiosk.SignIn(p.sign.Account(reader.work))
	directoryIsIn(kiosk, p.acme, identity.RoleMember)
	home.Renew()
	home.Prove(p.sign.Account(writer.work))
	directoryIsIn(home, p.acme, identity.RoleMember)
}

// comesPast has Bob come in from a device that never saw Acme's page, with his passkey. He sees what is set up, and
// whoever governs Acme is told.
func (p *productsConnected) comesPast() {
	w, bob := p.w, p.acme.Founder.Person
	w.T.Helper()
	passkey, has := newestKey[*Passkey](bob)
	if !has {
		w.T.Fatal("Bob may come past the rule, and has no passkey to do it with")
	}
	hotel := bob.Device("Hotel")
	hotel.SignIn(passkey)
	Asks(w.T, hotel.CannotEnter(p.acme, refusal.EntryMoreProof).Steps(), pb.Way_WAY_COMPANY)
	visit := connectionPastRule(hotel, p.acme)
	Equal(w.T, "whether Bob's token says that he came past the rule", visit.Claims().BreakGlass, true)
	Equal(w.T, "how many sign-ins he sees", len(connectionListed(visit)), 1)
	Equal(w.T, "how many letters tell of it", connectionTold(bob, "break_glass_used"), 1)
}

// isReplaced has Acme change its SAML server's certificate twice. The first time the old one is gone at once, and
// nobody comes in until the service has read the new one. The second time both are published for an hour, as they
// should be, and nobody notices.
func (p *productsConnected) isReplaced() {
	w, reader := p.w, p.readers[2]
	w.T.Helper()
	first, second := w.CertifiedKey(p.sign.host, time.Time{}), w.CertifiedKey(p.sign.host, time.Time{})
	van := reader.Person.Device("Van")
	comes := func() {
		w.T.Helper()
		van.SignIn(p.sign.Account(reader.work))
		directoryIsIn(van, p.acme, identity.RoleMember)
	}

	p.sign.SignsWith(first)
	connectionRefused(van.Begin(p.sign.Account(reader.work), pb.ProofUse_PROOF_USE_SIGN_IN),
		connect.CodeUnauthenticated, refusal.ConnectionAnswerInvalid)
	directoryIsIn(p.evan, p.acme, identity.RoleMember)
	w.Pass(time.Hour)
	comes()

	p.sign.SignsWith(first, second)
	comes()
	w.Pass(time.Hour)
	p.sign.SignsWith(second)
	comes()
}

// isDownUnseen has a SAML page answer nothing for an hour. The service asks it nothing when somebody comes, so it goes
// on with what it has read before.
func (p *productsConnected) isDownUnseen() {
	w, reader := p.w, p.readers[3]
	w.T.Helper()
	p.sign.Server.Is(Gone)
	w.Pass(time.Hour)
	directoryIsIn(p.evan, p.acme, identity.RoleMember)
	p.sign.Server.Is(Well)
	reader.Person.Device("Van").SignIn(p.sign.Account(reader.work))
}

// changesProvider has Acme go from one kind of sign-in to the other. Bob sets the new one up beside the old one, which
// goes on, and nobody else can use it. The moment he has come through it himself it takes the old one's place.
func (p *productsConnected) changesProvider() {
	w, reader := p.w, p.readers[1]
	w.T.Helper()
	p.takesNothingElse()
	was, admin := p.sign, p.bob()
	next := p.acme.signIn(!was.SAML)
	next.drafts(admin)
	Equal(w.T, "how the new sign-in stands", next.Connection.GetState(), pb.ConnectionState_CONNECTION_STATE_DRAFT)
	Equal(w.T, "the sign-in it is to take the place of", next.Connection.GetReplacesConnectionId(), was.Connection.GetId())
	Equal(w.T, "how many sign-ins Bob sees", len(connectionListed(admin)), 2)
	reader.Person.Device("Tram").SignIn(was.Account(reader.work))
	p.evan.Renew()
	p.evan.CannotBegin(next.Account(directoryEvans), pb.ProofUse_PROOF_USE_SESSION,
		connect.CodeFailedPrecondition, refusal.ConnectionOnlyTried)

	// The new page takes Bob for Evan the first time, so it is not turned on.
	connectionRefused(admin.Device.Begin(next.Account(directoryEvans), pb.ProofUse_PROOF_USE_SESSION),
		connect.CodeFailedPrecondition, refusal.ConnectionNotTheirAddress)
	Equal(w.T, "how many sign-ins there are after a try that went wrong", len(connectionListed(admin)), 2)
	told := connectionTold(p.acme.Founder.Person, "sign_in_changed")
	w.Pass(time.Second)
	next.tries(admin)
	left := connectionListed(admin)
	Equal(w.T, "how many sign-ins are left", len(left), 1)
	Equal(w.T, "the id of the one that is left", left[0].GetId(), was.Connection.GetId())
	Equal(w.T, "whether Bob is told of the change", connectionTold(p.acme.Founder.Person, "sign_in_changed") > told, true)
	p.sign = next

	was.Server.Is(Gone)
	directoryIsIn(p.evan, p.acme, identity.RoleMember)
	p.comeByTheNew()
}

// comeByTheNew has a reader, a writer and Evan sign in at Acme's new page. All of them come to the accounts they had.
func (p *productsConnected) comeByTheNew() {
	w := p.w
	w.T.Helper()
	for address, who := range map[string]*Person{
		p.readers[1].work: p.readers[1].Person, p.writers[2].work: p.writers[2].Person, directoryEvans: p.evan.Person,
	} {
		laptop := who.Device("New laptop")
		buttons := connectionButtons(laptop, &pb.FindWaysRequest{Address: address})
		if len(buttons) != 1 || buttons[0].GetConnectionId() != p.sign.Connection.GetId() {
			w.T.Fatalf("%s must be sent to Acme's one sign-in, and is offered %s", address, inWords(buttons))
		}
		laptop.SignIn(p.sign.Account(address))
		directoryIsIn(laptop, p.acme, identity.RoleMember)
	}
}

// holdsSome has the directory drop five people within a minute where three may go at once. Bob keeps the other two.
func (p *productsConnected) holdsSome() {
	w := p.w
	w.T.Helper()
	directorySets(p.bob(), &pb.SetDirectoryRequest{HoldAbove: proto.Int32(3)})
	var dropped []string
	for _, one := range p.crew[10:15] {
		dropped = append(dropped, one.Address)
	}
	Equal(w.T, "the answer to the last of five who are dropped", p.list.Drops(true, dropped...).Status, http.StatusNoContent)
	w.Settle()
	Equal(w.T, "how many wait for Bob", directoryShown(p.acme.Admin()).GetWaiting(), int32(2))
	Equal(w.T, "how often it was heard that the directory is held", len(w.Events.Heard("directory.held")), 1)
	arrivalLetter(w, directoryBobs, "directory_held")

	Equal(w.T, "how many wait once Bob said that they stay",
		directorySets(p.bob(), &pb.SetDirectoryRequest{DropWaiting: true}).GetWaiting(), int32(0))
	admin := p.acme.Admin()
	for i, address := range dropped {
		place := directoryPlace(admin, address)
		if i < 3 {
			Equal(w.T, "whether "+address+", who was dropped, has no place", place == nil, true)
			continue
		}
		Equal(w.T, "how the place of "+address+" stands, whom Bob kept", place.GetStatus(), identity.PlaceActive)
	}
}

// readsTheList has Bob read once a quarter what happened: who came, who was refused and why, and what he said of those
// whom the directory held back.
func (p *productsConnected) readsTheList() {
	w := p.w
	w.T.Helper()
	doorsUsedFor(90*Day, p.acme.Founder, p.evan)
	p.holdsSome()
	w.Pass(productsMoment)
	bob, evan, refused := p.acme.Founder.Person, p.evan.Person, productsLine{"refused", p.writers[0].Person}
	lines := productsTells(p.acme.Admin(),
		productsLine{"connection_changed", bob}, productsLine{"directory_changed", bob},
		productsLine{"entered", p.readers[0].Person}, productsLine{"member_changed", p.writers[1].Person},
		productsLine{"attached_removed", evan}, refused, productsLine{"break_glass", bob},
		productsLine{"connection_changed", bob}, productsLine{"directory_changed", bob})
	for _, one := range p.earlier() {
		came := slices.IndexFunc(lines, productsLine{"entered", one.Person}.is)
		if came < 0 {
			w.T.Errorf("%s came to Acme, and the list does not say so", one.work)
			continue
		}
		Equal(w.T, "the address somebody came by", lines[came].GetActorAddress(), one.work)
	}
	line := lines[slices.IndexFunc(lines, refused.is)]
	Equal(w.T, "whether somebody who was refused came in", line.GetSuccess(), false)
	Equal(w.T, "why they were refused", line.GetReason(), "more_proof_needed")
}

// productsConnectsAll tells the whole story, from the day Acme connects to the day Bob reads the list.
func productsConnectsAll(t *testing.T) {
	p := newProductsConnected(t, false, Okta)
	productsGoes(p.w, p.goesOn,
		p.isConnected, p.comeBack, p.opensApps, p.joins, func() { p.moves(t) }, func() { p.leaves(t) },
		p.losesHisPhone, p.isDown, p.changesProvider, p.isReplaced, p.readsTheList)
}

// productsConnectsInADay looks at the first day alone, of all forty. One of the twelve is no longer at Acme, and
// somebody else has the address by now.
func productsConnectsInADay(t *testing.T) {
	p := newProductsConnected(t, true, Entra)
	p.isConnected()
	once := p.writers[len(p.writers)-1]
	p.writers = p.writers[:len(p.writers)-1]
	p.comeBack()
	p.isAnothers(once)
	for _, one := range p.crew[1:] {
		p.starts(one.Address)
	}
	p.goesOn()
	Equal(t, "how many are at Acme in the evening, with Bob",
		len(Do(p.w, p.acme.Admin().ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: p.acme.ID}).GetMembers()), productsForty+1)
}

// productsJoinMoveAndLeave tells of a joiner, a mover and leavers, for each way that directories write.
func productsJoinMoveAndLeave(t *testing.T) {
	for _, writes := range directoryDialects {
		t.Run(string(writes), func(t *testing.T) {
			t.Parallel()
			p := newProductsConnected(t, false, writes)
			p.comeBack()
			productsGoes(p.w, p.goesOn, p.opensApps, p.joins, func() { p.moves(t) }, func() { p.leaves(t) })
		})
	}
}

// productsPageIsDown tells of a page that does not answer, and of what the service knows such a page by being replaced.
func productsPageIsDown(t *testing.T) {
	t.Run("oidc", func(t *testing.T) {
		t.Parallel()
		p := newProductsConnected(t, false, Entra)
		p.comeBack()
		productsGoes(p.w, p.goesOn, p.isDown)
	})
	t.Run("saml", func(t *testing.T) {
		t.Parallel()
		p := newProductsConnected(t, true, Okta)
		p.comeBack()
		productsGoes(p.w, p.goesOn, p.takesNothingElse, p.isReplaced, p.isDownUnseen)
	})
}

// productsChangesProvider goes from SAML to OpenID Connect. The whole story goes the other way.
func productsChangesProvider(t *testing.T) {
	p := newProductsConnected(t, true, Okta)
	p.comeBack()
	p.changesProvider()
	p.goesOn()
}

// productsDirectoryIsQuiet has the directory send nothing for a week. Bob sees since when, those who run the service
// have it in their log, and nobody loses anything by it.
func productsDirectoryIsQuiet(t *testing.T) {
	p := newProductsConnected(t, false, Entra)
	w := p.w
	before := directoryShown(p.acme.Admin())
	Equal(t, "when the directory was last heard from", before.GetLastHeardAt(), timestamppb.New(w.Clock.Now()))
	Equal(t, "how often it was written that directories are quiet", w.Log.Count("directories_quiet", "", ""), 0)

	for _, days := range []Span{5 * Day, 2 * Day} { // A session that nobody uses for a week is over.
		w.Pass(days)
		p.goesOn()
	}
	quiet := directoryShown(p.acme.Admin())
	Equal(t, "when a quiet directory was last heard from", quiet.GetLastHeardAt(), before.GetLastHeardAt())
	Equal(t, "how many people it has all the same", quiet.GetActivePeople(), before.GetActivePeople())
	written := w.Log.Count("directories_quiet", "", "")
	Equal(t, "whether it was written that a directory is quiet", written > 0, true)
	directoryIsIn(p.evan, p.acme, identity.RoleMember)
	p.starts(p.crew[1].Address)

	p.list.Sends(Listed{ExternalID: "hr-nina", Address: productsNinas, Name: "Nina Reyes", Active: true})
	Equal(t, "when a directory was last heard from that came back",
		directoryShown(p.acme.Admin()).GetLastHeardAt(), timestamppb.New(w.Clock.Now()))
	w.Pass(2 * time.Hour)
	Equal(t, "how often it was written once it came back", w.Log.Count("directories_quiet", "", ""), written)
}
