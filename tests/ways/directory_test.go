//go:build e2e

package ways

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// Whom the directory of Acme sends. Alice has an account of her own, and holds her address at Acme beside the one it
// began with. Nobody knows Evan. Carol and Erin read their mail elsewhere, and their directory has only that address.
const (
	directoryOwn    = "alice@example.com"
	directoryWork   = "alice@acme.example"
	directoryEvans  = "evan@acme.example"
	directoryCarols = "carol@example.com"
	directoryErins  = "erin@example.com"
	directoryBobs   = "bob@acme.example"
	directoryOmars  = "omar@acme.example"
)

// scimGroups is where a directory sends its groups, and scimGroup what SCIM calls one.
const (
	scimGroups = "/Groups"
	scimGroup  = "urn:ietf:params:scim:schemas:core:2.0:Group"
)

// directorySwitchedOff is why a session ended whose holder a directory switched off.
const directorySwitchedOff = "account_suspended"

// TestADirectorySendsJoinersAndLeavers connects a company's directory, which from then on adds, switches off and
// removes by itself. All of it is played by a directory that writes as Entra does and by one that writes as Okta does.
func TestADirectorySendsJoinersAndLeavers(t *testing.T) {
	t.Parallel()
	for _, writes := range directoryDialects {
		t.Run(string(writes), func(t *testing.T) {
			t.Parallel()
			plays := func(part func(*testing.T, Dialect)) func(*testing.T) {
				return func(t *testing.T) { part(t, writes) }
			}
			kindsShow(t,
				kindsPart{"people come and go", plays(directoryComeAndGo)},
				kindsPart{"somebody signs in by Acme's own way on their first day", plays(directoryFirstDay)},
				kindsPart{"groups", plays(directoryGroups)},
				kindsPart{"a rule for one of its groups", plays(directoryGroupRule)},
				kindsPart{"an address that changes", plays(directoryAddressChanges)},
				kindsPart{"more leave than may", plays(directoryTooManyLeave)},
				kindsPart{"the token", plays(directoryToken)},
				kindsPart{"what is no SCIM", plays(directoryNoSCIM)},
				kindsPart{"filters and pages", plays(directoryPages)},
				kindsPart{"nobody takes out the last owner", plays(directoryLastOwner)},
				kindsPart{"Bob removes somebody after the directory added them", plays(directoryRemovedByHand)},
				kindsPart{"Bob suspends somebody after the directory added them", plays(directorySuspendedByHand)},
				kindsPart{"Bob lets in somebody after the directory switched them off", plays(directoryLetInByHand)},
			)
		})
	}
}

// directoryAlice is Alice as the directory has her.
func directoryAlice() Listed {
	return Listed{ExternalID: "hr-alice", Address: directoryWork, Name: "Alice Jones", Active: true}
}

// directoryEvan is somebody whom no company and no account knows.
func directoryEvan() Listed {
	return Listed{ExternalID: "hr-evan", Address: directoryEvans, Name: "Evan Reed", Active: true}
}

// directoryCrew are so many people whom nobody knows, at Acme's address. Their names begin with the same word.
func directoryCrew(word string, many int) []Listed {
	crew := make([]Listed, many)
	for i := range crew {
		name := word + strconv.Itoa(i+1)
		crew[i] = Listed{ExternalID: "hr-" + name, Address: name + "@acme.example", Name: "Sam " + name, Active: true}
	}
	return crew
}

// directoryAcme is a company that may make accounts for its people, with its directory connected.
func directoryAcme(t *testing.T, writes Dialect) (*World, *Company, *Directory) {
	t.Helper()
	w := New(t, attackedMayMakeAccounts()...)
	acme := w.Company("Acme", w.Person(directoryBobs), "acme.example")
	return w, acme, acme.Admin().ConnectDirectory(writes)
}

// directoryShown is what an admin reads of the company's directory.
func directoryShown(admin *Visit) *pb.Directory {
	admin.w.T.Helper()
	return Do(admin.w, admin.GetDirectory, &pb.GetDirectoryRequest{TenantId: admin.Company.ID}).GetDirectory()
}

// directorySets has an admin say something of the directory, and returns how it is after.
func directorySets(admin *Visit, change *pb.SetDirectoryRequest) *pb.Directory {
	admin.w.T.Helper()
	change.TenantId = admin.Company.ID
	return Do(admin.w, admin.SetDirectory, change).GetDirectory()
}

// directoryWrites sends the state and the address of somebody whom the service has, whatever it has of them, where a
// sync leaves out what is as it was. Entra changes the two, and Okta sends the person whole.
func directoryWrites(d *Directory, id string, who Listed) Answered {
	d.w.T.Helper()
	if d.Writes == Okta {
		return d.Calls(http.MethodPut, scimUsers+"/"+id, d.w.asJSON(d.whole(who, id)))
	}
	return d.Calls(http.MethodPatch, scimUsers+"/"+id, d.w.asJSON(patchInSCIM(
		replaces(`emails[type eq "work"].value`, who.Address), replaces("userName", who.Address),
		replaces("active", inWord(who.Active)),
	)))
}

// directoryRepeats says of somebody once more what the directory said last. That is no refusal.
func directoryRepeats(d *Directory, who Listed) {
	d.w.T.Helper()
	Equal(d.w.T, "the answer to "+who.Address+" sent once more, as they are",
		directoryWrites(d, d.idOf(who.Address), who).Status, http.StatusOK)
}

// directoryRefuses checks a refusal, which the directory shows its admin: so it must say something.
func directoryRefuses(d *Directory, what string, answered Answered, status int) {
	d.w.T.Helper()
	Equal(d.w.T, "the answer to "+what, answered.Status, status)
	if answered.Says == "" {
		d.w.T.Errorf("%s was refused, and the admin of the directory is not told why", what)
	}
}

// directoryWith is the same directory with another token, or with none where it is empty.
func directoryWith(d *Directory, token string) *Directory {
	return &Directory{w: d.w, Company: d.Company, Writes: d.Writes, URL: d.URL, Token: token}
}

// directoryPasses is what the service answers a directory that reads its people with a token.
func directoryPasses(d *Directory, token string) int {
	d.w.T.Helper()
	return directoryWith(d, token).Calls(http.MethodGet, scimUsers+"?count=1", "").Status
}

// directorySetsUp gives somebody whose account the company made a password: Bob hands them a code, and they choose one.
func directorySetsUp(c *Company, who *Person) (*Device, Password) {
	c.w.T.Helper()
	key, desk := Password{Name: who.Names[0], Secret: kindsSecret}, who.Device("Desk")
	code := kindsHands(c.Admin(), &kindsMade{Person: who, name: key.Name})
	kindsSetsUp(desk, kindsSetUp(code, key.Name, key.Secret))
	who.keeps(key)
	return desk, key
}

// directoryHired sends somebody whom nobody knows, and sets them up.
func directoryHired(d *Directory, who Listed) (*Device, Password) {
	d.w.T.Helper()
	d.Sends(who)
	made := d.w.Person(who.Address)
	made.ID = directoryPlace(d.Company.Admin(), who.Address).GetUserId()
	return directorySetsUp(d.Company, made)
}

// directoryOut checks that a device is signed out. Whoever holds it is not told why.
func directoryOut(d *Device) {
	d.w.T.Helper()
	_, refused := Try(d.w, d.GetCurrentUser, &pb.GetCurrentUserRequest{})
	if refused == nil {
		d.w.T.Fatalf("the session on %q must be over, and its token still passes", d.Name)
	}
	Equal(d.w.T, "how the session on "+d.Name+" is refused", refused.Code, connect.CodeUnauthenticated)
}

// directoryKeptOut checks that somebody with an account of their own does not come into the company, and loses nothing
// else by it.
func directoryKeptOut(d *Device, c *Company) {
	d.w.T.Helper()
	d.Renew()
	d.CannotEnter(c, refusal.TenantNotMember)
	d.Works()
}

// directoryIsIn checks that somebody comes into the company, and as what.
func directoryIsIn(d *Device, c *Company, role string) {
	d.w.T.Helper()
	d.Renew()
	Equal(d.w.T, "what the one on "+d.Name+" is at "+c.Name, d.Enter(c).Claims().TenantRole, role)
}

// directoryStory is Acme with a directory that has Alice, Evan and two people at private addresses.
type directoryStory struct {
	w     *World
	acme  *Company
	list  *Directory
	alice *Person
	evan  *Person

	// phone is signed in as Alice by her passkey alone. had and name are what her account had before Acme knew of her.
	phone   *Device
	passkey *Passkey
	had     []string
	name    string
	// tablet proved her address at Acme as well, and reception that address alone.
	tablet, reception *Device
	// desk is Evan's first device, home the one he signs in on later, and secret his password.
	desk, home *Device
	secret     Password
	// carols is somebody else's, who was invited.
	carols *Device

	// The two as the directory has them now.
	listedAlice, listedEvan Listed
}

func directoryComeAndGo(t *testing.T, writes Dialect) {
	w := New(t, attackedMayMakeAccounts()...)
	s := &directoryStory{
		w: w, alice: w.Person(directoryOwn, directoryWork), evan: w.Person(directoryEvans),
		listedAlice: directoryAlice(), listedEvan: directoryEvan(),
	}
	// Long before Acme came, Alice added her address there to her account.
	laptop := s.alice.SignUp()
	laptop.Add(s.alice.Code(directoryWork))
	s.passkey = laptop.MakePasskey("Laptop")
	s.phone = s.alice.Device("Phone")
	s.phone.SignIn(s.passkey)
	w.Pass(time.Second)

	s.acme = w.Company("Acme", w.Person(directoryBobs), "acme.example")
	s.list = s.acme.Admin().ConnectDirectory(writes)
	s.had, s.name = attackedHolds(s.phone), attackedNamed(s.phone)

	s.learnsTheService()
	s.sendsAlice()
	s.aliceProvesIt()
	s.sendsEvan()
	s.sendsPrivateAddresses()
	s.switchesOff()
	s.switchesOn()
	s.renames()
	s.bobReads()
	s.deletesEvan()
	s.deletesAlice()
}

// learnsTheService has the directory read what the service can do, as an admin's first test of the connection does.
func (s *directoryStory) learnsTheService() {
	s.w.T.Helper()
	type can struct {
		Supported bool `json:"supported"`
	}
	var able struct {
		Patch  can `json:"patch"`
		Filter can `json:"filter"`
		Bulk   can `json:"bulk"`
	}
	s.list.reads("/ServiceProviderConfig", &able)
	Equal(s.w.T, "whether a part of somebody may be changed alone", able.Patch.Supported, true)
	Equal(s.w.T, "whether somebody may be looked for", able.Filter.Supported, true)
	Equal(s.w.T, "whether many changes may come in one call", able.Bulk.Supported, false)

	for path, want := range map[string][]string{
		"/ResourceTypes": {"User", "Group"}, "/Schemas": {scimUser, scimGroup},
	} {
		var page struct {
			Total     int `json:"totalResults"`
			Resources []struct {
				ID string `json:"id"`
			} `json:"Resources"`
		}
		s.list.reads(path, &page)
		var ids []string
		for _, one := range page.Resources {
			ids = append(ids, one.ID)
		}
		Equal(s.w.T, "what the directory finds at "+path, ids, want)
		Equal(s.w.T, "how much it is told there is at "+path, page.Total, len(want))
	}
}

// sendsAlice adds somebody who has the address from before Acme had the domain. Nobody but her can say that she still
// reads it, so nothing of hers changes until she does.
func (s *directoryStory) sendsAlice() {
	w := s.w
	w.T.Helper()
	Equal(w.T, "whether the directory finds Alice before it sent her", s.list.looksUp("userName", directoryWork) == nil, true)
	s.list.Sends(s.listedAlice)
	directoryRepeats(s.list, s.listedAlice)
	w.Settle()

	admin := s.acme.Admin()
	Equal(w.T, "whether Alice has a place before she proved her address", admin.Place(s.alice) == nil, true)
	Equal(w.T, "whether Bob sees that her address is from before Acme", admin.Sees(directoryWork).GetFromBefore(), true)
	waits := leavingHeard(w, "directory.waits", s.alice)
	Equal(w.T, "which company waits for Alice", waits.TenantID, s.acme.ID)
	arrivalLetter(w, directoryWork, "directory_waits")
	directoryKeptOut(s.phone, s.acme)
	Equal(w.T, "what Alice's account has after a directory sent her", attackedHolds(s.phone), s.had)
	Equal(w.T, "the name her account shows after it", attackedNamed(s.phone), s.name)
}

// aliceProvesIt has Alice show that she still reads the address. She is in at once, and Bob makes her an admin.
func (s *directoryStory) aliceProvesIt() {
	w := s.w
	w.T.Helper()
	w.Pass(codeEvery)
	s.tablet = s.alice.Device("Tablet")
	s.tablet.SignIn(s.passkey)
	s.tablet.Prove(s.alice.Code(directoryWork))
	w.Settle()
	guestHeardJoined(s.acme, s.alice, identity.RoleMember)
	directoryIsIn(s.phone, s.acme, identity.RoleMember)

	place := s.acme.Admin().Place(s.alice)
	Equal(w.T, "whose account Alice has at Acme", place.GetAccountKind(), pb.AccountKind_ACCOUNT_KIND_PERSONAL)
	Equal(w.T, "the address she belongs by", place.GetThrough(), directoryWork)
	doorsGivesRole(s.acme.Admin(), s.alice, identity.RoleAdmin, identity.DutyPeople)
}

// sendsEvan adds somebody nobody knows, and adds them again, as a directory does that never got the answer.
func (s *directoryStory) sendsEvan() {
	w := s.w
	w.T.Helper()
	s.list.Sends(s.listedEvan)
	admin := s.acme.Admin()
	place := directoryPlace(admin, directoryEvans)
	Equal(w.T, "whose account Evan has", place.GetAccountKind(), pb.AccountKind_ACCOUNT_KIND_MANAGED)
	Equal(w.T, "what Evan is at Acme", place.GetRole(), identity.RoleMember)
	s.evan.ID = place.GetUserId()

	id, before := s.list.idOf(directoryEvans), doorsRoles(admin)
	answered := s.list.Calls(http.MethodPost, scimUsers, w.asJSON(s.list.whole(s.listedEvan, "")))
	Equal(w.T, "the answer to Evan sent as new once more", answered.Status, http.StatusCreated)
	var back scimEntry
	if err := json.Unmarshal(answered.Body, &back); err != nil {
		w.T.Fatalf("the directory sent Evan as new once more, and cannot read the answer: %v", err)
	}
	Equal(w.T, "the id it is given for Evan then", back.ID, id)
	Equal(w.T, "who is at Acme after it", doorsRoles(admin), before)
	w.Settle()
	guestHeardJoined(s.acme, s.evan, identity.RoleMember)

	s.desk, s.secret = directorySetsUp(s.acme, s.evan)
	directoryIsIn(s.desk, s.acme, identity.RoleMember)
	Equal(w.T, "the name Evan's account shows", attackedNamed(s.desk), s.listedEvan.Name)
}

// sendsPrivateAddresses adds two people at addresses that are not Acme's to give. Each gets an invitation. Carol takes
// hers up, and the directory drops Erin before she reads hers.
func (s *directoryStory) sendsPrivateAddresses() {
	w := s.w
	w.T.Helper()
	carol := Listed{ExternalID: "hr-carol", Address: directoryCarols, Name: "Carol Diaz", Active: true}
	s.list.Sends(carol, Listed{ExternalID: "hr-erin", Address: directoryErins, Name: "Erin Park", Active: true})
	directoryRepeats(s.list, carol)
	w.Settle()
	for _, address := range []string{directoryCarols, directoryErins} {
		Equal(w.T, "whether "+address+" has a place before anybody said yes", directoryPlace(s.acme.Admin(), address) == nil, true)
	}
	invited := func(address string) *Invitation {
		letter := arrivalLetter(w, address, invitationLetter)
		token := signInToken(w, letter.Link(w))
		w.secret("the link of an invitation that a directory caused", token)
		return &Invitation{Letter: letter, Token: token}
	}

	hers := invited(directoryCarols)
	s.carols = w.Person(directoryCarols).SignUp()
	w.Pass(codeEvery)
	s.carols.Renew()
	s.carols.Accept(hers, s.carols.Person.Code(directoryCarols))
	directoryIsIn(s.carols, s.acme, identity.RoleMember)
	Equal(w.T, "whose account Carol has at Acme",
		s.acme.Admin().Place(s.carols.Person).GetAccountKind(), pb.AccountKind_ACCOUNT_KIND_PERSONAL)

	late := invited(directoryErins)
	Equal(w.T, "the answer to a delete of somebody who was only invited",
		s.list.Drops(true, directoryErins).Status, http.StatusNoContent)
	erin := w.Person(directoryErins).SignUp()
	Refused(w, erin.AcceptTenantInvitation, &pb.AcceptTenantInvitationRequest{Token: late.Token},
		connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
	directoryKeptOut(erin, s.acme)
}

// switchesOff puts both out at once. Neither is removed: Bob sees them as suspended, and by whom.
func (s *directoryStory) switchesOff() {
	w := s.w
	w.T.Helper()
	w.Pass(codeEvery)
	s.reception = s.alice.Device("Reception")
	s.reception.SignIn(s.alice.Code(directoryWork))
	Equal(w.T, "the answer when Evan is switched off twice",
		s.list.Drops(false, directoryEvans, directoryEvans).Status, http.StatusOK)
	Equal(w.T, "the answer when Alice is switched off", s.list.Drops(false, directoryWork).Status, http.StatusOK)
	s.listedEvan.Active, s.listedAlice.Active = false, false
	w.Settle()

	admin := s.acme.Admin()
	for _, who := range []*Person{s.evan, s.alice} {
		leavingHeard(w, "member.suspended", who)
		Equal(w.T, "how often it was heard that "+who.ID+" was removed", len(guestHeard(w, "member.removed", who)), 0)
		place := admin.Place(who)
		Equal(w.T, "how the place stands of somebody who is switched off", place.GetStatus(), identity.PlaceSuspended)
		Equal(w.T, "whose word that is", place.GetSuspendedBy(), identity.SuspendedByDirectory)
	}

	// Evan has only what Acme gave him, so all of his ends. Alice loses what she opened with Acme's address, and keeps
	// what she opened with a passkey of her own.
	s.desk.Over(directorySwitchedOff)
	s.evan.Device("Home").CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, s.secret)
	s.reception.Over(directorySwitchedOff)
	directoryKeptOut(s.tablet, s.acme)
	directoryKeptOut(s.phone, s.acme)
}

// switchesOn brings both back as they were. What had ended stays ended.
func (s *directoryStory) switchesOn() {
	w := s.w
	w.T.Helper()
	s.listedEvan.Active, s.listedAlice.Active = true, true
	s.list.Sends(s.listedEvan, s.listedAlice)
	directoryRepeats(s.list, s.listedEvan)
	directoryRepeats(s.list, s.listedAlice)
	w.Settle()

	admin := s.acme.Admin()
	for _, who := range []*Person{s.evan, s.alice} {
		leavingHeard(w, "member.restored", who)
		place := admin.Place(who)
		Equal(w.T, "how the place stands of somebody who is switched on", place.GetStatus(), identity.PlaceActive)
		Equal(w.T, "whose word a suspension is that is over", place.GetSuspendedBy(), "")
	}
	Equal(w.T, "the duties Alice has again", admin.Place(s.alice).GetDuties(), []string{identity.DutyPeople})
	s.phone.Again()
	directoryIsIn(s.phone, s.acme, identity.RoleAdmin)

	directoryOut(s.desk)
	directoryOut(s.reception)
	s.tablet.Again()
	directoryIsIn(s.tablet, s.acme, identity.RoleAdmin)
	s.home = s.evan.Device("Home")
	s.home.SignIn(s.secret)
	directoryIsIn(s.home, s.acme, identity.RoleMember)
}

// renames changes both names. Evan's account is Acme's, and shows the new one. Alice's is hers, and only the directory
// reads its own word for her.
func (s *directoryStory) renames() {
	w := s.w
	w.T.Helper()
	s.listedEvan.Name, s.listedAlice.Name = "Evan Hall", "Alicia Smith"
	s.list.Sends(s.listedEvan, s.listedAlice)
	s.home.Renew()
	Equal(w.T, "the name Evan's account shows after a change", attackedNamed(s.home), s.listedEvan.Name)
	s.phone.Renew()
	Equal(w.T, "the name Alice's account shows after a change", attackedNamed(s.phone), s.name)
	for _, who := range []Listed{s.listedEvan, s.listedAlice} {
		found := s.list.looksUp("externalId", who.ExternalID)
		if found == nil {
			w.T.Fatalf("the directory gave %s another name, and finds nobody any more", who.Address)
		}
		Equal(w.T, "the name the directory reads of "+who.Address, found.Name.Given+" "+found.Name.Family, who.Name)
	}
}

// bobReads checks what an admin is shown of the directory after a quiet hour and one more call.
func (s *directoryStory) bobReads() {
	w := s.w
	w.T.Helper()
	w.Pass(time.Hour)
	now := w.Clock.Now()
	directoryRepeats(s.list, s.listedEvan)
	shown := directoryShown(s.acme.Admin())
	Equal(w.T, "whether the directory is connected", shown.GetSet(), true)
	Equal(w.T, "whether it was connected before this hour", shown.GetSetAt().AsTime().Before(now.Add(-time.Hour)), true)
	Equal(w.T, "whether it was heard of in this hour", shown.GetLastHeardAt().AsTime().Before(now), false)
	Equal(w.T, "how many people the directory has", shown.GetActivePeople(), int32(3))
	Equal(w.T, "how many wait for Bob's yes", shown.GetWaiting(), int32(0))
}

// deletes takes somebody out twice. The second time there is nobody with that id.
func (s *directoryStory) deletes(address string) {
	w := s.w
	w.T.Helper()
	path := scimUsers + "/" + s.list.idOf(address)
	Equal(w.T, "the answer to a delete of "+address, s.list.Drops(true, address).Status, http.StatusNoContent)
	directoryRefuses(s.list, "a second delete of "+address, s.list.Drops(true, address), http.StatusNotFound)
	directoryRefuses(s.list, "a look at "+address+" after the delete", s.list.Calls(http.MethodGet, path, ""), http.StatusNotFound)
	w.Settle()
}

// deletesEvan ends an account that Acme made: nothing opens it any more.
func (s *directoryStory) deletesEvan() {
	w := s.w
	w.T.Helper()
	s.home.Renew()
	s.deletes(directoryEvans)
	Equal(w.T, "whether Evan has a place after the delete", s.acme.Admin().Place(s.evan) == nil, true)
	directoryOut(s.home)
	s.evan.Device("Library").CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, s.secret)
}

// deletesAlice takes her out of Acme, with the address that is Acme's. The rest of her account is as it was before.
func (s *directoryStory) deletesAlice() {
	w := s.w
	w.T.Helper()
	s.deletes(directoryWork)
	admin := s.acme.Admin()
	Equal(w.T, "whether Alice has a place after the delete", admin.Place(s.alice) == nil, true)
	leavingHeard(w, "member.removed", s.alice)
	Equal(w.T, "how often it was heard that her address was taken back", kindsHeard(w, "address.taken_back", directoryWork), 1)
	admin.Audited("member_changed", s.alice, nil)

	directoryKeptOut(s.phone, s.acme)
	Equal(w.T, "whether she still has Acme's address", kindsHolds(s.phone, directoryWork), false)
	Equal(w.T, "what her account has beside Acme's",
		attackedLess(attackedHolds(s.phone), directoryWork, s.acme.ID), attackedLess(s.had, directoryWork, s.acme.ID))
	Equal(w.T, "the name her account shows in the end", attackedNamed(s.phone), s.name)
	s.alice.Device("Library").SignIn(s.passkey)

	directoryIsIn(s.carols, s.acme, identity.RoleMember)
	Equal(w.T, "how many people the directory has left", directoryShown(admin).GetActivePeople(), int32(1))
}

// directoryFirstDay has somebody come to an account that was made for them by the company's own sign-in, with nothing
// handed to them before.
func directoryFirstDay(t *testing.T, writes Dialect) {
	w, acme, list := directoryAcme(t, writes)
	sign := acme.Admin().OwnSignIn(false)
	list.Sends(directoryEvan())
	evan := w.Person(directoryEvans)
	evan.ID = directoryPlace(acme.Admin(), directoryEvans).GetUserId()

	desk := evan.Device("Desk")
	desk.SignIn(sign.Account(directoryEvans))
	directoryIsIn(desk, acme, identity.RoleMember)
	Equal(t, "whose account Evan came to",
		acme.Admin().Place(evan).GetAccountKind(), pb.AccountKind_ACCOUNT_KIND_MANAGED)
}

// directoryGroup is a group as the service answers it to a directory.
type directoryGroup struct {
	ID      string `json:"id"`
	Name    string `json:"displayName"`
	Members []struct {
		Value string `json:"value"`
	} `json:"members"`
}

// directoryAddsGroup has a directory send a new group with somebody in it, and returns its id. Entra sends a group that
// is empty and puts people in after, and Okta sends both at once.
func directoryAddsGroup(d *Directory, name, address string) string {
	w := d.w
	w.T.Helper()
	body := inSCIM{"schemas": []string{scimGroup}, "displayName": name}
	if d.Writes == Entra {
		body["externalId"], body["members"], body["meta"] = "hr-"+name, []inSCIM{}, inSCIM{"resourceType": "Group"}
	} else {
		body["members"] = []inSCIM{{"value": d.idOf(address), "display": address}}
	}
	answered := d.Calls(http.MethodPost, scimGroups, w.asJSON(body))
	Equal(w.T, "the answer to a new group", answered.Status, http.StatusCreated)
	var made directoryGroup
	if err := json.Unmarshal(answered.Body, &made); err != nil || made.ID == "" {
		w.T.Fatalf("the directory sent a group, and was given no id for it: %v", err)
	}
	if d.Writes == Entra {
		directoryChangesGroup(d, made.ID, inSCIM{
			"op": "Add", "path": "members", "value": []inSCIM{{"$ref": nil, "value": d.idOf(address)}},
		})
	}
	return made.ID
}

// directoryChangesGroup changes a part of a group.
func directoryChangesGroup(d *Directory, id string, change inSCIM) {
	d.w.T.Helper()
	Equal(d.w.T, "the answer to a change of a group",
		d.Calls(http.MethodPatch, scimGroups+"/"+id, d.w.asJSON(patchInSCIM(change))).Status, http.StatusNoContent)
}

// directoryTakesOut takes somebody out of a group.
func directoryTakesOut(d *Directory, id, address string) {
	d.w.T.Helper()
	out := inSCIM{"op": "remove", "path": "members[value eq " + d.w.asJSON(d.idOf(address)) + "]"}
	if d.Writes == Entra {
		out = inSCIM{"op": "Remove", "path": "members", "value": []inSCIM{{"$ref": nil, "value": d.idOf(address)}}}
	}
	directoryChangesGroup(d, id, out)
}

// directoryRenamesGroup gives a group another name.
func directoryRenamesGroup(d *Directory, id, name string) {
	d.w.T.Helper()
	change := inSCIM{"op": "replace", "value": inSCIM{"id": id, "displayName": name}}
	if d.Writes == Entra {
		change = replaces("displayName", name)
	}
	directoryChangesGroup(d, id, change)
}

// directoryToldGroups are the groups an app was told of somebody when they came, in one line.
func directoryToldGroups(in *Inside) string {
	told, _ := in.said["groups"].([]any)
	names := make([]string, len(told))
	for i, one := range told {
		names[i], _ = one.(string)
	}
	return strings.Join(names, ", ")
}

// directoryGroups has the directory send a group. Its people open an app that is open to it, for as long as they are in
// it and at Acme, and apps are told its name.
func directoryGroups(t *testing.T, writes Dialect) {
	const onCall, nightShift = "On call", "Night shift"
	w := appWorld(t, attackedMayMakeAccounts()...)
	acme := w.Company("Acme", w.Person(directoryBobs), "acme.example")
	laptop := appMember(acme, directoryOwn, directoryWork)
	carol := appMember(acme, directoryCarols, "carol@acme.example")
	appPasskey(carol)
	// This one never showed Acme's address, so it stays signed in while Alice is switched off.
	alice := laptop.Person.Device("Phone")
	alice.SignIn(appPasskey(laptop))

	list := acme.Admin().ConnectDirectory(writes)
	listed := directoryAlice()
	list.Sends(listed, Listed{ExternalID: "hr-carol", Address: "carol@acme.example", Name: "Carol Diaz", Active: true})
	group := directoryAddsGroup(list, onCall, directoryWork)

	// Bob sees it and who is in it, and cannot change it: the directory would put it back.
	admin := acme.Admin()
	groups := Do(w, admin.ListTenantGroups, &pb.ListTenantGroupsRequest{TenantId: acme.ID}).GetGroups()
	if len(groups) != 1 {
		t.Fatalf("the directory sent one group, and Bob sees %d", len(groups))
	}
	Equal(t, "the id of the group", groups[0].GetGroupId(), group)
	Equal(t, "its name", groups[0].GetName(), onCall)
	Equal(t, "whether it is the directory's", groups[0].GetByDirectory(), true)
	Equal(t, "how many people are in it", groups[0].GetPeople(), int32(1))
	members := Do(w, admin.ListTenantGroupMembers, &pb.ListTenantGroupMembersRequest{TenantId: acme.ID, GroupId: group}).GetMembers()
	if len(members) != 1 || members[0].GetUserId() != alice.Person.ID {
		t.Errorf("Alice alone is in the group, and Bob sees %v", members)
	}
	Refused(w, admin.ChangeTenantGroupMembers, &pb.ChangeTenantGroupMembersRequest{
		TenantId: acme.ID, GroupId: group, AddUserIds: []string{carol.Person.ID},
	}, connect.CodeFailedPrecondition, refusal.GroupByDirectory)
	Refused(w, admin.SetTenantGroup, &pb.SetTenantGroupRequest{TenantId: acme.ID, GroupId: group, Name: "Crew"},
		connect.CodeFailedPrecondition, refusal.GroupByDirectory)

	// One app is open to everybody, and the group is more in it. Another is open to the group alone.
	board := admin.AddApp("Board", pb.AppKind_APP_KIND_OIDC, ToGroup(group, "editor"), ToEveryone("viewer"))
	vault := acme.Admin().AddApp("Vault", pb.AppKind_APP_KIND_OIDC, ToGroup(group, "keeper"))
	opens := func(d *Device, app *App, role, told string) *Inside {
		t.Helper()
		d.Recently()
		in := d.Open(app)
		Equal(t, "what somebody is in "+app.name(), in.Role, role)
		Equal(t, "the groups "+app.name()+" is told of them", directoryToldGroups(in), told)
		return in
	}
	opens(alice, board, "editor", onCall)
	opens(alice, vault, "keeper", onCall)
	opens(carol, board, "viewer", "")
	carol.CannotOpen(vault)

	directoryRenamesGroup(list, group, nightShift)
	opens(alice, board, "editor", nightShift)
	inside := opens(alice, vault, "keeper", nightShift)

	// Off, she is out of the apps too. On, she is in the group again, though the directory did not name her in it again.
	Equal(t, "the answer when Alice is switched off", list.Drops(false, directoryWork).Status, http.StatusOK)
	w.Settle()
	Equal(t, "whether she is still in the app", appIsIn(inside), false)
	alice.Renew()
	alice.CannotOpen(vault)
	list.Sends(listed)
	alice.Again()
	opens(alice, board, "editor", nightShift)
	inside = opens(alice, vault, "keeper", nightShift)

	// Out of the group, she is out of what only the group opens, and at Acme as before.
	directoryTakesOut(list, group, directoryWork)
	w.Settle()
	Equal(t, "whether she is still in an app that only the group opens", appIsIn(inside), false)
	alice.CannotOpen(vault)
	opens(alice, board, "viewer", "")
	directoryIsIn(alice, acme, identity.RoleMember)

	stranger := inSCIM{"schemas": []string{scimGroup}, "displayName": "Strangers", "members": []inSCIM{{"value": randomHex(16)}}}
	directoryRefuses(list, "a group with somebody in it whom nobody sent",
		list.Calls(http.MethodPost, scimGroups, w.asJSON(stranger)), http.StatusBadRequest)
	directoryRefuses(list, "a group without a name",
		list.Calls(http.MethodPost, scimGroups, w.asJSON(inSCIM{"schemas": []string{scimGroup}})), http.StatusBadRequest)

	var shown directoryGroup
	list.reads(scimGroups+"/"+group, &shown)
	Equal(t, "the name the directory reads", shown.Name, nightShift)
	Equal(t, "how many people it reads in the group", len(shown.Members), 0)
	Equal(t, "the answer to a delete of the group", list.Calls(http.MethodDelete, scimGroups+"/"+group, "").Status, http.StatusNoContent)
	directoryRefuses(list, "a second delete of the group",
		list.Calls(http.MethodDelete, scimGroups+"/"+group, ""), http.StatusNotFound)
	Equal(t, "how many groups Bob sees in the end",
		len(Do(w, acme.Admin().ListTenantGroups, &pb.ListTenantGroupsRequest{TenantId: acme.ID}).GetGroups()), 0)
}

// directoryGroupRule has Bob set a rule for a group that the directory sends: whoever is in it comes in from the office
// alone, for as long as the directory has them in it. The directory knows nothing of that rule, so it may delete the
// group, and the rule's part for it goes too. Whoever removes a group by hand takes it out of the rule first.
func directoryGroupRule(t *testing.T, writes Dialect) {
	w, acme, list := directoryAcme(t, writes)
	phone := directoryOwnAccount(acme, list)
	group := directoryAddsGroup(list, "On call", directoryWork)
	byHand := raceCrew(acme)
	acme.Admin().SetRule(func(r *pb.TenantRule) {
		office := proto.CloneOf(r.GetMembers())
		From(acme.Founder.Network + "/32")(office)
		r.Groups = []*pb.GroupRule{{GroupId: group, Rule: office}, {GroupId: byHand, Rule: proto.CloneOf(office)}}
	})
	staysOut := func() {
		t.Helper()
		phone.Renew()
		phone.CannotEnter(acme, refusal.EntryNetwork)
	}
	staysOut()
	directoryTakesOut(list, group, directoryWork)
	directoryIsIn(phone, acme, identity.RoleMember)
	directoryChangesGroup(list, group, inSCIM{
		"op": "add", "path": "members", "value": []inSCIM{{"value": list.idOf(directoryWork)}},
	})
	staysOut()

	w.Pass(time.Second)
	Equal(t, "the answer to a delete of a group that the rule names",
		list.Calls(http.MethodDelete, scimGroups+"/"+group, "").Status, http.StatusNoContent)
	w.Settle()
	directoryRefuses(list, "a group that was deleted", list.Calls(http.MethodGet, scimGroups+"/"+group, ""), http.StatusNotFound)
	directoryIsIn(phone, acme, identity.RoleMember)

	admin := acme.Admin()
	ruled := admin.rule().GetGroups()
	if len(ruled) != 1 || ruled[0].GetGroupId() != byHand {
		t.Errorf("the rule is left with its part for the group that Bob made, and has %v", ruled)
	}
	admin.Audited("rule_changed", nil, func(line *pb.TenantAuditEvent) {
		Equal(t, "who changed the rule", line.GetActorUserId(), "credential:directory")
	})
	Equal(t, "the lines that say the rule lost its part for the group", directoryRulesGone(w, group), 1)

	removes := &pb.RemoveTenantGroupRequest{TenantId: acme.ID, GroupId: byHand}
	Refused(w, admin.RemoveTenantGroup, removes, connect.CodeFailedPrecondition, refusal.GroupInRule)
	admin.SetRule(func(r *pb.TenantRule) { r.Groups = nil })
	Do(w, admin.RemoveTenantGroup, removes)
	directoryIsIn(phone, acme, identity.RoleMember)
}

// directoryRulesGone counts the lines in the product's list that say a company's rule lost its part for a group. The
// company's own list has the same lines, without what changed.
func directoryRulesGone(w *World, group string) int {
	w.T.Helper()
	lines := Do(w, w.Product.Staff(identity.RoleAdmin).ListAuditEvents, &pb.ListAuditEventsRequest{EventType: "rule_changed"}).GetEvents()
	gone := 0
	for _, line := range lines {
		var details struct {
			Groups []struct {
				ID   string `json:"group_id"`
				What string `json:"what"`
			} `json:"groups"`
		}
		if err := json.Unmarshal([]byte(line.GetDetails()), &details); err != nil {
			w.T.Fatalf("reading what changed in a rule: %v", err)
		}
		for _, changed := range details.Groups {
			if changed.ID == group && changed.What == "removed" {
				gone++
			}
		}
	}
	return gone
}

// directoryAddressChanges gives two people another address. Evan's account is Acme's, and he signs in by the new one.
// Alice's is hers, and Acme cannot put a name into it.
func directoryAddressChanges(t *testing.T, writes Dialect) {
	const evansNext, alicesNext = "evan.hall@acme.example", "alice.jones@acme.example"
	w, acme, list := directoryAcme(t, writes)
	alice := appMember(acme, directoryOwn, directoryWork)
	list.Sends(directoryAlice())
	listed := directoryEvan()
	desk, before := directoryHired(list, listed)
	evan := desk.Person

	listed.Address = evansNext
	list.Sends(listed)
	w.Settle()
	place := acme.Admin().Place(evan)
	Equal(t, "the address Evan belongs by", place.GetThrough(), evansNext)
	Equal(t, "how his place stands", place.GetStatus(), identity.PlaceActive)
	evan.NowReads(evansNext)
	evan.Device("Library").CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, before)
	home := evan.Device("Home")
	home.SignIn(Password{Name: evansNext, Secret: before.Secret})
	directoryIsIn(home, acme, identity.RoleMember)

	// The new one must be Acme's as well, as the account is.
	elsewhere := listed
	elsewhere.Address = "evan@example.net"
	directoryRefuses(list, "an address for Evan that is not on Acme's domain",
		directoryWrites(list, list.idOf(evansNext), elsewhere), http.StatusBadRequest)
	Equal(t, "the address Evan belongs by after it", acme.Admin().Place(evan).GetThrough(), evansNext)

	had := attackedHolds(alice)
	moved := directoryAlice()
	moved.Address = alicesNext
	directoryRefuses(list, "another address for Alice",
		directoryWrites(list, list.idOf(directoryWork), moved), http.StatusForbidden)
	Equal(t, "what Alice's account has after it", attackedHolds(alice), had)
	Equal(t, "the address she belongs by", acme.Admin().Place(alice.Person).GetThrough(), directoryWork)
	directoryIsIn(alice, acme, identity.RoleMember)
}

// directoryTooManyLeave has a directory take out more people in ten minutes than Bob allows. It is answered as if all
// were out, and the last ones wait for his yes or no.
func directoryTooManyLeave(t *testing.T, writes Dialect) {
	const most = 10
	w, acme, list := directoryAcme(t, writes)
	doorsAdmin(acme, directoryOmars)
	bob := acme.Founder.Person
	Equal(t, "how many may go without a yes",
		directorySets(acme.Admin(), &pb.SetDirectoryRequest{HoldAbove: proto.Int32(most)}).GetHoldAbove(), int32(most))
	held := func(times int) {
		t.Helper()
		w.Settle()
		Equal(t, "how often it was heard that people wait", len(w.Events.Heard("directory.held")), times)
		for _, admin := range []string{directoryBobs, directoryOmars} {
			Equal(t, "how many letters tell "+admin+" that people wait", attackedCount(w, admin, "directory_held"), times)
		}
	}
	// stands is how the places of these people stand, with nothing for whoever has none.
	stands := func(crew []Listed) []string {
		t.Helper()
		admin := acme.Admin()
		all := make([]string, len(crew))
		for i, who := range crew {
			all[i] = directoryPlace(admin, who.Address).GetStatus()
		}
		return all
	}

	// Twelve are deleted, and two of them wait. Bob lets them go.
	day := directoryCrew("day", most+2)
	list.Sends(day...)
	Equal(t, "the answer to the last of twelve deletes", list.Drops(true, productsNames(day)...).Status, http.StatusNoContent)
	directoryRefuses(list, "a look at somebody whose delete waits",
		list.Calls(http.MethodGet, scimUsers+"/"+list.idOf(day[most].Address), ""), http.StatusNotFound)
	held(1)
	Equal(t, "how those stand who were deleted first", stands(day[:most]), make([]string, most))
	Equal(t, "how those stand who wait", stands(day[most:]), []string{identity.PlaceActive, identity.PlaceActive})
	Equal(t, "how many wait for Bob's yes", directoryShown(acme.Admin()).GetWaiting(), int32(2))
	Refused(w, acme.Admin().SetDirectory, &pb.SetDirectoryRequest{TenantId: acme.ID, LetWaitingGo: true, DropWaiting: true},
		connect.CodeInvalidArgument, refusal.DirectoryLetGoAndDrop)
	Equal(t, "how many wait after Bob let them go",
		directorySets(acme.Admin(), &pb.SetDirectoryRequest{LetWaitingGo: true}).GetWaiting(), int32(0))
	Equal(t, "how all stand after that", stands(day), make([]string, len(day)))
	acme.Admin().Audited("directory_changed", nil, func(line *pb.TenantAuditEvent) {
		Equal(t, "who let them go, as the list says", line.GetActorUserId(), bob.ID)
	})

	// Later twelve others are switched off, and two of them wait. Bob keeps them.
	w.Pass(11 * time.Minute)
	night := directoryCrew("night", most+2)
	list.Sends(night...)
	Equal(t, "the answer to the last of twelve who are switched off",
		list.Drops(false, productsNames(night)...).Status, http.StatusOK)
	held(2)
	kept := night[most:]
	Equal(t, "how many wait for Bob's no", directoryShown(acme.Admin()).GetWaiting(), int32(2))
	Equal(t, "how many wait after Bob kept them",
		directorySets(acme.Admin(), &pb.SetDirectoryRequest{DropWaiting: true}).GetWaiting(), int32(0))
	Equal(t, "how the kept ones stand", stands(kept), []string{identity.PlaceActive, identity.PlaceActive})
	Equal(t, "how one stands who did not wait", stands(night[:1]), []string{identity.PlaceSuspended})

	// The directory's word was taken back, so it has to say it again. By then two are no more than may go.
	w.Pass(11 * time.Minute)
	Equal(t, "the answer when the kept ones are switched off again",
		list.Drops(false, productsNames(kept)...).Status, http.StatusOK)
	Equal(t, "how they stand then", stands(kept), []string{identity.PlaceSuspended, identity.PlaceSuspended})
	held(2)
}

// directoryToken follows the token of a directory: who may ask for one, whose people it opens, and when it ends.
func directoryToken(t *testing.T, writes Dialect) {
	w := New(t, attackedMayMakeAccounts()...)
	acme := w.Company("Acme", w.Person(directoryBobs), "acme.example")
	beta := w.Company("Beta", w.Person("dana@beta.example"), "beta.example")
	omar := doorsAdmin(acme, directoryOmars)

	// An admin who is no owner gets none, and neither does an owner who proved nothing for an hour.
	asked := &pb.RotateDirectoryTokenRequest{TenantId: acme.ID}
	Refused(w, doorsAt(omar, acme).RotateDirectoryToken, asked, connect.CodePermissionDenied, refusal.CallerTenantRole)
	w.Pass(time.Hour)
	acme.Founder.Renew()
	stale := Refused(w, acme.Founder.Enter(acme).RotateDirectoryToken, asked, connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
	Asks(t, stale.Steps(), pb.Way_WAY_PASSKEY)
	Equal(t, "whether a directory is connected before there is a token", directoryShown(acme.Admin()).GetSet(), false)

	// It is shown once, beside the address that is Acme's own. That no table and no log line has it either is found at
	// the end of the journey, as of every secret.
	list := acme.Admin().ConnectDirectory(writes)
	Equal(t, "whether the token is shown again",
		strings.Contains(inWords(directoryShown(acme.Admin())), list.Token), false)
	if !strings.HasSuffix(list.URL, "/tenants/"+acme.ID) {
		t.Errorf("a directory of Acme's sends to %s, which does not say that it is Acme's", list.URL)
	}

	// Beta's token opens Beta's people, and none of Acme's.
	list.Sends(directoryEvan())
	betas := beta.Admin().ConnectDirectory(writes)
	Equal(t, "whether Beta's directory finds Evan", betas.looksUp("userName", directoryEvans) == nil, true)
	for what, token := range map[string]string{
		"Beta's token": betas.Token, "no token": "", "a token nobody gave out": randomHex(32),
	} {
		Equal(t, "the answer at Acme's address to "+what, directoryPasses(list, token), http.StatusUnauthorized)
	}

	// The old token goes on for a day, so that nobody has to change both sides at one moment.
	next := acme.Admin().ConnectDirectory(writes)
	Equal(t, "the answer to the new token", directoryPasses(list, next.Token), http.StatusOK)
	Equal(t, "the answer to the old one beside it", directoryPasses(list, list.Token), http.StatusOK)
	w.Pass(Day - time.Hour)
	Equal(t, "the answer to the old one after most of a day", directoryPasses(list, list.Token), http.StatusOK)
	w.Pass(2 * time.Hour)
	Equal(t, "the answer to the old one after a day", directoryPasses(list, list.Token), http.StatusUnauthorized)
	Equal(t, "the answer to the new one after a day", directoryPasses(list, next.Token), http.StatusOK)

	// Bob stops it. Whoever it brought stays.
	stops := &pb.RevokeDirectoryTokenRequest{TenantId: acme.ID}
	Do(w, acme.Admin().RevokeDirectoryToken, stops)
	Equal(t, "the answer to a token that was stopped", directoryPasses(list, next.Token), http.StatusUnauthorized)
	Equal(t, "whether a directory is connected after it", directoryShown(acme.Admin()).GetSet(), false)
	Equal(t, "how Evan's place stands after it",
		directoryPlace(acme.Admin(), directoryEvans).GetStatus(), identity.PlaceActive)
	Refused(w, acme.Admin().RevokeDirectoryToken, stops, connect.CodeNotFound, refusal.DirectoryNoToken)
	Equal(t, "the answer to Beta's token at Beta", directoryPasses(betas, betas.Token), http.StatusOK)

	// It is connected again, twice, and the product's staff stop both tokens. They say why, and Bob is told.
	const why = "The directory sent people nobody hired"
	first, second := acme.Admin().ConnectDirectory(writes), acme.Admin().ConnectDirectory(writes)
	staff := w.Product.Staff(identity.RoleAdmin)
	Refused(w, staff.RevokeDirectoryToken, stops, connect.CodeInvalidArgument, refusal.CallReasonInvalid)
	Equal(t, "the answer to a token the staff did not stop yet", directoryPasses(list, second.Token), http.StatusOK)
	Do(w, staff.RevokeDirectoryToken, &pb.RevokeDirectoryTokenRequest{TenantId: acme.ID, Reason: why})
	for _, token := range []string{first.Token, second.Token} {
		Equal(t, "the answer to a token the staff stopped", directoryPasses(list, token), http.StatusUnauthorized)
	}
	w.Settle()
	Equal(t, "how many letters tell Bob that the staff did it, and why", signInTold(w, directoryBobs, "staff_acted", why), 1)
	acme.Admin().Audited("staff_change", nil, func(line *pb.TenantAuditEvent) {
		Equal(t, "who did it, as the list says", line.GetActorAddress(), staffActor)
		Equal(t, "why, as the list says", line.GetGivenReason(), why)
	})
}

// directoryNoSCIM sends what no directory should. Each is refused with a sentence, and nobody is added by any.
func directoryNoSCIM(t *testing.T, writes Dialect) {
	w, acme, list := directoryAcme(t, writes)
	changed := func(change func(inSCIM)) string {
		body := list.whole(directoryEvan(), "")
		change(body)
		return w.asJSON(body)
	}
	for what, sent := range map[string]struct {
		body   string
		status int
	}{
		"a body that is no JSON":         {"<User>Evan</User>", http.StatusBadRequest},
		"a body that ends in the middle": {`{"userName": "evan@acme`, http.StatusBadRequest},
		"somebody without a user name":   {w.asJSON(inSCIM{"schemas": []string{scimUser}, "active": true}), http.StatusBadRequest},
		"somebody who is neither in nor out": {
			changed(func(b inSCIM) { b["active"] = "perhaps" }), http.StatusBadRequest,
		},
		"somebody whose address is none": {
			changed(func(b inSCIM) {
				b["userName"], b["emails"] = "evan", []inSCIM{{"primary": true, "type": "work", "value": "evan"}}
			}), http.StatusBadRequest,
		},
		"a body of more than a megabyte": {
			changed(func(b inSCIM) { b["displayName"] = strings.Repeat("Evan ", 1<<18) }), http.StatusRequestEntityTooLarge,
		},
	} {
		directoryRefuses(list, what, list.Calls(http.MethodPost, scimUsers, sent.body), sent.status)
	}
	for what, query := range map[string]url.Values{
		"a filter by how a name begins":       {"filter": {`userName sw "evan"`}},
		"a filter by what nobody is found by": {"filter": {`title eq "Clerk"`}},
		"a filter that ends in the middle":    {"filter": {`userName eq "evan`}},
		"a page before the first":             {"startIndex": {"0"}},
		"a page that is no number":            {"startIndex": {"first"}},
		"a page with less than nobody on it":  {"count": {"-1"}},
		"a page of a size that is no number":  {"count": {"all"}},
	} {
		directoryRefuses(list, what, list.Calls(http.MethodGet, scimUsers+"?"+query.Encode(), ""), http.StatusBadRequest)
	}
	directoryRefuses(list, "a change of somebody nobody sent",
		directoryWrites(list, randomHex(16), directoryEvan()), http.StatusNotFound)

	Equal(t, "who is at Acme after all that", doorsRoles(acme.Admin()), map[string]string{acme.Founder.Person.ID: identity.RoleOwner})
	Equal(t, "how many people the directory has after it", directoryShown(acme.Admin()).GetActivePeople(), int32(0))
}

// directoryPages reads five people two at a time, and finds one of them by each word a directory looks people up by.
func directoryPages(t *testing.T, writes Dialect) {
	const each = 2
	_, _, list := directoryAcme(t, writes)
	crew := directoryCrew("crew", 5)
	list.Sends(crew...)

	page := func(start, count int) scimPage {
		t.Helper()
		var read scimPage
		list.reads(scimUsers+"?"+url.Values{
			"startIndex": {strconv.Itoa(start)}, "count": {strconv.Itoa(count)},
		}.Encode(), &read)
		if read.Total == nil {
			t.Fatal("a page of people does not say how many there are in all")
		}
		Equal(t, "how many people there are, as a page says", *read.Total, len(crew))
		return read
	}
	var found []string
	for start := 1; start <= len(crew); start += each {
		read := page(start, each)
		Equal(t, "how many are on the page from "+strconv.Itoa(start), len(read.Resources), min(each, len(crew)-start+1))
		for _, one := range read.Resources {
			found = append(found, one.UserName)
		}
	}
	slices.Sort(found)
	Equal(t, "whom the directory read, page by page", found, slices.Sorted(slices.Values(productsNames(crew))))
	Equal(t, "how many are on a page after the last", len(page(len(crew)+1, each).Resources), 0)
	Equal(t, "how many come where only their number is asked for", len(page(1, 0).Resources), 0)

	third := crew[2]
	for attribute, value := range map[string]string{
		"userName": third.Address, "emails": third.Address, "emails.value": third.Address, "externalId": third.ExternalID,
	} {
		one := list.looksUp(attribute, value)
		if one == nil {
			t.Errorf("the directory looked for somebody by %s, and found nobody", attribute)
			continue
		}
		Equal(t, "whom it finds by "+attribute, one.ID, list.idOf(third.Address))
	}
	Equal(t, "whether it finds somebody by an id nobody has", list.looksUp("externalId", "hr-nobody") == nil, true)
}

// directoryLastOwner sends Bob himself, and then tries to take him out. A company is never left without an owner.
func directoryLastOwner(t *testing.T, writes Dialect) {
	_, acme, list := directoryAcme(t, writes)
	bob := acme.Founder.Person
	list.Sends(Listed{ExternalID: "hr-bob", Address: directoryBobs, Name: "Bob Reed", Active: true})
	Equal(t, "what Bob is after his directory sent him", acme.Admin().Place(bob).GetRole(), identity.RoleOwner)

	for _, deleted := range []bool{false, true} {
		directoryRefuses(list, "taking out the last owner, deleted "+strconv.FormatBool(deleted),
			list.Drops(deleted, directoryBobs), http.StatusForbidden)
		place := acme.Admin().Place(bob)
		Equal(t, "what Bob is after it", place.GetRole(), identity.RoleOwner)
		Equal(t, "how his place stands", place.GetStatus(), identity.PlaceActive)
	}
	directoryIsIn(acme.Founder, acme, identity.RoleOwner)
}

// directoryOwnAccount signs Alice up by an address of her own, and has the directory send her by the one she added when
// Acme already had its domain. She is in at once. The device it returns is signed in by her passkey alone, and so stays
// signed in when Acme's address stops.
func directoryOwnAccount(acme *Company, list *Directory) *Device {
	w := acme.w
	w.T.Helper()
	alice := w.Person(directoryOwn, directoryWork)
	laptop := alice.SignUp()
	laptop.Add(alice.Code(directoryWork))
	phone := alice.Device("Phone")
	phone.SignIn(laptop.MakePasskey("Laptop"))
	list.Sends(directoryAlice())
	directoryIsIn(phone, acme, identity.RoleMember)
	return phone
}

// directoryRemovedByHand checks that what an admin did stays done while the directory only repeats itself. Once it
// takes somebody out and in, that is a new word, and it is about its own address: not about who had that before.
func directoryRemovedByHand(t *testing.T, writes Dialect) {
	w, acme, list := directoryAcme(t, writes)
	phone := directoryOwnAccount(acme, list)
	alice := phone.Person
	Do(w, acme.Admin().RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: acme.ID, UserId: alice.ID})
	directoryKeptOut(phone, acme)

	directoryRepeats(list, directoryAlice())
	Equal(t, "whether anybody is in by her address after the directory said it again",
		directoryPlace(acme.Admin(), directoryWork) == nil, true)
	directoryKeptOut(phone, acme)

	Equal(t, "the answer when somebody is switched off who was removed", list.Drops(false, directoryWork).Status, http.StatusOK)
	list.Sends(directoryAlice())
	place := directoryPlace(acme.Admin(), directoryWork)
	Equal(t, "whose account is in by the address then", place.GetAccountKind(), pb.AccountKind_ACCOUNT_KIND_MANAGED)
	Equal(t, "whether that is Alice's own account", place.GetUserId() == alice.ID, false)
	directoryKeptOut(phone, acme)
}

// directorySuspendedByHand checks that only a person lets in again whom a person suspended, and that the directory is
// told: what it says is taken, and the answer says that they are out.
func directorySuspendedByHand(t *testing.T, writes Dialect) {
	w, acme, list := directoryAcme(t, writes)
	phone := directoryOwnAccount(acme, list)
	alice := phone.Person
	Do(w, acme.Admin().SuspendTenantMember, &pb.SuspendTenantMemberRequest{TenantId: acme.ID, UserId: alice.ID})
	staysOut := func(after string) {
		t.Helper()
		place := acme.Admin().Place(alice)
		Equal(t, "how Alice's place stands after "+after, place.GetStatus(), identity.PlaceSuspended)
		Equal(t, "whose word that is after "+after, place.GetSuspendedBy(), identity.SuspendedByPerson)
		directoryKeptOut(phone, acme)
	}
	saysIn := func(answered bool) {
		t.Helper()
		answer := directoryWrites(list, list.idOf(directoryWork), directoryAlice())
		Equal(t, "the answer to a directory that says she is in", answer.Status, http.StatusOK)
		var back scimEntry
		if err := json.Unmarshal(answer.Body, &back); err != nil {
			t.Fatalf("the directory cannot read who came back: %v", err)
		}
		Equal(t, "whether the answer says that she is in", back.Active, answered)
	}
	staysOut("Bob suspended her")
	saysIn(false)
	staysOut("the directory said once more that she is in")
	Equal(t, "the answer when she is switched off as well", list.Drops(false, directoryWork).Status, http.StatusOK)
	staysOut("the directory switched her off as well")
	saysIn(false)
	staysOut("the directory switched her on")

	Do(w, acme.Admin().RestoreTenantMember, &pb.RestoreTenantMemberRequest{TenantId: acme.ID, UserId: alice.ID})
	phone.Again()
	directoryIsIn(phone, acme, identity.RoleMember)
	saysIn(true)
}

// directoryLetInByHand checks that an admin may let in whom the directory switched off, for as long as the directory
// only repeats itself.
func directoryLetInByHand(t *testing.T, writes Dialect) {
	w, acme, list := directoryAcme(t, writes)
	phone := directoryOwnAccount(acme, list)
	alice := phone.Person
	switchedOff := func() {
		t.Helper()
		Equal(t, "the answer when Alice is switched off", list.Drops(false, directoryWork).Status, http.StatusOK)
	}
	switchedOff()
	directoryKeptOut(phone, acme)
	Do(w, acme.Admin().RestoreTenantMember, &pb.RestoreTenantMemberRequest{TenantId: acme.ID, UserId: alice.ID})
	phone.Again()
	directoryIsIn(phone, acme, identity.RoleMember)

	switchedOff()
	directoryIsIn(phone, acme, identity.RoleMember)

	list.Sends(directoryAlice())
	switchedOff()
	directoryKeptOut(phone, acme)
}
