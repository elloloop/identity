//go:build e2e

package ways

import (
	"net/http"
	"slices"
	"strconv"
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

// The two teachers, who come by addresses of their own, and what the first of them types again for a child.
const (
	productsHillAt      = "hill@example.com"
	productsMossAt      = "moss@example.org"
	productsHillsSecret = "Chalk and seven inkwells! 7"
)

const (
	// productsClassroom is the one network that a whole class is on.
	productsClassroom = "203.0.113.40"
	// productsAtATime is how many pupils a directory sends within a minute, which is less than it may.
	productsAtATime = 100
)

// productsSchool is a school that uses a product for learning. Its first teacher is the Founder of the company, and its
// directory names the pupils, who have no mailbox.
type productsSchool struct {
	*Company
	list *Directory
	// The rest is of the whole story. Robin has an account at the school and one at home, which Pat made.
	class      []*Device
	robin, own *Device
	pat        *productFamily
}

// productsLearning is a product that grown-ups and children use, where the staff say whose a domain is.
func productsLearning(t *testing.T) *World {
	t.Helper()
	return New(t, append(attackedMayMakeAccounts(),
		Host(func(c *identityserver.Config) { c.AgeGateEnabled = true }), Set("ways.domains_verified_by", "staff"))...)
}

// newProductsSchool has the staff make a school with its domain, appoint its first teacher, and has the teacher connect
// the directory. Teachers come in with two steps, and whoever has a name on the school's domain with a password.
func newProductsSchool(w *World, name, domain, teacher string) *productsSchool {
	w.T.Helper()
	staff := w.Product.Staff(identity.RoleAdmin)
	school := doorsMadeByStaff(w, staff, name, domain)
	desk := w.Person(teacher).SignUp()
	desk.Prove(desk.MakePasskey("Staff room"))
	staff.Recently()
	kindsAppoints(staff, school, desk)

	admin := school.Admin()
	admin.SetRule(Members(TwoSteps), kindsOurs(pb.Way_WAY_PASSWORD))
	return &productsSchool{Company: school, list: admin.ConnectDirectory(Okta)}
}

// productsPupils are some of the pupils of a school, by their numbers, as its directory has them.
func productsPupils(domain string, from, to int) []Listed {
	var pupils []Listed
	for i := from; i <= to; i++ {
		n := strconv.Itoa(i)
		pupils = append(pupils, Listed{ExternalID: "pupil-" + n, Address: "pupil-" + n + "@" + domain, Name: "Pupil " + n, Active: true})
	}
	return pupils
}

// productsNames are the names that some pupils sign in by.
func productsNames(pupils []Listed) []string {
	names := make([]string, len(pupils))
	for i, pupil := range pupils {
		names[i] = pupil.Address
	}
	return names
}

// enrols has the directory send pupils, no more in a minute than it may.
func (s *productsSchool) enrols(pupils ...Listed) {
	s.w.T.Helper()
	for some := range slices.Chunk(pupils, productsAtATime) {
		s.list.Sends(some...)
		s.w.Pass(time.Minute)
	}
}

// hands has the teacher write a code on paper for each pupil.
func (s *productsSchool) hands(pupils ...Listed) []*kindsMade {
	s.w.T.Helper()
	admin := s.Admin()
	papers := make([]*kindsMade, len(pupils))
	for i, pupil := range pupils {
		who := s.product.Person(pupil.Address)
		who.ID = directoryPlace(admin, pupil.Address).GetUserId()
		papers[i] = &kindsMade{Person: who, name: pupil.Address}
		papers[i].token = kindsHands(admin, papers[i])
	}
	return papers
}

// setsUp has a class type what is on their papers at the same moment, in one classroom, and choose a password each. It
// checks that all are in, and returns their devices.
func (s *productsSchool) setsUp(class ...*kindsMade) []*Device {
	w := s.w
	w.T.Helper()
	devices, asked := make([]*Device, len(class)), make([]*pb.SignUpWithTenantInvitationRequest, len(class))
	for i, pupil := range class {
		key := Password{Name: pupil.name, Secret: strconv.Itoa(i+2) + " quiet Otters swim home!"}
		w.secret("the password of a pupil", key.Secret)
		pupil.keeps(key)
		devices[i], asked[i] = pupil.Device("Classroom"), kindsSetUp(pupil.token, pupil.name, key.Secret)
		devices[i].Network = productsClassroom
	}
	type tried struct {
		in      *pb.SignUpWithTenantInvitationResponse
		refused *Refusal
	}
	for i, try := range AtOnce(w, len(class), func(i int) tried {
		in, refused := Try(w, devices[i].SignUpWithTenantInvitation, asked[i])
		return tried{in, refused}
	}) {
		if try.refused != nil {
			w.T.Fatalf("%s typed the code on their paper with the class, and was refused: %v, %s (%s)",
				class[i].name, try.refused.Code, try.refused.Says, try.refused.Reason)
		}
		Equal(w.T, "the account that "+class[i].name+" set up", try.in.GetUser().GetId(), class[i].ID)
		devices[i].holds(try.in.GetAccessToken(), try.in.GetRefreshToken())
		devices[i].Renew() // The first token is for the school's data. This one is for what the session opens by itself.
		s.isIn(devices[i])
	}
	return devices
}

// signsIn has a class sign in at the same moment, in one classroom, each with the password they chose.
func (s *productsSchool) signsIn(class ...*Person) []*Device {
	w := s.w
	w.T.Helper()
	devices, proofs := make([]*Device, len(class)), make([]*Proof, len(class))
	for i, pupil := range class {
		key, chosen := newestKey[Password](pupil)
		if !chosen {
			w.T.Fatalf("%v never chose a password", pupil.Names)
		}
		devices[i] = pupil.Device("Classroom")
		devices[i].Network = productsClassroom
		proofs[i] = devices[i].Begin(key, pb.ProofUse_PROOF_USE_SIGN_IN)
	}
	type tried struct {
		answer  *pb.FinishProofResponse
		refused *Refusal
	}
	for i, try := range AtOnce(w, len(class), func(i int) tried {
		answer, refused := proofs[i].Try()
		return tried{answer, refused}
	}) {
		if try.refused != nil {
			w.T.Fatalf("%v signed in with the class, and was refused: %v, %s (%s)",
				class[i].Names, try.refused.Code, try.refused.Says, try.refused.Reason)
		}
		in := try.answer.GetSignedIn()
		Equal(w.T, "the account of a pupil who signed in", in.GetUser().GetId(), class[i].ID)
		devices[i].holds(in.GetAccessToken(), in.GetRefreshToken())
		s.isIn(devices[i])
	}
	return devices
}

// isIn checks that a pupil comes into the school as a member, and that nothing more is asked of them.
func (s *productsSchool) isIn(d *Device) {
	s.w.T.Helper()
	Equal(s.w.T, "what a pupil is at the school", d.Enter(s.Company).Claims().TenantRole, identity.RoleMember)
}

// setsList has the teacher say something of the directory, and returns how it is after.
func (s *productsSchool) setsList(change *pb.SetDirectoryRequest) *pb.Directory {
	s.w.T.Helper()
	change.TenantId = s.ID
	return Do(s.w, s.Admin().SetDirectory, change).GetDirectory()
}

// showsList checks what the teacher reads of the directory: how many it has, and how many of those it wants out and wait
// for a yes.
func (s *productsSchool) showsList(active, waiting int32) {
	s.w.T.Helper()
	shown := Do(s.w, s.Admin().GetDirectory, &pb.GetDirectoryRequest{TenantId: s.ID}).GetDirectory()
	Equal(s.w.T, "how many people the directory has", shown.GetActivePeople(), active)
	Equal(s.w.T, "how many people wait for the teacher's yes", shown.GetWaiting(), waiting)
}

// drops has the directory take pupils out for good. It hears of each that they are out, also of who waits for a yes.
func (s *productsSchool) drops(names ...string) {
	s.w.T.Helper()
	Equal(s.w.T, "what the directory is answered when it took the last pupil out", s.list.Drops(true, names...).Status, http.StatusNoContent)
}

// productsGone checks that nothing is left of a pupil's account: no session, no name to sign in by and no row.
func productsGone(d *Device) {
	w := d.w
	w.T.Helper()
	if _, refused := Try(w, d.GetCurrentUser, &pb.GetCurrentUserRequest{}); refused == nil {
		w.T.Errorf("the account of %v is gone, and a session on it still works", d.Person.Names)
	} else {
		Equal(w.T, "how a session on an account that is gone is refused", refused.Code, connect.CodeUnauthenticated)
	}
	key, _ := newestKey[Password](d.Person)
	d.Person.Device("Library").CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, key)
	Equal(w.T, "how many accounts are left of one that is gone", w.Database.Kept("users", "id = '"+d.Person.ID+"'"), 0)
}

// productsShown is all that an account shows its holder of itself: who they are, where they are, their names and their
// sessions.
func productsShown(d *Device) string {
	d.w.T.Helper()
	d.Renew()
	return inWords(Do(d.w, d.GetCurrentUser, &pb.GetCurrentUserRequest{})) +
		inWords(Do(d.w, d.ListMyTenants, &pb.ListMyTenantsRequest{})) +
		inWords(d.identifiers()) +
		inWords(Do(d.w, d.ListMySessions, &pb.ListMySessionsRequest{}))
}

// productsApart checks that neither of two accounts of one person, nor the companies they are in, know of the other.
func productsApart(one, other *Device, in, elsewhere *Company) {
	w := one.w
	w.T.Helper()
	if one.Person.ID == other.Person.ID {
		w.T.Fatalf("%v and %v are one account", one.Person.Names, other.Person.Names)
	}
	productsSilent(w.T, "what "+one.Person.Names[0]+" is shown", productsShown(one),
		other.Person.ID, other.Person.Names[0], elsewhere.ID, elsewhere.Name)
	productsSilent(w.T, "what "+other.Person.Names[0]+" is shown", productsShown(other),
		one.Person.ID, one.Person.Names[0], in.ID, in.Name)
	for company, hidden := range map[*Company]*Device{in: other, elsewhere: one} {
		admin := company.Admin()
		productsSilent(w.T, "the list of "+company.Name,
			Do(w, admin.ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: company.ID}), hidden.Person.ID)
	}
}

// productsSchoolGoes tells a year of a school.
func productsSchoolGoes(t *testing.T) {
	w := productsLearning(t)
	s := newProductsSchool(w, "Elm School", "elm.example", productsHillAt)
	productsGoes(w, func() {},
		s.twoHundredCome, s.anotherTeacherComes, s.aClassComesIn, s.robinIsAtHomeToo, s.theYearEnds)
}

// robins is Robin as the school has them.
func (s *productsSchool) robins() Listed {
	return Listed{ExternalID: "robin", Address: "robin@" + s.Domains[0], Name: "Robin Larch", Active: true}
}

func (s *productsSchool) twoHundredCome() {
	pupils := append(productsPupils(s.Domains[0], 1, 199), s.robins())
	s.enrols(pupils...)
	s.showsList(200, 0)

	roles := doorsRoles(s.Admin())
	Equal(s.w.T, "how many people are at the school", len(roles), 201)
	Equal(s.w.T, "what the first teacher is", roles[s.Founder.Person.ID], identity.RoleOwner)
	for _, name := range []string{pupils[0].Address, s.robins().Address} {
		Equal(s.w.T, "how many letters went to a pupil who has no mailbox", len(s.w.Post.To(name)), 0)
	}
}

func (s *productsSchool) anotherTeacherComes() {
	moss := s.w.Person(productsMossAt).SignUp()
	doorsJoins(s.Admin(), moss, productsMossAt)
	Asks(s.w.T, moss.CannotEnter(s.Company, refusal.EntryMoreProof).Steps(), pb.Way_WAY_PASSKEY)
	moss.Prove(moss.MakePasskey("Staff room"))
	moss.Enter(s.Company)
}

func (s *productsSchool) aClassComesIn() {
	class := append(productsPupils(s.Domains[0], 1, 9), s.robins())
	s.class = s.setsUp(s.hands(class...)...)
	s.robin = s.class[len(s.class)-1]
}

func (s *productsSchool) robinIsAtHomeToo() {
	s.pat = productParent(s.w, productsPatAt)
	s.own = s.pat.child("skylark")
	productsApart(s.robin, s.own, s.Company, s.pat.Company)

	// Neither password opens the other account.
	atSchool, _ := newestKey[Password](s.robin.Person)
	atHome, _ := newestKey[Password](s.own.Person)
	s.own.Person.Device("Kitchen").CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong,
		Password{Name: atSchool.Name, Secret: atHome.Secret})
	s.robin.Person.Device("Kitchen").CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong,
		Password{Name: atHome.Name, Secret: atSchool.Secret})

	// Pat signs Robin out at home, and Robin goes on at school.
	Do(s.w, s.pat.Founder.RevokeManagedChildSessions, &pb.RevokeManagedChildSessionsRequest{
		ChildUserId: s.own.Person.ID, StepUpPassword: s.pat.secret,
	})
	s.own.Over("signed_out_everywhere")
	s.robin.Works()
}

// theYearEnds has the directory take out sixty pupils in one go, with the class among them. No more than twenty go by
// themselves, and the teacher says yes to the rest.
func (s *productsSchool) theYearEnds() {
	w := s.w
	w.Pass(280 * Day)
	passkey, _ := newestKey[*Passkey](s.Founder.Person)
	s.Founder.SignIn(passkey)
	class := make([]*Person, len(s.class))
	for i, d := range s.class {
		class[i] = d.Person
	}
	s.class = s.signsIn(class...)

	leavers := slices.Concat(productsPupils(s.Domains[0], 10, 59), productsPupils(s.Domains[0], 1, 9), []Listed{s.robins()})
	s.drops(productsNames(leavers)...)
	s.showsList(180, 40)
	Equal(w.T, "how many people are at the school while the rest wait", len(doorsRoles(s.Admin())), 182)
	Equal(w.T, "how many letters tell the teacher that pupils wait", attackedCount(w, productsHillAt, "directory_held"), 1)
	for _, d := range s.class {
		d.Works()
		s.isIn(d)
	}

	Equal(w.T, "how many pupils wait once the teacher said yes", s.setsList(&pb.SetDirectoryRequest{LetWaitingGo: true}).GetWaiting(), int32(0))
	for _, d := range s.class {
		productsGone(d)
	}
	s.Admin().Audited("directory_changed", nil, func(line *pb.TenantAuditEvent) {
		Equal(w.T, "who let the pupils go, as the school's list says", line.GetActorUserId(), s.Founder.Person.ID)
	})
	s.showsList(140, 0)
	Equal(w.T, "how many people are at the school after the year", len(doorsRoles(s.Admin())), 142)
	Equal(w.T, "how many accounts of the school's are left", w.Database.Kept("users", "managed_by_tenant_id = '"+s.ID+"'"), 140)

	// The account that Pat made is as it was.
	atHome, _ := newestKey[Password](s.own.Person)
	s.own.SignIn(atHome)
	s.own.Enter(s.pat.Company)
}

// productsClassAtOnce has a whole class on one network do the same thing at the same moment, with one among them who
// mistypes.
func productsClassAtOnce(t *testing.T) {
	w := productsLearning(t)
	s := newProductsSchool(w, "Elm School", "elm.example", productsHillAt)
	pupils := productsPupils(s.Domains[0], 1, 13)
	s.enrols(pupils...)
	papers := s.hands(pupils...)
	s.setsUp(papers[:10]...)

	// The code of whoever guesses is over after five. The others beside them come in all the same.
	w.Pass(time.Minute)
	wrong := papers[10].Device("Classroom")
	wrong.Network = productsClassroom
	for range signInTries {
		kindsWrongCode(wrong, papers[10].name, signInWrong(papers[10].token))
	}
	s.setsUp(papers[11:]...)
	kindsWrongCode(wrong, papers[10].name, papers[10].token)

	// The teacher writes another one down, which serves once the name has rested.
	w.Pass(config.DefaultLoginLockoutSeconds*time.Second + time.Second)
	s.setsUp(s.hands(pupils[10])...)

	// The next morning one of them has forgotten their password and tries what comes to mind. The rest sign in together.
	w.Pass(Day)
	forgets := papers[0].Device("Classroom")
	forgets.Network = productsClassroom
	for range signInTries {
		forgets.CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong,
			Password{Name: papers[0].name, Secret: "something about otters"})
	}
	var class []*Person
	for _, paper := range slices.Concat(papers[1:10], papers[11:]) {
		class = append(class, paper.Person)
	}
	s.signsIn(class...)
}

// productsTeachersAndPupils checks whom each door of a school's rule is for. A child whom a teacher made an account for
// is asked by the rule for children, a name on the school's domain by the rule for those, and a teacher by the
// strictest.
func productsTeachersAndPupils(t *testing.T) {
	w := productsLearning(t)
	s := newProductsSchool(w, "Elm School", "elm.example", productsHillAt)
	pupils := productsPupils(s.Domains[0], 1, 1)
	s.enrols(pupils...)
	pupil := s.setsUp(s.hands(pupils...)...)[0]

	// Wren is too young for the directory. The teacher makes the account and answers for it, as a parent would.
	hill := s.Founder
	passkey, _ := newestKey[*Passkey](hill.Person)
	hill.SetPassword(productsHillsSecret)
	wren := (&productFamily{Company: s.Company, secret: productsHillsSecret}).child("wren")
	moss := w.Person(productsMossAt).SignUp()
	hill.Prove(passkey)
	doorsJoins(s.Admin(), moss, productsMossAt)

	// While the school has one rule for everybody, a password lets nobody in.
	same := func(r *pb.TenantRule) { r.Ours, r.Children = nil, nil }
	children := func(r *pb.TenantRule) { r.Children = &pb.DoorRule{Ways: []pb.Way{pb.Way_WAY_PASSWORD}} }
	s.Admin().SetRule(same)
	for _, d := range []*Device{pupil, wren, moss} {
		d.CannotEnter(s.Company, refusal.EntryMoreProof)
	}

	// The rule for children is for a child somebody at the school answers for, and for nobody else.
	s.Admin().SetRule(children)
	Equal(t, "what Wren is at the school", wren.Enter(s.Company).Claims().Kind, identity.ClaimChild)
	for _, d := range []*Device{pupil, moss} {
		d.CannotEnter(s.Company, refusal.EntryMoreProof)
	}

	// The rule for the school's own names is for every pupil its directory sends.
	s.Admin().SetRule(kindsOurs(pb.Way_WAY_PASSWORD))
	s.isIn(pupil)
	wren.Enter(s.Company)
	Asks(t, moss.CannotEnter(s.Company, refusal.EntryMoreProof).Steps(), pb.Way_WAY_PASSKEY)
	moss.Prove(moss.MakePasskey("Staff room"))
	moss.Enter(s.Company)

	// Being let in with less gives a pupil no more to do.
	Refused(w, pupil.Enter(s.Company).ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: s.ID},
		connect.CodePermissionDenied, refusal.CallerTenantRole)
}

// productsEndOfYear has a directory take pupils out, and a teacher say no before saying nothing at all.
func productsEndOfYear(t *testing.T) {
	w := productsLearning(t)
	s := newProductsSchool(w, "Elm School", "elm.example", productsHillAt)
	pupils := productsPupils(s.Domains[0], 1, 8)
	s.enrols(pupils...)
	devices := s.setsUp(s.hands(pupils[0], pupils[5])...)
	first, last := devices[0], devices[1]
	Equal(t, "how many pupils may go without a yes",
		s.setsList(&pb.SetDirectoryRequest{HoldAbove: proto.Int32(3)}).GetHoldAbove(), int32(3))

	// Three go and three wait. The directory was told of all six that they are out, so it finds none of them again, and
	// nobody counts twice.
	leavers := productsNames(pupils[:6])
	s.drops(leavers...)
	for _, waits := range leavers[3:] {
		Equal(t, "what the directory is answered when it takes somebody out again", s.list.Drops(true, waits).Status, http.StatusNotFound)
	}
	s.showsList(5, 3)
	productsGone(first)
	last.Works()
	s.isIn(last)
	w.Settle()
	Equal(t, "how many times it was told that pupils wait", len(w.Events.Heard("directory.held")), 1)
	Equal(t, "how many letters tell the teacher that pupils wait", attackedCount(w, productsHillAt, "directory_held"), 1)

	// The teacher keeps them. Nobody who waited lost anything, and whoever was gone is not back.
	s.setsList(&pb.SetDirectoryRequest{DropWaiting: true})
	s.showsList(5, 0)
	last.Works()
	s.isIn(last)
	if back := directoryPlace(s.Admin(), leavers[0]); back != nil {
		t.Errorf("a pupil who was gone is at the school again: %v", back)
	}

	// A while later the directory says so again, and three are no more than may go.
	w.Pass(11 * time.Minute)
	s.drops(leavers[3:]...)
	s.showsList(2, 0)
	productsGone(last)

	// Later another child has the name. They get an account of their own, and nothing of the one before.
	s.enrols(Listed{ExternalID: "pupil-next", Address: leavers[5], Name: "Wren Alder", Active: true})
	next := s.hands(Listed{Address: leavers[5]})
	if next[0].ID == last.Person.ID {
		t.Error("a new pupil was given the account of one who left")
	}
	before, _ := newestKey[Password](last.Person)
	last.Person.Device("Library").CannotSignIn(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, before)
	fresh := s.setsUp(next...)[0]
	Equal(t, "how many sessions a new pupil has",
		len(Do(w, fresh.ListMySessions, &pb.ListMySessionsRequest{}).GetSessions()), 1)
	productsSilent(t, "what a new pupil is shown", productsShown(fresh), last.Person.ID)
}

// productsChangesSchool has a pupil go from one school to another. Each made an account, and none is handed on.
func productsChangesSchool(t *testing.T) {
	w := productsLearning(t)
	elm := newProductsSchool(w, "Elm School", "elm.example", productsHillAt)
	oak := newProductsSchool(w, "Oak School", "oak.example", productsMossAt)
	elm.enrols(elm.robins())
	before := elm.setsUp(elm.hands(elm.robins())...)[0]

	// The new school has the pupil before the old one lets them go. For a week there are two accounts.
	oak.enrols(oak.robins())
	after := oak.setsUp(oak.hands(oak.robins())...)[0]
	productsApart(before, after, elm.Company, oak.Company)
	before.CannotEnter(oak.Company, refusal.TenantNotMember)
	after.CannotEnter(elm.Company, refusal.TenantNotMember)

	w.Pass(7 * Day)
	elm.FounderBack()
	oak.FounderBack()
	elm.drops(elm.robins().Address)
	productsGone(before)
	after = oak.signsIn(after.Person)[0]
	oak.isIn(after)

	// Whoever has the name at the old school from now on is nobody the new one knows.
	elm.enrols(Listed{ExternalID: "another-robin", Address: elm.robins().Address, Name: "Robin Reed", Active: true})
	another := elm.setsUp(elm.hands(Listed{Address: elm.robins().Address})...)[0]
	productsApart(another, after, elm.Company, oak.Company)
	another.CannotEnter(oak.Company, refusal.TenantNotMember)
}
