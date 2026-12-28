//go:build e2e

package ways

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/refusal"
)

// raceRounds is how often each two meet: enough for either to come first, and for what lies between.
const raceRounds = 300

// raceSides are two things that are done about one name in the same moment. Everything they need is there before the
// first round, so nothing but the moment itself lies between them.
type raceSides struct {
	one, other func(i int) *Refusal
	// ended says what is wrong after a round, and nothing where it ended as if one of the two had come first.
	ended func(i int, one, other *Refusal) string
	// after checks what is read once for all rounds. It may be nil.
	after func()
}

// TestTwoPeopleProveOneAddressAtOnce has one address proved by two people in the same moment, on two servers.
func TestTwoPeopleProveOneAddressAtOnce(t *testing.T) {
	t.Parallel()
	for name, ready := range map[string]func(*World) raceSides{
		"added by two":             raceAddedByTwo,
		"signed up by two":         raceSignedUpByTwo,
		"added and signed up":      raceAddedAndSignedUp,
		"added while verified":     raceAddedWhileVerified,
		"added while taken back":   raceAddedWhileTakenBack,
		"added while aliased":      raceAddedWhileAliased,
		"an offer taken and added": raceOfferTakenAndAdded,
		"given to two":             raceGivenToTwo,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := New(t, Servers(2), raceRoom())
			sides := ready(w)
			for i := range raceRounds {
				said := AtOnce(w, 2, func(side int) *Refusal {
					if side == 0 {
						return sides.one(i)
					}
					return sides.other(i)
				})
				for _, refused := range said {
					if refused != nil && refused.Reason == "" {
						t.Errorf("round %d: a call failed, and was not refused: %s", i, raceWords(refused))
					}
				}
				if wrong := sides.ended(i, said[0], said[1]); wrong != "" {
					t.Errorf("round %d: %s. One was told %s, and the other %s", i, wrong, raceWords(said[0]), raceWords(said[1]))
				}
			}
			if sides.after != nil {
				sides.after()
			}
			raceNobodyShares(w)
			raceNothingBroke(w)
		})
	}
}

// raceNobodyShares checks that no name of the kind that has one holder has two of them.
func raceNobodyShares(w *World) {
	w.T.Helper()
	const held = "use = 'sign_in' AND state IN ('active', 'offered', 'suspended')"
	shared := w.Database.Kept("identifiers", held+` AND kind = 'email' AND (project_id, source, value) IN (
		SELECT project_id, source, value FROM identifiers WHERE `+held+` AND kind = 'email'
		GROUP BY project_id, source, value HAVING count(DISTINCT user_id) > 1)`)
	Equal(w.T, "the addresses that have more than one holder", shared, 0)
}

// raceAdding has a device of each round add the name it proved.
func raceAdding(w *World, devices []*Device, proofs []string) func(i int) *Refusal {
	return func(i int) *Refusal {
		return raceTry(w, devices[i].AddIdentifier, &pb.AddIdentifierRequest{
			ProofId: proofs[i], Use: pb.IdentifierUse_IDENTIFIER_USE_SIGN_IN,
		}).refused
	}
}

// raceSignsInBy says whether the account of a device has a name that signs in.
func raceSignsInBy(d *Device, name string) bool {
	d.w.T.Helper()
	held := d.Has(name)
	return held != nil && held.GetTakenBackAt() == nil && !held.GetOffered() && !held.GetSuspended()
}

func raceAddedByTwo(w *World) raceSides {
	names := raceNames("sam", "example.com", raceRounds)
	ones, others := raceSignUps(w, raceNames("ann", "mail.example", raceRounds)), raceSignUps(w, raceNames("ben", "mail.example", raceRounds))
	early := raceShown(w, ones, names)
	w.Pass(codeEvery)
	late := raceShown(w, others, names)
	return raceSides{
		one: raceAdding(w, ones, early), other: raceAdding(w, others, late),
		ended: func(i int, one, other *Refusal) string {
			switch {
			case (one == nil) == (other == nil):
				return "exactly one of two may have the address"
			case !raceIs(cmp.Or(one, other), connect.CodeAlreadyExists, refusal.IdentifierHeld):
				return "whoever does not get the address is told that somebody has it"
			case raceSignsInBy(ones[i], names[i]) != (one == nil), raceSignsInBy(others[i], names[i]) != (other == nil):
				return "somebody's own list is not what they were told"
			}
			return ""
		},
	}
}

// raceNewcomers are devices of people who are nobody yet, each with a right code to one of the names in hand.
func raceNewcomers(w *World, names []string) ([]*Device, []*pb.FinishProofRequest) {
	w.T.Helper()
	devices := make([]*Device, len(names))
	for i, name := range names {
		devices[i] = w.Person(name).Device("Phone")
	}
	typed := raceCodes(w, pb.ProofUse_PROOF_USE_SIGN_IN, devices, names)
	for _, r := range typed {
		r.MakeAccount = true
	}
	return devices, typed
}

// raceArrival is a sign-up that others may be in the way of.
type raceArrival struct {
	d      *Device
	typed  *pb.FinishProofRequest
	answer raceAnswer[pb.FinishProofResponse]
}

func (a *raceArrival) signsUp() *Refusal {
	a.answer = raceTry(a.d.w, a.d.FinishProof, a.typed)
	return a.answer.refused
}

// opened returns the session of a sign-up, or what is wrong with it. One that was in the way of another is told to try
// again, and then it opens the account that is there by now.
func (a *raceArrival) opened() (*pb.SignedIn, string) {
	again := a.answer.refused != nil
	if again {
		if !raceIs(a.answer.refused, connect.CodeAborted, refusal.ProofNameHeld) {
			return nil, "a sign-up that is refused is told to try again"
		}
		if refused := a.signsUp(); refused != nil {
			return nil, "a sign-up that was told to try again, and did, was told " + raceWords(refused)
		}
	}
	session := a.answer.res.GetSignedIn()
	switch {
	case session == nil:
		return nil, "a sign-up led to " + ledTo(a.answer.res)
	case again && session.GetNewAccount():
		return nil, "a sign-up was told that somebody has the address, and then made an account with it"
	}
	return session, ""
}

func raceArrivals(devices []*Device, typed []*pb.FinishProofRequest) []*raceArrival {
	arrivals := make([]*raceArrival, len(devices))
	for i, d := range devices {
		arrivals[i] = &raceArrival{d: d, typed: typed[i]}
	}
	return arrivals
}

func raceSignedUpByTwo(w *World) raceSides {
	names := raceNames("sam", "example.com", raceRounds)
	ones := raceArrivals(raceNewcomers(w, names))
	w.Pass(codeEvery)
	others := raceArrivals(raceNewcomers(w, names))
	return raceSides{
		one:   func(i int) *Refusal { return ones[i].signsUp() },
		other: func(i int) *Refusal { return others[i].signsUp() },
		ended: func(i int, _, _ *Refusal) string {
			first, wrong := ones[i].opened()
			if wrong != "" {
				return wrong
			}
			second, wrong := others[i].opened()
			if wrong != "" {
				return wrong
			}
			switch {
			case first.GetUser().GetId() != second.GetUser().GetId():
				return "one address made two accounts"
			case first.GetNewAccount() == second.GetNewAccount():
				return "exactly one of two makes the account"
			}
			return ""
		},
	}
}

func raceAddedAndSignedUp(w *World) raceSides {
	names := raceNames("sam", "example.com", raceRounds)
	adders := raceSignUps(w, raceNames("ann", "mail.example", raceRounds))
	proofs := raceShown(w, adders, names)
	w.Pass(codeEvery)
	arrivals := raceArrivals(raceNewcomers(w, names))
	return raceSides{
		one:   raceAdding(w, adders, proofs),
		other: func(i int) *Refusal { return arrivals[i].signsUp() },
		ended: func(i int, added, _ *Refusal) string {
			session, wrong := arrivals[i].opened()
			if wrong != "" {
				return wrong
			}
			mine := session.GetUser().GetId() == adders[i].Person.ID
			switch {
			case added != nil && !raceIs(added, connect.CodeAlreadyExists, refusal.IdentifierHeld):
				return "whoever does not get the address is told that somebody has it"
			case mine != (added == nil), session.GetNewAccount() == mine:
				return "the address opens the account of whoever was told they have it"
			case raceSignsInBy(adders[i], names[i]) != mine:
				return "somebody's own list is not what they were told"
			}
			return ""
		},
	}
}

func raceAddedWhileVerified(w *World) raceSides {
	domains, names := make([]string, raceRounds), make([]string, raceRounds)
	for i := range raceRounds {
		domains[i] = "team-" + strconv.Itoa(i) + ".example"
		names[i] = "sam@" + domains[i]
	}
	adders := raceSignUps(w, raceNames("ann", "mail.example", raceRounds))
	proofs := raceShown(w, adders, names)
	w.Pass(time.Second)
	acme := w.Company("Acme", w.Person("alice@acme.example"))
	admin := acme.Admin()
	asked := raceDo(w, raceRounds,
		func(int) Call[pb.CreateDomainRequest, pb.CreateDomainResponse] { return admin.CreateDomain },
		func(i int) *pb.CreateDomainRequest {
			return &pb.CreateDomainRequest{TenantId: acme.ID, Domain: domains[i], VerificationMethod: byRecord}
		})
	for _, a := range asked {
		w.DNS.Publish(a.GetDnsTxtName(), a.GetDnsTxtValue())
	}
	return raceSides{
		one: raceAdding(w, adders, proofs),
		other: func(i int) *Refusal {
			return raceTry(w, admin.VerifyDomain, &pb.VerifyDomainRequest{TenantId: acme.ID, DomainId: asked[i].GetDomain().GetId()}).refused
		},
		ended: func(i int, added, verified *Refusal) string {
			if added != nil || verified != nil {
				return "a domain and an address on it are not in each other's way"
			}
			if held := adders[i].Has(names[i]); held.GetTenantId() != acme.ID {
				return "whoever has an address is not told whose domain it is on"
			}
			return ""
		},
		after: func() {
			seen := map[string]*pb.TenantAddress{}
			for _, entry := range admin.addresses() {
				seen[entry.GetAddress()] = entry
			}
			for i, name := range names {
				switch entry, held := seen[name], adders[i].Has(name); {
				case entry == nil:
					w.T.Errorf("%s has %s, and the company whose domain it is on does not see it", adders[i].Person.ID, name)
				case entry.GetFromBefore() != held.GetFromBefore():
					w.T.Errorf("whether %s is from before the company is %t for the company, and %t for whoever has it",
						name, entry.GetFromBefore(), held.GetFromBefore())
				}
			}
		},
	}
}

func raceAddedWhileTakenBack(w *World) raceSides {
	names := raceNames("sam", "acme.example", raceRounds)
	acme := w.Company("Acme", w.Person("alice@acme.example"), "acme.example")
	adders := raceSignUps(w, raceNames("ann", "mail.example", raceRounds))
	proofs := raceShown(w, adders, names)
	admin := acme.Admin()
	return raceSides{
		one: raceAdding(w, adders, proofs),
		other: func(i int) *Refusal {
			return raceTry(w, admin.TakeBackAddress, &pb.TakeBackAddressRequest{
				TenantId: acme.ID, Address: names[i], ClientRequestId: randomHex(16),
			}).refused
		},
		ended: func(i int, added, taken *Refusal) string {
			switch {
			case taken != nil:
				return "a company may always take back an address of its own"
			case added != nil && !raceIs(added, connect.CodeNotFound, refusal.ProofNotFound):
				return "what was proved before an address was taken back proves nothing after"
			case raceSignsInBy(adders[i], names[i]):
				return "an address that was taken back still signs in"
			}
			return ""
		},
		after: func() {
			for _, entry := range admin.addresses() {
				if slices.Contains(names, entry.GetAddress()) {
					w.T.Errorf("%s was taken back, and the company sees that somebody has it", entry.GetAddress())
				}
			}
		},
	}
}

func raceAddedWhileAliased(w *World) raceSides {
	acme := w.Company("Acme", w.Person("alice@acme.example"), "acme.example", "acme-mail.example")
	names, others := raceNames("sam", "acme.example", raceRounds), raceNames("sam", "acme-mail.example", raceRounds)
	raceSignUps(w, names)
	adders := raceSignUps(w, raceNames("ann", "mail.example", raceRounds))
	proofs := raceShown(w, adders, others)
	admin := acme.Admin()
	domains := map[string]string{}
	for _, one := range Do(w, admin.ListTenantDomains, &pb.ListTenantDomainsRequest{TenantId: acme.ID}).GetDomains() {
		domains[one.GetDomain()] = one.GetId()
	}
	alias := func(of string) raceAnswer[pb.SetDomainAliasResponse] {
		return raceTry(w, admin.SetDomainAlias, &pb.SetDomainAliasRequest{
			TenantId: acme.ID, DomainId: domains["acme-mail.example"], AliasOfDomainId: of,
		})
	}
	return raceSides{
		one:   raceAdding(w, adders, proofs),
		other: func(int) *Refusal { return alias(domains["acme.example"]).refused },
		ended: func(i int, added, aliased *Refusal) string {
			held := adders[i].Has(others[i])
			// The next round begins as this one did: with two domains, and with the name on the second nobody's.
			if held != nil {
				Do(w, adders[i].RemoveIdentifier, &pb.RemoveIdentifierRequest{IdentifierId: held.GetId()})
			}
			if undone := alias("").refused; undone != nil {
				return "an alias could not be ended: " + raceWords(undone)
			}
			named, _ := cmp.Or(aliased, &Refusal{}).Detail.(*pb.DomainAliasRefusedDetails)
			switch {
			case (added == nil) == (aliased == nil):
				return "either two people have the name on two domains, or the two domains are one"
			case added != nil && !raceIs(added, connect.CodeAlreadyExists, refusal.IdentifierHeld):
				return "whoever does not get the address is told that somebody has it"
			case aliased != nil && !raceIs(aliased, connect.CodeFailedPrecondition, refusal.DomainAliasNamesHeld):
				return "a company is told that different people have the name on its two domains"
			case aliased != nil && !slices.Equal(named.GetAddresses(), others[i:i+1]):
				return "a company is told which name two people have, and was told " + strings.Join(named.GetAddresses(), ", ")
			case (held != nil) != (added == nil):
				return "somebody's own list is not what they were told"
			}
			return ""
		},
	}
}

// raceGives has the company's admin give an address to a member.
func raceGives(admin *Visit, to *Device, address string) *Refusal {
	return raceTry(admin.w, admin.GiveAddress, &pb.GiveAddressRequest{
		TenantId: admin.Company.ID, UserId: to.Person.ID, Address: address,
	}).refused
}

func raceOfferTakenAndAdded(w *World) raceSides {
	names := raceNames("sam", "acme.example", raceRounds)
	acme := w.Company("Acme", w.Person("alice@acme.example"), "acme.example")
	members := raceSignUps(w, raceNames("ann", "mail.example", raceRounds))
	strangers := raceSignUps(w, raceNames("ben", "mail.example", raceRounds))
	raceJoins(w, acme, members)
	admin := acme.Admin()
	offered := make([]string, raceRounds)
	for i, member := range members {
		if refused := raceGives(admin, member, names[i]); refused != nil {
			w.T.Fatalf("a company could not give %s to a member: %s", names[i], raceWords(refused))
		}
		held := member.Has(names[i])
		if !held.GetOffered() {
			w.T.Fatalf("an address a company gives a member waits for them to take it, and %s does not", names[i])
		}
		offered[i] = held.GetId()
	}
	proofs := raceShown(w, strangers, names)
	return raceSides{
		one: raceAdding(w, strangers, proofs),
		other: func(i int) *Refusal {
			return raceTry(w, members[i].UpdateIdentifier, &pb.UpdateIdentifierRequest{
				IdentifierId: offered[i], Accept: proto.Bool(true),
			}).refused
		},
		ended: func(i int, added, taken *Refusal) string {
			switch {
			case taken != nil:
				return "an address that was offered is the member's to take"
			case !raceIs(added, connect.CodeAlreadyExists, refusal.IdentifierHeld):
				return "an address that was offered to one is held for them"
			case !raceSignsInBy(members[i], names[i]), strangers[i].Has(names[i]) != nil:
				return "somebody's own list is not what they were told"
			}
			return ""
		},
	}
}

func raceGivenToTwo(w *World) raceSides {
	names := raceNames("sam", "acme.example", raceRounds)
	acme := w.Company("Acme", w.Person("alice@acme.example"), "acme.example")
	members := raceSignUps(w, raceNames("ann", "mail.example", 2*raceRounds))
	raceJoins(w, acme, members)
	ones, others := members[:raceRounds], members[raceRounds:]
	admin := acme.Admin()
	return raceSides{
		one:   func(i int) *Refusal { return raceGives(admin, ones[i], names[i]) },
		other: func(i int) *Refusal { return raceGives(admin, others[i], names[i]) },
		ended: func(i int, one, other *Refusal) string {
			switch {
			case (one == nil) == (other == nil):
				return "exactly one of two may be given the address"
			case !raceIs(cmp.Or(one, other), connect.CodeAlreadyExists, refusal.AddressHeld):
				return "a company that gives an address twice is told that somebody has it"
			case (ones[i].Has(names[i]) != nil) != (one == nil), (others[i].Has(names[i]) != nil) != (other == nil):
				return "somebody's own list is not what the company was told"
			}
			return ""
		},
	}
}

// raceEnding is a way the places of a crowd end.
type raceEnding struct {
	crowd int
	// event is written once for each place that ends, and is empty where none does.
	event string
	// end ends the place of number i.
	end func(admin *Visit, i int, who *Person) *Refusal
}

// raceEndings are the ways, by name.
func raceEndings() map[string]raceEnding {
	return map[string]raceEnding{
		"removed": {crowd: 1000, event: "member.removed", end: func(admin *Visit, _ int, who *Person) *Refusal {
			return raceTry(admin.w, admin.RemoveTenantMember, &pb.RemoveTenantMemberRequest{
				TenantId: admin.Company.ID, UserId: who.ID,
			}).refused
		}},
		"paused": {crowd: 200, event: "member.suspended", end: func(admin *Visit, _ int, who *Person) *Refusal {
			return raceTry(admin.w, admin.SuspendTenantMember, &pb.SuspendTenantMemberRequest{
				TenantId: admin.Company.ID, UserId: who.ID,
			}).refused
		}},
	}
}

// raceMember is one of a crowd in the moment their place ends.
type raceMember struct {
	d *Device
	// visit is the token they have for the company, if any.
	visit string
	// in is an app that is open: it renews, and it is asked about. ask is another that waits for their yes, and opened
	// is what came of that.
	in     *Inside
	ask    *appAsk
	opened raceOpening
	// other is another device of theirs, and typed the code that signs in on it.
	other *Device
	typed *pb.FinishProofRequest
	signs raceAnswer[pb.FinishProofResponse]
}

// enters opens the company, or goes on in it.
func (m *raceMember) enters(d *Device, c *Company) *Refusal {
	a := raceTry(d.w, d.RefreshToken, d.entering(c))
	if a.refused == nil {
		d.Refresh, m.visit = a.res.GetRefreshToken(), a.res.GetAccessToken()
	}
	return a.refused
}

// renews renews the session of the open app. The refusal of an app has no reason, so what is wrong is said in words.
func (m *raceMember) renews() (refused bool, err error) {
	got, err := m.in.renews(m.in.Renews)
	if err == nil && got.Error == "" {
		m.in.Renews = got.Renews
	}
	return got.Error != "", err
}

// raceCrowdInside is a crowd at a company, each of them in the middle of something.
func raceCrowdInside(w *World, acme *Company, n int, renewing, telling *App) []*raceMember {
	w.T.Helper()
	// Every other has an address of the company's alone, so their account ends with their place.
	names := raceNames("sam", "acme.example", n)
	for i := 0; i < n; i += 2 {
		names[i] = "sam-" + strconv.Itoa(i) + "@mail.example"
	}
	devices := raceSignUps(w, names)
	raceJoins(w, acme, devices)
	inside, asks := raceOpens(w, renewing, devices), raceAsksToOpen(w, telling, devices)
	others := make([]*Device, n)
	for i, d := range devices {
		others[i] = d.Person.Device("Phone")
	}
	w.Pass(codeEvery)
	typed := raceCodes(w, pb.ProofUse_PROOF_USE_SIGN_IN, others, names)
	members := make([]*raceMember, n)
	for i, d := range devices {
		members[i] = &raceMember{d: d, in: inside[i], ask: asks[i], other: others[i], typed: typed[i]}
	}
	raceEntries(w, acme, devices[:n/2]) // These go on in the moment itself, and the others come.
	return members
}

// TestAThousandRemovalsCrossAThousandOpenings removes a thousand members while each of them enters the company,
// renews, and opens its app, on two servers.
func TestAThousandRemovalsCrossAThousandOpenings(t *testing.T) {
	t.Parallel()
	for name, ending := range raceEndings() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := New(t, Servers(2), raceRoom())
			acme := w.Company("Acme", w.Person("alice@acme.example"), "acme.example")
			admin := acme.Admin()
			board, wiki := admin.AddApp("Board", pb.AppKind_APP_KIND_OIDC), admin.AddApp("Wiki", pb.AppKind_APP_KIND_OIDC, Untold)
			members := raceCrowdInside(w, acme, ending.crowd, wiki, board)
			admin = acme.Admin()

			raceEndPlaces(w, admin, ending, members)
			raceAllOut(w, acme, members, "at once")
			raceToldOfEach(w, board, members)
			w.Pass(5 * time.Minute)
			raceAllOut(w, acme, members, "five minutes later")

			written := map[string]int{}
			for _, e := range w.Events.Heard(ending.event) {
				written[e.UserID]++
			}
			for i, m := range members {
				if written[m.d.Person.ID] != 1 {
					t.Errorf("the place of number %d ended, and %s was written %d times", i, ending.event, written[m.d.Person.ID])
				}
			}
			Equal(t, "the people of whom "+ending.event+" was written", len(written), len(members))
			raceNothingBroke(w)
			raceForgets(w)
		})
	}
	t.Run("the rule changed", raceRuleChangedUnderACrowd)
	t.Run("an invitation taken up", raceInvitationsRevoked)
}

// raceEndPlaces ends the place of each member while they do five other things.
func raceEndPlaces(w *World, admin *Visit, ending raceEnding, members []*raceMember) {
	w.T.Helper()
	const things, atOnce = 6, 8
	what := [things]string{"ending the place", "entering", "opening an app", "signing in", "renewing an app", "asking about an app"}
	for first := 0; first < len(members); first += atOnce {
		people := min(atOnce, len(members)-first)
		wrong := AtOnce(w, people*things, func(k int) string {
			m := members[first+k/things]
			var refused *Refusal
			switch k % things {
			case 0:
				if refused = ending.end(admin, first+k/things, m.d.Person); refused != nil {
					return "was refused: " + raceWords(refused)
				}
			case 1:
				refused = m.enters(m.d, admin.Company)
			case 2:
				m.opened = raceSaysYes(m.ask)
				refused = m.opened.refused
			case 3:
				m.signs = raceTry(w, m.other.FinishProof, m.typed)
				refused = m.signs.refused
			case 4:
				if _, err := m.renews(); err != nil {
					return "failed: " + err.Error()
				}
			case 5:
				_, refused = m.in.App.asksAbout(m.in.Session, m.d.Network)
			}
			if refused != nil && refused.Reason == "" {
				return "failed, and was not refused: " + raceWords(refused)
			}
			return ""
		})
		for k, text := range wrong {
			if text != "" {
				w.T.Errorf("number %d: %s %s", first+k/things, what[k%things], text)
			}
		}
	}
	for i, m := range members {
		if session := m.signs.res.GetSignedIn(); session != nil {
			raceHolds(i, m.other, session.GetAccessToken(), session.GetRefreshToken())
		}
	}
}

// raceAllOut checks that nobody of a crowd is anywhere at the company: no device enters, and no app goes on.
func raceAllOut(w *World, c *Company, members []*raceMember, when string) {
	w.T.Helper()
	closed := func(in *Inside) string {
		if in == nil {
			return ""
		}
		answer, refused := in.App.asksAbout(in.Session, in.Device.Network)
		switch {
		case refused != nil:
			return "asking about " + in.App.name() + " was refused: " + raceWords(refused)
		case answer.GetOpen():
			return in.App.name() + " is still open"
		}
		return ""
	}
	still := raceMany(w, len(members), func(i int) []string {
		m := members[i]
		var found []string
		for _, d := range []*Device{m.d, m.other} {
			if d.Refresh == "" { // Nobody signed in on it.
				continue
			}
			switch refused := m.enters(d, c); {
			case refused == nil:
				found = append(found, "their "+d.Name+" enters")
			case refused.Reason == "":
				found = append(found, "entering on their "+d.Name+" failed: "+raceWords(refused))
			}
		}
		if refused, err := m.renews(); err != nil {
			found = append(found, "renewing an app failed: "+err.Error())
		} else if !refused {
			found = append(found, m.in.App.name()+" renews")
		}
		return append(found, closed(m.in), closed(m.opened.in))
	})
	for i, found := range still {
		for _, text := range found {
			if text != "" {
				w.T.Errorf("%s: the place of number %d ended, and %s", when, i, text)
			}
		}
	}
	for _, app := range []*App{members[0].in.App, members[0].ask.a} {
		live := w.Database.Kept("app_sessions", "ended_at_ms = 0 AND client_id = '"+app.Client.GetClientId()+"'")
		Equal(w.T, when+": the sessions of "+app.name()+" that are kept as open", live, 0)
	}
}

// raceToldOfEach checks that an app that let somebody in was told once that they are out.
func raceToldOfEach(w *World, a *App, members []*raceMember) {
	w.T.Helper()
	told := map[string]int{}
	for _, notice := range a.Told() {
		told[notice.Session]++
	}
	let := 0
	for i, m := range members {
		if m.opened.in == nil {
			continue
		}
		let++
		if told[m.opened.in.Session] != 1 {
			w.T.Errorf("%s let number %d in, and was told %d times that they are out", a.name(), i, told[m.opened.in.Session])
		}
	}
	w.T.Logf("%d of %d opened %s before their place ended", let, len(members), a.name())
}

// raceRuleChangedUnderACrowd asks everybody for two steps while a hundred people who have one are at work.
func raceRuleChangedUnderACrowd(t *testing.T) {
	t.Parallel()
	w := New(t, Servers(2), raceRoom())
	acme := w.Company("Acme", w.Person("alice@acme.example"), "acme.example")
	admin := acme.Admin()
	board, wiki := admin.AddApp("Board", pb.AppKind_APP_KIND_OIDC), admin.AddApp("Wiki", pb.AppKind_APP_KIND_OIDC, Untold)
	members := raceCrowdInside(w, acme, 96, wiki, board)
	admin = acme.Admin()
	stricter := admin.changing(admin.rule(), []Change{Members(TwoSteps), Guests(TwoSteps)})
	raceEndPlaces(w, admin, raceEnding{end: func(admin *Visit, i int, _ *Person) *Refusal {
		if i != len(members)/2 {
			return nil
		}
		return raceTry(w, admin.SetTenantRule, stricter).refused
	}}, members)
	raceAllOut(w, acme, members, "at once")
	raceToldOfEach(w, board, members)
	w.Pass(5 * time.Minute)
	raceAllOut(w, acme, members, "five minutes later")
	raceNothingBroke(w)
	raceForgets(w)
}

// raceInvitationsRevoked has each of a crowd take an invitation up while the company takes it back.
func raceInvitationsRevoked(t *testing.T) {
	t.Parallel()
	const crowd = 200
	w := New(t, Servers(2), raceRoom())
	acme := w.Company("Acme", w.Person("alice@acme.example"), "acme.example")
	names := raceNames("sam", "mail.example", crowd)
	invited := raceSignUps(w, names)
	admin := acme.Admin()
	invitations := make([]*Invitation, crowd)
	for i, name := range names {
		invitations[i] = admin.Invite(name)
	}
	refused := raceMany(w, 2*crowd, func(k int) *Refusal {
		i := k / 2
		if k%2 == 0 {
			return raceTry(w, invited[i].AcceptTenantInvitation, &pb.AcceptTenantInvitationRequest{Token: invitations[i].Token}).refused
		}
		return raceTry(w, admin.RevokeTenantInvitation, &pb.RevokeTenantInvitationRequest{
			TenantId: acme.ID, InvitationId: invitations[i].ID,
		}).refused
	})
	places := map[string]bool{}
	for _, place := range Do(w, admin.ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: acme.ID}).GetMembers() {
		places[place.GetUserId()] = true
	}
	for i := range crowd {
		accepted, revoked := refused[2*i], refused[2*i+1]
		switch {
		case (accepted == nil) == (revoked == nil), accepted != nil && accepted.Reason == "", revoked != nil && revoked.Reason == "":
			t.Errorf("number %d took an invitation up and was told %s, and whoever revoked it was told %s", i, raceWords(accepted), raceWords(revoked))
		case places[invited[i].Person.ID] != (accepted == nil):
			t.Errorf("number %d was told %s, and has a place: %t", i, raceWords(accepted), places[invited[i].Person.ID])
		}
	}
	raceNothingBroke(w)
}

// TestEveryChangingCallIsSentTwice sends each call that changes something twice: at once on two servers, and again
// after the answer was lost.
func TestEveryChangingCallIsSentTwice(t *testing.T) {
	calls := raceCalls(t)
	t.Run("every call has a request here", func(t *testing.T) { raceEveryCall(t, calls) })
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			raceSentAtOnce(t, name, call, raceSentTwice(t, name, call))
		})
	}
}

// TestTheServiceStopsBetweenTwoWrites cuts the service off at every point of the longest changes.
// Before a commit nothing happened, and after it all did. The call sent again is answered rightly in both cases, and
// whatever was to become known does so once. Only what was on its way at that very moment may come twice, as the same
// letter or the same notice.
func TestTheServiceStopsBetweenTwoWrites(t *testing.T) {
	for name, change := range raceLongest() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			raceStopsEverywhere(t, change)
		})
	}
	const worlds = 8
	for world := 1; world <= worlds; world++ {
		t.Run(fmt.Sprintf("the work a server does by itself, %d of %d", world, worlds), func(t *testing.T) {
			t.Parallel()
			raceSweepStops(t, world, worlds)
		})
	}
}

// TestARuleTightensWhilePeopleEnter saves a stricter rule while a hundred people enter.
// Beside it a company does two things that go together only one after the other, at the same moment.
func TestARuleTightensWhilePeopleEnter(t *testing.T) {
	t.Run("entries around the save", raceEntriesAroundASave)
	t.Run("two saves", raceTwoSaves)
	t.Run("a save and a sign-in that goes", raceSaveAndSignInGone)
	t.Run("two last owners", raceTwoLastOwners)
	t.Run("a domain given up while a rule asks for it", raceDomainGivenUp)
}
