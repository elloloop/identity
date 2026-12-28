//go:build e2e

package ways

import (
	"strconv"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// raceBoth does two things at the same moment, and says why each was refused.
func raceBoth(w *World, one, other func() *Refusal) (*Refusal, *Refusal) {
	w.T.Helper()
	both := []func() *Refusal{one, other}
	told := AtOnce(w, len(both), func(i int) *Refusal { return both[i]() })
	return told[0], told[1]
}

// raceOneWins checks that one of two things was done and the other refused, for a reason that fits what came first. It
// says whether the first of them is the one that was done.
func raceOneWins(w *World, what string, one, other *Refusal, whyOne, whyOther []refusal.Reason) bool {
	w.T.Helper()
	if (one == nil) == (other == nil) {
		w.T.Errorf("%s at the same moment: one must be refused and the other not, and they came to: %s, and %s",
			what, raceWords(one), raceWords(other))
		return one == nil
	}
	lost, why := other, whyOther
	if one != nil {
		lost, why = one, whyOne
	}
	if !raceIs(lost, lost.Code, why...) {
		w.T.Errorf("%s at the same moment: the one that came second was refused with %s, and must be with one of %v",
			what, raceWords(lost), why)
	}
	return one == nil
}

// raceThroughTheDoor is one time a door let somebody in: when they asked, and what they got.
type raceThroughTheDoor struct {
	asked time.Time
	token string
}

// raceComings is what became of somebody who came in again and again.
type raceComings struct {
	let     []raceThroughTheDoor
	refused *Refusal
}

// raceEntriesAroundASave has a hundred people come in again and again, on both servers, until the door asks them for
// more. In their midst the rule is saved that does so.
func raceEntriesAroundASave(t *testing.T) {
	t.Parallel()
	const (
		people = 100
		// often is more than anybody comes in before a rule is saved.
		often = 10_000
		// lasts is how long a token of a company does.
		lasts = 5 * time.Minute
	)
	w := New(t, Servers(2), raceRoom())
	acme := raceAcme(w)
	devices := raceSignUps(w, raceNames("crew", "example.net", people))
	raceJoins(w, acme, devices)
	admin := acme.Admin()
	stricter := admin.changing(admin.rule(), []Change{Members(TwoSteps)})

	var inside sync.WaitGroup
	inside.Add(people)
	var saved time.Time
	comings := AtOnce(w, people+1, func(i int) raceComings {
		if i == people {
			inside.Wait() // Everybody was in once.
			refused := raceOneCall(w, admin.SetTenantRule, stricter)
			saved = time.Now()
			return raceComings{refused: refused}
		}
		var c raceComings
		first := sync.OnceFunc(inside.Done)
		defer first()
		d := devices[i]
		for len(c.let) < often && c.refused == nil {
			asked := time.Now()
			a := raceTry(w, d.RefreshToken, d.entering(acme))
			c.refused = a.refused
			if a.refused == nil {
				d.Refresh = a.res.GetRefreshToken()
				c.let = append(c.let, raceThroughTheDoor{asked, a.res.GetAccessToken()})
			}
			first()
		}
		return c
	})
	if refused := comings[people].refused; refused != nil {
		t.Fatalf("a stricter rule was not saved while people came in: %s", raceWords(refused))
	}

	let, open := 0, 0
	for i, c := range comings[:people] {
		if len(c.let) == 0 {
			t.Errorf("number %d was never let in by the old rule: %s", i, raceWords(c.refused))
			continue
		}
		if !raceIs(c.refused, connect.CodeFailedPrecondition, refusal.EntryMoreProof) {
			t.Errorf("number %d came in %d times and then was told %s, and must be asked for more", i, len(c.let), raceWords(c.refused))
		}
		let += len(c.let)
		last := c.let[len(c.let)-1]
		if last.asked.After(saved) {
			t.Errorf("number %d asked %s after the stricter rule was saved, and was let in by the old one", i, last.asked.Sub(saved))
		}
		if w.Product.WouldServe(last.token, acme.ID) {
			open++
		}
	}
	t.Logf("%d people came in %d times before the rule was saved", people, let)
	Equal(t, "how many go on for the few minutes of the token they have", open, people)
	w.Pass(lasts)
	for i, c := range comings[:people] {
		if n := len(c.let); n > 0 && w.Product.WouldServe(c.let[n-1].token, acme.ID) {
			t.Errorf("number %d is still served %s after the rule was saved", i, lasts)
		}
	}
	for i, refused := range raceMany(w, people, func(i int) *Refusal {
		return raceOneCall(w, devices[i].RefreshToken, devices[i].entering(acme))
	}) {
		if !raceIs(refused, connect.CodeFailedPrecondition, refusal.EntryMoreProof) {
			t.Errorf("number %d comes in again later and is told %s", i, raceWords(refused))
		}
	}
	raceNothingBroke(w)
	raceForgets(w)
}

// raceMeetings is how often two changes of one company meet: each time takes a company of its own.
const raceMeetings = 12

// raceTwoSaves has two people save the rule they both read. The second to come has to read it again.
func raceTwoSaves(t *testing.T) {
	t.Parallel()
	w := New(t, Servers(2), raceRoom())
	acme := raceAcme(w)
	stale := []refusal.Reason{refusal.RuleStale, refusal.TenantChangedMeanwhile}
	for i := range raceMeetings {
		admin := acme.Admin()
		before := admin.rule()
		longer := admin.changing(before, []Change{func(r *pb.TenantRule) { r.PasswordMinLength = int32(20 + i) }})
		sooner := admin.changing(before, []Change{Members(AskedAgainAfter(time.Duration(48-i) * time.Hour))})
		one, other := raceBoth(w,
			func() *Refusal { return raceOneCall(w, admin.SetTenantRule, longer) },
			func() *Refusal { return raceOneCall(w, admin.SetTenantRule, sooner) })
		kept := sooner
		if raceOneWins(w, "two changes to one rule", one, other, stale, stale) {
			kept = longer
		}
		Equal(t, "the rule after two saves", asSaved(admin.rule()), asSaved(kept.GetRule()))
	}
	raceNothingBroke(w)
}

// raceSaveAndSignInGone has a company take nothing but its own sign-in, and turn that off or remove it, at the same
// moment. Were both done, nobody could come in any more.
func raceSaveAndSignInGone(t *testing.T) {
	t.Parallel()
	w := New(t, Servers(2), raceRoom())
	gone := map[string]func(admin *Visit, on *pb.SignInConnection) *Refusal{
		"removed": func(admin *Visit, on *pb.SignInConnection) *Refusal {
			return raceOneCall(w, admin.RemoveSignInConnection, &pb.RemoveSignInConnectionRequest{
				TenantId: admin.Company.ID, ConnectionId: on.GetId(),
			})
		},
		"turned off": func(admin *Visit, on *pb.SignInConnection) *Refusal {
			off := proto.CloneOf(on)
			off.State = pb.ConnectionState_CONNECTION_STATE_OFF
			return raceOneCall(w, admin.SetSignInConnection, &pb.SetSignInConnectionRequest{
				TenantId: admin.Company.ID, Connection: off, ExpectedVersion: on.GetVersion(),
			})
		},
	}
	saves := 0
	for i := range raceMeetings {
		how := []string{"removed", "turned off"}[i%2]
		domain := "acme-" + strconv.Itoa(i) + ".example"
		c := w.Company("Acme "+strconv.Itoa(i), w.Person("alice@"+domain), domain)
		idp := c.Admin().OwnSignIn(false)
		admin := connectionAdmin(idp)
		only := admin.changing(admin.rule(), []Change{Members(Ways(pb.Way_WAY_COMPANY)), connectionPast(c.Founder.Person)})
		saved, ended := raceBoth(w,
			func() *Refusal { return raceOneCall(w, admin.SetTenantRule, only) },
			func() *Refusal { return gone[how](admin, idp.Connection) })
		rule := raceOneWins(w, "a rule that takes only the company's own sign-in, and that sign-in "+how, saved, ended,
			[]refusal.Reason{refusal.RuleNeedsConnection, refusal.TenantChangedMeanwhile},
			[]refusal.Reason{refusal.ConnectionLastWayIn, refusal.TenantChangedMeanwhile})
		if rule {
			saves++
		}

		on := false
		for _, one := range connectionListed(admin) {
			on = on || one.GetState() == pb.ConnectionState_CONNECTION_STATE_ON
		}
		ways := admin.rule().GetMembers().GetWays()
		if leans := len(ways) == 1 && ways[0] == pb.Way_WAY_COMPANY; leans != rule || on != rule {
			t.Errorf("the rule takes only the company's own sign-in: %t, and that is on: %t, where the save was answered: %t", leans, on, rule)
		}
		c.Founder.Renew()
		c.Founder.Enter(c)
	}
	t.Logf("the rule came first %d times of %d", saves, raceMeetings)
	raceNothingBroke(w)
}

// raceTwoLastOwners has the two owners a company has go at the same moment. One of them stays.
func raceTwoLastOwners(t *testing.T) {
	t.Parallel()
	w := New(t, Servers(2), raceRoom())
	removes := func(by, who *Visit) func() *Refusal {
		return func() *Refusal {
			return raceOneCall(w, by.RemoveTenantMember, leavingOf(by.Company, who.Device.Person))
		}
	}
	suspends := func(by, who *Visit) func() *Refusal {
		return func() *Refusal {
			return raceOneCall(w, by.SuspendTenantMember, &pb.SuspendTenantMemberRequest{
				TenantId: by.Company.ID, UserId: who.Device.Person.ID,
			})
		}
	}
	closes := func(who *Visit) func() *Refusal {
		return func() *Refusal { return raceOneCall(w, who.Device.DeleteMyAccount, &pb.DeleteMyAccountRequest{}) }
	}
	type twoCalls func(alice, omar *Visit) (func() *Refusal, func() *Refusal)
	// Whoever comes second is the last owner by then, or has no place to say anything from.
	late := []refusal.Reason{
		refusal.MemberLastOwner, refusal.TenantNotMember, refusal.CallerTenantRole, refusal.CallerOtherTenant,
		refusal.NamedAboveCaller, refusal.MemberSuspended, refusal.TenantConcurrentChange, refusal.TenantChangedMeanwhile,
	}
	for what, both := range map[string]twoCalls{
		"both owners leave": func(alice, omar *Visit) (func() *Refusal, func() *Refusal) {
			return removes(alice, alice), removes(omar, omar)
		},
		"each owner removes the other": func(alice, omar *Visit) (func() *Refusal, func() *Refusal) {
			return removes(alice, omar), removes(omar, alice)
		},
		"each owner suspends the other": func(alice, omar *Visit) (func() *Refusal, func() *Refusal) {
			return suspends(alice, omar), suspends(omar, alice)
		},
		"one owner leaves and the other closes their account": func(alice, omar *Visit) (func() *Refusal, func() *Refusal) {
			return removes(alice, alice), closes(omar)
		},
	} {
		for i := range raceMeetings {
			n := strconv.Itoa(i) + "-" + strconv.Itoa(len(what))
			c := w.Company("Acme "+n, w.Person("alice-"+n+"@example.net"))
			other := w.Person("omar-" + n + "@example.net").SignUp()
			other.MakePasskey("Laptop")
			connectionOwner(c, other.Person)
			one, two := both(c.Admin(), other.Enter(c))
			first, second := raceBoth(w, one, two)
			raceOneWins(w, what, first, second, late, late)
			owners := w.Database.Kept("tenant_memberships",
				"tenant_id = '"+c.ID+"' AND role = '"+identity.RoleOwner+"' AND status = '"+identity.PlaceActive+
					"' AND user_id IN (SELECT id FROM users WHERE status = 'active')")
			Equal(t, "how many owners are left when "+what, owners, 1)
		}
	}
	raceNothingBroke(w)
}

// raceDomainGivenUp has somebody come to a company by a domain while the company gives that domain up. The rule takes
// only addresses on the company's own domains, so a place by one that it has no more could never be entered.
func raceDomainGivenUp(t *testing.T) {
	t.Parallel()
	w := New(t, Servers(2), raceRoom())
	acme := raceAcme(w)
	acme.Admin().SetRule(Members(func(d *pb.DoorRule) { d.Address = pb.AddressRule_ADDRESS_RULE_ON_OUR_DOMAINS }))
	came := 0
	for i := range raceMeetings {
		domain := "acme-" + strconv.Itoa(i) + ".example"
		admin := acme.Admin()
		row := admin.Verify(domain)
		Do(w, admin.SetDomainJoin, &pb.SetDomainJoinRequest{TenantId: acme.ID, DomainId: row.GetId(), AllowJoin: true})
		d := w.Person("carol@" + domain).SignUp()
		admin = acme.Admin()
		joined, given := raceBoth(w,
			func() *Refusal {
				return raceOneCall(w, d.JoinTenantByDomain, &pb.JoinTenantByDomainRequest{TenantId: acme.ID})
			},
			func() *Refusal {
				return raceOneCall(w, admin.RemoveDomain, &pb.RemoveDomainRequest{TenantId: acme.ID, DomainId: row.GetId()})
			})
		if (joined == nil) == (given == nil) {
			t.Errorf("somebody joined by a domain while it was given up, and it came to: %s, and %s", raceWords(joined), raceWords(given))
		}
		if given != nil && !raceIs(given, given.Code, refusal.DomainInUse, refusal.TenantChangedMeanwhile) {
			t.Errorf("a domain somebody just came by was not given up, for %s", raceWords(given))
		}
		place := admin.Place(d.Person)
		Equal(t, "whether somebody is a member who was told so", place != nil, joined == nil)
		if joined == nil {
			came++
			d.Renew()
			d.Enter(acme)
		}
	}
	t.Logf("%d of %d came before the domain was given up", came, raceMeetings)
	raceNothingBroke(w)
}
