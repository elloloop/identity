//go:build e2e

package ways

import (
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

const (
	// leavingOwn is Alice's own address, and leavingSecond one more that Acme gave them, beside arrivalAlices.
	leavingOwn    = "alice@example.com"
	leavingSecond = "a.jones@acme.example"
	// leavingToken is as long as a company's token may last.
	leavingToken = 5 * time.Minute
)

// TestAMemberLeavesACompany removes a member. Every address of the company's stops working everywhere, and the
// account stays its holder's.
func TestAMemberLeavesACompany(t *testing.T) {
	t.Parallel()
	kindsShow(t,
		kindsPart{"everything they had", func(t *testing.T) {
			l := newLeaving(t)
			l.isRemoved()
			l.isOut()
			l.keepsTheirOwn()
			l.losesBetaAndGamma()
			l.losesWhatHungOnAcme()
			l.isToldOnce()
			l.isRemovedAgain()
			l.comesBack()
		}},
		kindsPart{"renewals at the same moment", leavingWhileRenewing},
		kindsPart{"nobody removes the owner", leavingNotTheOwner},
	)
}

// leavingOf is the call that ends somebody's place in a company.
func leavingOf(c *Company, who *Person) *pb.RemoveTenantMemberRequest {
	return &pb.RemoveTenantMemberRequest{TenantId: c.ID, UserId: who.ID}
}

// leavingHeard is the one event of a type about somebody, and fails where the product's listeners heard none or two.
func leavingHeard(w *World, kind string, who *Person) identity.Event {
	w.T.Helper()
	heard := guestHeard(w, kind, who)
	if len(heard) != 1 {
		w.T.Fatalf("the product must hear %q once about %v, and heard it %d times", kind, who.Names, len(heard))
	}
	return heard[0]
}

// leaving is a member of Acme with everything somebody can have there and by it. The laptop and the phone are signed
// in with ways of Alice's own, and the desk by Acme's address alone.
type leaving struct {
	w                   *World
	acme, beta, gamma   *Company
	alice               *Person
	place               *pb.TenantMembership
	laptop, phone, desk *Device
	billing             *NonHuman
	mail                attackSignMail
	password            string
	invited             *Invitation
	board               *App
	in                  *Inside
	visit               *Visit
}

func newLeaving(t *testing.T) *leaving {
	t.Helper()
	w := appWorld(t, Set("ways.app_passwords", true))
	l := &leaving{w: w, alice: w.Person(leavingOwn, arrivalAlices, leavingSecond)}
	l.acme = w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	l.beta = w.Company("Beta", w.Person("dana@beta.example"), "beta.example")
	l.gamma = w.Company("Gamma", w.Person("kim@gamma.example"), "gamma.example")
	l.acme.Admin().SetRule(func(r *pb.TenantRule) { r.AppPasswordsAllowed = true })

	google := w.Provider("google").Account(leavingOwn)
	l.laptop = l.alice.SignUp()
	l.laptop.MakePasskey("Laptop")
	l.laptop.Add(google)
	l.place = doorsJoins(l.acme.Admin(), l.laptop, arrivalAlices)
	doorsGivesRole(l.acme.Admin(), l.alice, identity.RoleAdmin, identity.DutyNonHuman)
	kindsGives(l.acme.Admin(), l.alice, leavingSecond)
	kindsTakes(l.laptop, leavingSecond)
	doorsJoins(l.beta.Admin(), l.laptop, arrivalAlices, guestPlace)
	l.invited = l.gamma.Admin().Invite(arrivalAlices)

	l.mail = attackSignMailService(w.Product, "https://mail.harbour.example")
	l.password = l.mail.makes(l.laptop, arrivalAlices).GetPassword()
	l.mail.opens(l.alice.ID, arrivalAlices, l.password)
	l.billing = doorsAt(l.laptop, l.acme).AddNonHuman("Billing")
	nonHumanRotates(l.billing)
	l.billing.SignInTo(l.acme)

	onCall := appGroup(w.Product.Owner, l.acme, "On call", l.alice)
	l.board = l.acme.Admin().AddApp("Board", pb.AppKind_APP_KIND_OIDC, ToGroup(onCall, "editor"), ToEveryone("viewer"))
	l.laptop.Recently()
	l.in = l.laptop.Open(l.board)
	Equal(t, "what somebody on call is in Acme's app", l.in.Role, "editor")

	l.phone = l.alice.Device("Phone")
	l.phone.SignIn(google)
	w.Pass(codeEvery)
	l.desk = l.alice.Device("Desk")
	l.desk.SignIn(l.alice.Code(arrivalAlices))
	l.desk.Enter(l.acme)
	w.Pass(codeEvery)
	return l
}

// isRemoved has Bob remove Alice. The service stops before it told anybody else of it, and another goes on.
func (l *leaving) isRemoved() {
	w := l.w
	w.T.Helper()
	l.visit = l.phone.Enter(l.acme)
	removed := Do(w, l.acme.Admin().RemoveTenantMember, leavingOf(l.acme, l.alice))
	w.Restart()
	Equal(w.T, "what Bob is told that went with the place", removed,
		&pb.RemoveTenantMemberResponse{AddressesTakenBack: 2, SessionsEnded: 1})
}

// isOut checks that Acme is closed at once like any company Alice was never in, and that its addresses lead to nothing of
// Alice's: whoever signs in by one of them is somebody new. Only the token they still hold goes on until it ends.
func (l *leaving) isOut() {
	w := l.w
	w.T.Helper()
	for _, address := range []string{arrivalAlices, leavingSecond} {
		leavingNobodys(w, l.alice, address)
	}
	atAcme := l.phone.CannotEnter(l.acme, refusal.TenantNotMember)
	atGamma := l.phone.CannotEnter(l.gamma, refusal.TenantNotMember)
	if !atAcme.Alike(atGamma) {
		w.T.Errorf("a company somebody was removed from answers %+v, and one they were never in %+v", atAcme, atGamma)
	}

	Equal(w.T, "whether the last token for Acme goes on", w.Product.WouldServe(l.visit.Access, l.acme.ID), true)
	w.Pass(leavingToken)
	Equal(w.T, "whether it goes on after five minutes", w.Product.WouldServe(l.visit.Access, l.acme.ID), false)
}

// keepsTheirOwn checks that the account and the sessions with a way of its own stay, and that the one opened only by
// Acme's address ended.
func (l *leaving) keepsTheirOwn() {
	w := l.w
	w.T.Helper()
	l.phone.Works()
	l.laptop.Works()
	l.desk.Over("way_taken_back")
	Equal(w.T, "whether their own address is still theirs", kindsHolds(l.phone, leavingOwn), true)
	Equal(w.T, "whether the first of Acme's is", kindsHolds(l.phone, arrivalAlices), false)
	Equal(w.T, "whether the second of Acme's is", kindsHolds(l.phone, leavingSecond), false)
	l.alice.Device("New phone").SignIn(l.alice.Code(leavingOwn))
}

// losesBetaAndGamma checks what other companies had by Acme's address. Dana reads that the address is gone, and
// nothing of whose it was or of why.
func (l *leaving) losesBetaAndGamma() {
	w := l.w
	w.T.Helper()
	l.phone.CannotEnter(l.beta, refusal.EntryAddressGone)
	dana := l.beta.Admin()
	place := dana.Place(l.alice)
	Equal(w.T, "Alice's place at Beta", place.GetStatus(), identity.PlacePaused)
	Equal(w.T, "why Beta's list says it is paused", place.GetPausedReason(), identity.PausedTakenBack)
	dana.Audited(guestChanged, l.alice, nil)
	guestShownOnly(dana, l.acme.Name, l.acme.ID, leavingOwn, leavingSecond)

	Equal(w.T, "Gamma's invitation", guestListed(l.gamma.Admin(), l.invited.ID).GetStatus(), identity.InvitationRevoked)
	l.phone.Recently()
	Refused(w, l.phone.AcceptTenantInvitation, guestTaking(l.invited, ""), connect.CodeFailedPrecondition, refusal.InvitationNotOpen)
}

// losesWhatHungOnAcme checks the password for the mail, the keys and the app.
func (l *leaving) losesWhatHungOnAcme() {
	w := l.w
	w.T.Helper()
	l.mail.opensNothing("an address that Acme took back", arrivalAlices, l.password)

	for _, key := range l.billing.keys {
		nonHumanRefused(nonHumanWith(l.billing, key), l.acme, refusal.KeyStopped)
	}
	keys := nonHumanKeys(l.acme.Admin(), l.billing)
	Equal(w.T, "how many keys Acme's own identity had", len(keys), 2)
	for _, key := range keys {
		Equal(w.T, "why a key of a leaver's stopped", key.GetRevocationReason(),
			pb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_ADDER_LEFT)
	}

	Equal(w.T, "whether Acme's app still has Alice signed in", appIsIn(l.in), false)
	Equal(w.T, "what the app was told", l.board.Told(), []Notice{{Session: l.in.Session, User: l.in.User}})
	Equal(w.T, "what the app answers Alice", appStatus(l.in), 302)
}

// isToldOnce checks what the product's listeners heard: each thing once, although the service stopped before it had
// told them.
func (l *leaving) isToldOnce() {
	w := l.w
	w.T.Helper()
	removed := leavingHeard(w, "member.removed", l.alice)
	Equal(w.T, "the company they were removed from", removed.TenantID, l.acme.ID)
	paused := leavingHeard(w, "member.paused", l.alice)
	Equal(w.T, "the company whose place was paused", paused.TenantID, l.beta.ID)
	revoked := leavingHeard(w, "non_human.key_revoked", l.alice)
	Equal(w.T, "the identity whose keys were revoked", revoked.NonHumanID, l.billing.ID)
	Equal(w.T, "how many keys they were", revoked.Count, 2)
	Equal(w.T, "how often it is heard that an address was taken back", len(w.Events.Heard("address.taken_back")), 2)
	for _, address := range []string{arrivalAlices, leavingSecond} {
		Equal(w.T, "how often it is heard of "+address, kindsHeard(w, "address.taken_back", address), 1)
	}
}

// isRemovedAgain sends the removal twice more: at once, and after the address has somebody new.
func (l *leaving) isRemovedAgain() {
	w := l.w
	w.T.Helper()
	again := func(when string) {
		w.T.Helper()
		Equal(w.T, "what a removal takes "+when, Do(w, l.acme.Admin().RemoveTenantMember, leavingOf(l.acme, l.alice)),
			&pb.RemoveTenantMemberResponse{})
	}
	again("when it is sent again")

	l.alice.NoLongerReads(arrivalAlices)
	w.Pass(codeEvery)
	somebody := w.Person(arrivalAlices) // They made their account when Alice was out.
	newcomer := somebody.Device("Laptop")
	newcomer.SignIn(somebody.Code(arrivalAlices))
	arrivalHasNothing(newcomer)
	newcomer.Join(l.acme)
	again("after somebody new has the address")
	newcomer.Works()
	newcomer.Enter(l.acme)
	Equal(w.T, "whether the address is the newcomer's", kindsHolds(newcomer, arrivalAlices), true)
	Equal(w.T, "how often it is heard of the address by then", kindsHeard(w, "address.taken_back", arrivalAlices), 1)
}

// comesBack invites Alice again, by the address that is their own. It is a new place, with nothing of the old one: not
// the role, not the group, and not the keys.
func (l *leaving) comesBack() {
	w := l.w
	w.T.Helper()
	place := doorsJoins(l.acme.Admin(), l.phone, leavingOwn)
	if place.GetId() == l.place.GetId() {
		w.T.Error("somebody who was removed and invited again has the place of before")
	}
	Equal(w.T, "the role of somebody who is back", place.GetRole(), identity.RoleMember)
	l.phone.Enter(l.acme)
	Equal(w.T, "whether they have Acme's address again", kindsHolds(l.phone, arrivalAlices), false)

	l.phone.Recently()
	Equal(w.T, "what they are in Acme's app, now that they are in no group", l.phone.Open(l.board).Role, "viewer")
	for _, key := range l.billing.keys {
		nonHumanRefused(nonHumanWith(l.billing, key), l.acme, refusal.KeyStopped)
	}
}

// leavingAnswer is how one of two calls at the same moment went. renewed is only a renewal's.
type leavingAnswer struct {
	renewed *pb.RefreshTokenResponse
	refused *Refusal
}

// leavingWhileRenewing removes four people while their phones renew the token for the company. Whichever comes first,
// no token goes on past five minutes and none is renewed again.
func leavingWhileRenewing(t *testing.T) {
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	var phones []*Device
	for _, name := range []string{"alice", "carol", "omar", "sam"} {
		phone := doorsColleague(acme, name+"@example.com", name+"@acme.example")
		phone.Enter(acme)
		phones = append(phones, phone)
	}
	bob := acme.Admin()

	answers := AtOnce(w, 2*len(phones), func(i int) leavingAnswer {
		phone := phones[i/2]
		if i%2 == 0 {
			_, refused := Try(w, bob.RemoveTenantMember, leavingOf(acme, phone.Person))
			return leavingAnswer{refused: refused}
		}
		renewed, refused := Try(w, phone.RefreshToken, phone.entering(acme))
		return leavingAnswer{renewed: renewed, refused: refused}
	})

	var last []string
	for i, phone := range phones {
		removed, asked := answers[2*i], answers[2*i+1]
		if removed.refused != nil {
			t.Errorf("a removal beside a renewal was refused: %+v", removed.refused)
		}
		if asked.refused != nil {
			Equal(t, "why a renewal beside a removal was refused", asked.refused.Reason, refusal.TenantNotMember)
			continue
		}
		w.gaveOut(asked.renewed.GetAccessToken())
		last = append(last, asked.renewed.GetAccessToken())
		phone.holds(phone.Access, asked.renewed.GetRefreshToken())
	}
	for _, phone := range phones {
		phone.CannotEnter(acme, refusal.TenantNotMember)
		phone.Works()
	}
	w.Pass(leavingToken)
	for _, token := range last {
		Equal(t, "whether a token from the moment of the removal goes on after five minutes", w.Product.WouldServe(token, acme.ID), false)
	}
}

// leavingNotTheOwner checks that a company keeps an owner: the last one does not end their own place, and nobody below
// them ends it for them.
func leavingNotTheOwner(t *testing.T) {
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	bob := acme.Founder.Person
	omar := doorsAdmin(acme, "omar@acme.example")
	Refused(w, acme.Admin().RemoveTenantMember, leavingOf(acme, bob), connect.CodeFailedPrecondition, refusal.MemberLastOwner)
	Refused(w, doorsAt(omar, acme).RemoveTenantMember, leavingOf(acme, bob), connect.CodePermissionDenied, refusal.NamedAboveCaller)
	Equal(t, "who runs Acme after both", doorsRoles(acme.Admin()), map[string]string{
		bob.ID: identity.RoleOwner, omar.Person.ID: identity.RoleAdmin,
	})
	Equal(t, "how often it is heard that somebody was removed", len(w.Events.Heard("member.removed")), 0)
}

// TestAGuestLeavesByThemselves leaves a company with nobody's help.
func TestAGuestLeavesByThemselves(t *testing.T) {
	t.Parallel()
	kindsShow(t,
		kindsPart{"a guest", leavingGuest},
		kindsPart{"a guest whose place is paused", leavingPausedGuest},
		kindsPart{"a member by an address of their own", leavingByOwnAddress},
		kindsPart{"a member by the company's address", leavingByCompanysAddress},
		kindsPart{"an account the company made", leavingMadeAccount},
		kindsPart{"the last owner", leavingLastOwner},
		kindsPart{"for somebody else", leavingForAnother},
	)
}

// leavingGuest has a guest of Beta's leave, and the app send the request twice.
func leavingGuest(t *testing.T) {
	w := appWorld(t)
	beta := w.Company("Beta", w.Person("dana@beta.example"), "beta.example")
	alice := w.Person(leavingOwn)
	laptop := alice.SignUp()
	doorsJoins(beta.Admin(), laptop, leavingOwn, guestPlace)
	board := beta.Admin().AddApp("Board", pb.AppKind_APP_KIND_OIDC, ToRole(identity.RoleGuest, "viewer"))
	in := laptop.Open(board)
	visit := laptop.Enter(beta)

	left := Do(w, visit.RemoveTenantMember, leavingOf(beta, alice))
	Equal(t, "what goes with a guest's place", left, &pb.RemoveTenantMemberResponse{})
	Equal(t, "what the same request is answered when it is sent again", Do(w, visit.RemoveTenantMember, leavingOf(beta, alice)), left)
	laptop.CannotEnter(beta, refusal.TenantNotMember)
	Equal(t, "whether Beta's app still has them signed in", appIsIn(in), false)
	appHeardOf(t, board, in)
	Equal(t, "what the app answers them", appStatus(in), 302)
	leavingHeard(w, "member.removed", alice)

	letters := doorsLetters(w, "dana@beta.example", "member_left")
	if len(letters) != 1 || !strings.Contains(letters[0].Text, leavingOwn) {
		t.Errorf("Dana must get one letter that says who left, and got %d: %+v", len(letters), letters)
	}
	Equal(t, "how many letters confirm it to whoever left", guestMailed(w, leavingOwn, "place_ended"), 1)
	line := beta.Admin().Audited(guestChanged, alice, nil)
	Equal(t, "who ended the place, by Beta's audit list", line.GetActorUserId(), alice.ID)
	Equal(t, "whose place it was", line.GetTargetUserId(), alice.ID)
	Equal(t, "whether Beta's list still has them", beta.Admin().Place(alice) != nil, false)

	Equal(t, "whether the address is still theirs", kindsHolds(laptop, leavingOwn), true)
	laptop.Works()
	w.Pass(leavingToken)
	Equal(t, "whether the last token for Beta goes on", w.Product.WouldServe(visit.Access, beta.ID), false)
	alice.Device("Phone").SignIn(alice.Code(leavingOwn))
}

// leavingPausedGuest has a guest leave whose place was paused a moment ago, as Acme took back the address it hung on.
// The app still has a token for Beta, which it would not get now.
func leavingPausedGuest(t *testing.T) {
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	beta := w.Company("Beta", w.Person("dana@beta.example"), "beta.example")
	alice := w.Person(leavingOwn, arrivalAlices)
	laptop := alice.SignUp()
	doorsJoins(beta.Admin(), laptop, arrivalAlices, guestPlace)
	visit := laptop.Enter(beta)
	kindsTakesBack(acme, arrivalAlices)
	Equal(t, "the place before they leave", beta.Admin().Place(alice).GetStatus(), identity.PlacePaused)

	left := Do(w, visit.RemoveTenantMember, leavingOf(beta, alice))
	Equal(t, "what goes with a place that is paused", left, &pb.RemoveTenantMemberResponse{})
	Equal(t, "whether Beta's list still has them", beta.Admin().Place(alice) != nil, false)
	laptop.CannotEnter(beta, refusal.TenantNotMember)
	leavingHeard(w, "member.removed", alice)
	laptop.Works()
}

// leavingByOwnAddress has a member leave who belonged by an address that is no domain's of the company.
func leavingByOwnAddress(t *testing.T) {
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	alice := w.Person(leavingOwn)
	laptop := alice.SignUp()
	doorsJoins(acme.Admin(), laptop, leavingOwn)
	Equal(t, "whose the address is while they are a member", laptop.Has(leavingOwn).GetTenantName(), "")

	left := Do(w, laptop.Enter(acme).RemoveTenantMember, leavingOf(acme, alice))
	Equal(t, "what goes with the place", left, &pb.RemoveTenantMemberResponse{})
	laptop.CannotEnter(acme, refusal.TenantNotMember)
	Equal(t, "whether the address is still theirs", kindsHolds(laptop, leavingOwn), true)
	Equal(t, "how many addresses were taken back", len(w.Events.Heard("address.taken_back")), 0)
	Equal(t, "how many letters tell Bob", len(doorsLetters(w, "bob@acme.example", "member_left")), 1)
	w.Pass(codeEvery)
	alice.Device("Phone").SignIn(alice.Code(leavingOwn))
}

// leavingByCompanysAddress has a member leave who belonged by the company's address. It goes with the place, as when an
// admin removes them, and their own list of addresses said before that it is the company's.
func leavingByCompanysAddress(t *testing.T) {
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	laptop := doorsColleague(acme, leavingOwn, arrivalAlices)
	alice, held := laptop.Person, laptop.Has(arrivalAlices)
	Equal(t, "whose the address is, by their own list", held.GetTenantId(), acme.ID)
	Equal(t, "the name that the list has beside it", held.GetTenantName(), acme.Name)

	left := Do(w, laptop.Enter(acme).RemoveTenantMember, leavingOf(acme, alice))
	Equal(t, "what goes with the place", left, &pb.RemoveTenantMemberResponse{AddressesTakenBack: 1})
	laptop.CannotEnter(acme, refusal.TenantNotMember)
	Equal(t, "whether Acme's address is still theirs", kindsHolds(laptop, arrivalAlices), false)
	Equal(t, "whether their own still is", kindsHolds(laptop, leavingOwn), true)
	laptop.Works()
	Equal(t, "how often it is heard that the address was taken back", kindsHeard(w, "address.taken_back", arrivalAlices), 1)
	Equal(t, "how many letters say so to their own address", guestMailed(w, leavingOwn, "address_taken_back"), 1)
	acme.Admin().Audited("address_taken_back", alice, nil)

	w.Pass(codeEvery)
	leavingNobodys(w, alice, arrivalAlices)
}

// leavingNobodys has somebody sign in by an address that a company took back from its last holder. They are somebody new
// and are in no company.
func leavingNobodys(w *World, last *Person, address string) {
	w.T.Helper()
	next := w.Person(address)
	Equal(w.T, "how many companies the next one to have "+address+" is in", len(next.SignUp().Opens()), 0)
	if next.ID == last.ID {
		w.T.Errorf("%s, which was taken back, still opens the account it was taken from", address)
	}
}

// leavingMadeAccount has the holder of an account that a company made try to leave: the account is the company's to end.
func leavingMadeAccount(t *testing.T) {
	w := New(t, attackedMayMakeAccounts()...)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	evan, desk := guestMade(acme, "evan")
	Refused(w, desk.Enter(acme).RemoveTenantMember, leavingOf(acme, evan.Person),
		connect.CodeFailedPrecondition, refusal.MemberMadeByTenant)
	desk.Enter(acme)
	Equal(t, "the place after they tried", acme.Admin().Place(evan.Person).GetStatus(), identity.PlaceActive)
	Equal(t, "how many letters tell Bob that somebody left", len(doorsLetters(w, "bob@acme.example", "member_left")), 0)
}

// leavingLastOwner has the only owner of Acme try to leave, hand it on, and leave.
func leavingLastOwner(t *testing.T) {
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@example.com"), "acme.example")
	bob, laptop := acme.Founder.Person, acme.Founder
	omar := doorsAdmin(acme, "omar@acme.example")
	Refused(w, laptop.Enter(acme).RemoveTenantMember, leavingOf(acme, bob),
		connect.CodeFailedPrecondition, refusal.MemberLastOwner)
	laptop.Enter(acme)

	Do(w, acme.Admin().TransferTenantOwnership, &pb.TransferTenantOwnershipRequest{TenantId: acme.ID, UserId: omar.Person.ID})
	left := Do(w, laptop.Enter(acme).RemoveTenantMember, leavingOf(acme, bob))
	Equal(t, "what goes with the place of an owner of before", left, &pb.RemoveTenantMemberResponse{})
	laptop.CannotEnter(acme, refusal.TenantNotMember)
	Equal(t, "who is left at Acme", doorsRoles(doorsAt(omar, acme)), map[string]string{omar.Person.ID: identity.RoleOwner})
	Equal(t, "how many letters tell the new owner", len(doorsLetters(w, "omar@acme.example", "member_left")), 1)
}

// leavingForAnother has a member and a guest name somebody else. Each is refused as for somebody nobody knows.
func leavingForAnother(t *testing.T) {
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	alice := doorsColleague(acme, leavingOwn, arrivalAlices)
	carol := kindsJoins(acme, w.Person("carol@example.com"), guestPlace)
	before := doorsRoles(acme.Admin())
	for d, other := range map[*Device]*Person{alice: carol.Person, carol: alice.Person} {
		visit := d.Enter(acme)
		refused := Refused(w, visit.RemoveTenantMember, leavingOf(acme, other), connect.CodePermissionDenied, refusal.CallerTenantRole)
		nobody := Refused(w, visit.RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: acme.ID, UserId: randomHex(16)},
			connect.CodePermissionDenied, refusal.CallerTenantRole)
		if !refused.Alike(nobody) {
			t.Errorf("naming a colleague is refused with %+v, and naming nobody with %+v", refused, nobody)
		}
	}
	Equal(t, "Acme's people after both tried", doorsRoles(acme.Admin()), before)
}
