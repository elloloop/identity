//go:build e2e

package ways

import (
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/jwt"
)

const (
	// nonHumanNo is the one sentence that every refused key gets.
	nonHumanNo = "non-human identity assertion refused"
	// nonHumanOffice is an address in the network that a rule keeps non-human identities to. No device of a World has one
	// in it.
	nonHumanOffice = "203.0.113.7"
)

// TestTheNonHumansOfALeaverStop stops what somebody's non-human identities do in a company the moment they are out
// of it.
func TestTheNonHumansOfALeaverStop(t *testing.T) {
	t.Parallel()
	kindsShow(t,
		kindsPart{"their owner is removed and comes back", nonHumansOfARemovedOwner},
		kindsPart{"their owner is switched off and on", nonHumansOfAnOwnerSwitchedOff},
		kindsPart{"one is handed over, and a company stops them all", nonHumansHandedOverAndStopped},
		kindsPart{"their owner's account is deleted", nonHumansOfADeletedOwner},
	)
}

// nonHumansOfARemovedOwner removes Alice from Acme, and invites them again.
func nonHumansOfARemovedOwner(t *testing.T) {
	s := nonHumanScene(t)
	w, acme, alice, both := s.w, s.acme, s.laptop, []*NonHuman{s.deploys, s.reports}
	atAcme := []*nonHumanVisit{nonHumanEnters(s.deploys, acme), nonHumanEnters(s.reports, acme)}
	atBeta := nonHumanEnters(s.deploys, s.beta)
	alices := alice.Enter(acme)

	appRemoves(acme, alice.Person)
	for i, n := range both {
		Equal(t, "the place of "+n.Name+" once its owner is out", acme.Admin().placeOf(n.ID).GetStatus(), identity.PlaceSuspended)
		nonHumanHeard(acme, "member.suspended", n)
		atAcme[i].stopped(refusal.SessionEnded)
		nonHumanRefused(n, acme, refusal.TenantNotMember)
	}
	atBeta.goesOn()
	w.Pass(leavingToken)
	Equal(t, "whether a token of Alice's still opens Acme", w.Product.WouldServe(alices.Access, acme.ID), false)
	for _, visit := range atAcme {
		Equal(t, "whether a token of "+visit.n.Name+" still opens Acme", w.Product.WouldServe(visit.access, acme.ID), false)
	}

	alice.Renew()
	Equal(t, "what is still Alice's own", nonHumanListed(w, alice, nil), nonHumanIDs(both...))
	s.deploys.SignInTo(s.beta)
	s.reports.SignInTo(nil)

	Refused(w, alice.AddNonHumanIdentityTenantMember, nonHumanInto(acme, s.reports),
		connect.CodePermissionDenied, refusal.CallerOtherTenant)
	for _, n := range both {
		Refused(w, acme.Admin().RestoreTenantMember, &pb.RestoreTenantMemberRequest{TenantId: acme.ID, UserId: n.ID},
			connect.CodeFailedPrecondition, refusal.MemberOwnerOut)
	}

	doorsJoins(acme.Admin(), alice, leavingOwn)
	for _, n := range both {
		nonHumanRefused(n, acme, refusal.TenantNotMember)
		Do(w, acme.Admin().RestoreTenantMember, &pb.RestoreTenantMemberRequest{TenantId: acme.ID, UserId: n.ID})
		n.SignInTo(acme)
		Equal(t, "how many keys "+n.Name+" needed for that", len(n.keys), 1)
		nonHumanHeard(acme, "member.restored", n)
	}
}

// nonHumansOfAnOwnerSwitchedOff suspends Alice's place at Acme for a while. The places of their non-human identities
// stay as they are, and open nothing until Alice's does.
func nonHumansOfAnOwnerSwitchedOff(t *testing.T) {
	s := nonHumanScene(t)
	w, acme, alice, both := s.w, s.acme, s.laptop.Person, []*NonHuman{s.deploys, s.reports}
	atAcme, atBeta := nonHumanEnters(s.deploys, acme), nonHumanEnters(s.deploys, s.beta)

	Do(w, acme.Admin().SuspendTenantMember, &pb.SuspendTenantMemberRequest{TenantId: acme.ID, UserId: alice.ID})
	atAcme.stopped(refusal.SessionEnded)
	atBeta.goesOn()
	for _, n := range both {
		nonHumanRefused(n, acme, refusal.NonHumanOwnerOut)
		Equal(t, "the place of "+n.Name+" while its owner is switched off",
			acme.Admin().placeOf(n.ID).GetStatus(), identity.PlaceActive)
	}

	Do(w, acme.Admin().RestoreTenantMember, &pb.RestoreTenantMemberRequest{TenantId: acme.ID, UserId: alice.ID})
	for _, n := range both {
		n.SignInTo(acme)
	}
}

// nonHumansHandedOverAndStopped gives Reports to Carol, and then stops every non-human identity at Acme.
func nonHumansHandedOverAndStopped(t *testing.T) {
	s := nonHumanScene(t)
	w, acme := s.w, s.acme
	carols := doorsColleague(acme, "carol@example.com", "carol@acme.example")
	appPasskey(carols)

	s.laptop.Recently()
	Do(w, s.laptop.TransferNonHumanIdentity, &pb.TransferNonHumanIdentityRequest{
		NonHumanIdentityId: s.reports.ID, NewOwnerUserId: carols.Person.ID,
	})
	s.reports.SignInTo(acme) // It is Alice's until Carol says yes.
	Do(w, carols.AcceptNonHumanIdentityTransfer, &pb.AcceptNonHumanIdentityTransferRequest{NonHumanIdentityId: s.reports.ID})
	nonHumanRefused(s.reports, acme, refusal.KeyStopped)
	Equal(t, "what Alice still has", nonHumanListed(w, s.laptop, nil), nonHumanIDs(s.deploys))
	Equal(t, "what Carol has", nonHumanListed(w, carols, nil), nonHumanIDs(s.reports))
	for _, key := range nonHumanKeys(carols, s.reports) {
		Equal(t, "why a key of the owner before stopped", key.GetRevocationReason(),
			pb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_OWNER_CHANGED)
	}
	Equal(t, "whose keys Carol hears were revoked",
		leavingHeard(w, "non_human.key_revoked", carols.Person).NonHumanID, s.reports.ID)

	w.Pass(20 * time.Minute)
	carols.Renew()
	_, asks := s.reports.newKey()
	Refused(w, carols.AddNonHumanIdentityKey, asks, connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
	s.reports.AddKey(nonHumanFresh(carols))

	atAcme := []*nonHumanVisit{nonHumanEnters(s.deploys, acme), nonHumanEnters(s.reports, acme)}
	stopped := Do(w, acme.Admin().SuspendNonHumanIdentities, &pb.SuspendNonHumanIdentitiesRequest{
		Scope: &pb.SuspendNonHumanIdentitiesRequest_TenantId{TenantId: acme.ID}, Reason: "A key was found in the open.",
	}).GetNonHumanIdentityIds()
	Equal(t, "which of them Acme stopped", slices.Sorted(slices.Values(stopped)), nonHumanIDs(s.deploys, s.reports))
	for _, visit := range atAcme {
		visit.stopped(refusal.SessionEnded)
		nonHumanRefused(visit.n, acme, refusal.TenantNotMember)
		nonHumanHeard(acme, "member.suspended", visit.n)
	}
	s.deploys.SignInTo(s.beta)
	s.reports.SignInTo(nil)
}

// nonHumansOfADeletedOwner deletes Alice's account. It waits thirty days first, in which Alice may take that back, and
// nothing that works for them stops before it is gone.
func nonHumansOfADeletedOwner(t *testing.T) {
	s := nonHumanScene(t)
	w, acme, both := s.w, s.acme, []*NonHuman{s.deploys, s.reports}
	s.laptop.Recently()
	Do(w, s.laptop.DeleteMyAccount, &pb.DeleteMyAccountRequest{})
	w.Pass(29 * Day)
	for _, n := range both {
		n.SignInTo(acme)
	}
	s.deploys.SignInTo(s.beta)

	w.Pass(2 * Day)
	nonHumanHeard(s.beta, "member.suspended", s.deploys)
	acme.FounderBack()
	for _, n := range both {
		nonHumanHeard(acme, "member.suspended", n)
		Equal(t, "the place of "+n.Name+" without an owner", acme.Admin().placeOf(n.ID).GetStatus(), identity.PlaceSuspended)
		Refused(w, acme.Admin().RestoreTenantMember, &pb.RestoreTenantMemberRequest{TenantId: acme.ID, UserId: n.ID},
			connect.CodeFailedPrecondition, refusal.MemberOwnerOut)
	}

	// An identity that nobody took over within a week is switched off altogether.
	w.Pass(8 * Day)
	for _, n := range both {
		nonHumanRefused(n, nil, refusal.IdentityInactive)
		nonHumanRefused(n, acme, refusal.IdentityInactive)
	}
}

// TestANonHumanMeetsTheCompanysRule sets what a company asks of non-human identities, whoever owns them.
func TestANonHumanMeetsTheCompanysRule(t *testing.T) {
	t.Parallel()
	kindsShow(t,
		kindsPart{"who brings one in, and from which network it works", nonHumanUnderAStricterRule},
		kindsPart{"how old its key may be", nonHumanWithAnOldKey},
		kindsPart{"how long ago its owner was there", nonHumanOfAnOwnerWhoIsAway},
		kindsPart{"a person's token is not one of a non-human identity", nonHumanIsNoHuman},
	)
}

// nonHumanUnderAStricterRule has Acme's rule, which let members bring theirs in, let only admins do so, and only from
// one network, while Alice's work there. Then it takes that back.
func nonHumanUnderAStricterRule(t *testing.T) {
	s := nonHumanScene(t)
	w, acme, alice := s.w, s.acme, s.laptop
	strict := func(r *pb.TenantRule) {
		r.NonHuman = &pb.NonHumanRule{
			MayAdd:           pb.NonHumanAdd_NON_HUMAN_ADD_OWNERS_AND_ADMINS,
			MaxKeyAgeSeconds: int64((90 * Day).Seconds()),
			Networks:         []string{"203.0.113.0/24"},
		}
	}
	s.reports.Network = nonHumanOffice
	outside, inside := nonHumanEnters(s.deploys, acme), nonHumanEnters(s.reports, acme)

	// A try says that it shuts out the one that works from elsewhere, and nobody of the people.
	Equal(t, "whom the stricter rule would shut out", doorsCounts(acme.Admin().TryRule(strict)),
		&pb.SetTenantRuleResponse{NonHumanWithoutAWay: 1})
	outside.goesOn()
	acme.Admin().SetRule(strict)
	outside.stopped(refusal.NonHumanNetwork)
	outside.stopped(refusal.SessionEnded)
	inside.goesOn()

	imports := nonHumanFresh(alice).AddNonHuman("Imports")
	Refused(w, alice.Enter(acme).AddNonHumanIdentityTenantMember, nonHumanInto(acme, imports),
		connect.CodePermissionDenied, refusal.CallerTenantRole)
	Refused(w, acme.Admin().AddNonHumanIdentityTenantMember, nonHumanInto(acme, imports),
		connect.CodePermissionDenied, refusal.NamedIdentityUnknown)
	mirror := nonHumanFresh(acme.Founder).AddNonHuman("Mirror")
	Do(w, acme.Admin().AddNonHumanIdentityTenantMember, nonHumanInto(acme, mirror))
	mirror.Network = nonHumanOffice
	mirror.SignInTo(acme)

	never, _ := s.deploys.newKey()
	forged := nonHumanWith(s.deploys, &nonHumanKey{ID: s.deploys.keys[0].ID, key: never})
	nonHumanRefused(forged, acme, refusal.AssertionInvalid)
	w.Pass(time.Second)
	nonHumanRefused(s.deploys, acme, refusal.NonHumanNetwork)
	said := acme.Admin().Audited("non_human_identity_sign_in_refused", &Person{ID: s.deploys.ID}, nil)
	Equal(t, "whether Acme's list says that it was let in", said.GetSuccess(), false)
	Equal(t, "why it was not, in Acme's list", said.GetReason(), string(refusal.NonHumanNetwork))
	s.deploys.SignInTo(s.beta)
	s.deploys.Network = nonHumanOffice
	s.deploys.SignInTo(acme)

	s.deploys.Network = w.newNetwork()
	nonHumanRefused(s.deploys, acme, refusal.NonHumanNetwork)
	acme.Admin().SetRule(func(r *pb.TenantRule) { r.NonHuman = &pb.NonHumanRule{} })
	s.deploys.SignInTo(acme)
	Equal(t, "how many keys it needed for that", len(s.deploys.keys), 1)
	alice.Enter(acme)
}

// nonHumanWithAnOldKey lets a key get older than Acme takes. Beta takes one of any age.
func nonHumanWithAnOldKey(t *testing.T) {
	s := nonHumanScene(t)
	w, acme := s.w, s.acme
	w.Pass(84 * Day)
	first := nonHumanKeys(nonHumanBack(s.laptop), s.deploys)
	rotated := nonHumanRotates(s.deploys)
	for _, key := range first {
		Equal(t, "since when a rotated key counts", rotated.GetFirstAddedAt().AsTime(), key.GetFirstAddedAt().AsTime())
	}
	s.deploys.SignInTo(acme)

	w.Pass(7 * Day)
	nonHumanRefused(s.deploys, acme, refusal.NonHumanKeyOld)
	s.deploys.SignInTo(s.beta)
	old := nonHumanWith(s.deploys, s.deploys.keys[len(s.deploys.keys)-1])

	s.deploys.AddKey(nonHumanBack(s.laptop))
	s.deploys.SignInTo(acme)
	nonHumanRefused(old, acme, refusal.NonHumanKeyOld)

	acme.FounderBack()
	admin := nonHumanAt(acme.Founder, acme)
	billing := admin.AddNonHuman("Billing")
	_, asks := billing.newKey()
	asks.ExpiresAt = timestamppb.New(w.Clock.Now().Add(180 * Day))
	refused := Refused(w, admin.AddNonHumanIdentityKey, asks, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
	if !strings.Contains(refused.Says, "90 days") {
		t.Errorf("a key for 180 days was refused without a word of how long one may last: %q", refused.Says)
	}

	acme.Admin().SetRule(func(r *pb.TenantRule) { r.NonHuman = &pb.NonHumanRule{} })
	old.SignInTo(acme)
}

// nonHumanOfAnOwnerWhoIsAway wants the owner of a non-human identity to have been at Acme within thirty days.
func nonHumanOfAnOwnerWhoIsAway(t *testing.T) {
	s := nonHumanScene(t)
	w, acme := s.w, s.acme
	acme.Admin().SetRule(func(r *pb.TenantRule) {
		r.NonHuman = &pb.NonHumanRule{OwnerWithinSeconds: int64((30 * Day).Seconds())}
	})
	s.laptop.Enter(acme)
	w.Pass(29 * Day)
	s.deploys.SignInTo(acme)
	w.Pass(2 * Day)
	nonHumanRefused(s.deploys, acme, refusal.NonHumanOwnerAway)
	s.deploys.SignInTo(s.beta)

	later := nonHumanBack(s.laptop)
	nonHumanRefused(s.deploys, acme, refusal.NonHumanOwnerAway)
	later.Enter(acme)
	s.deploys.SignInTo(acme)
}

// nonHumanIsNoHuman sends the token of a non-human identity where a person is asked for, and a person's where a
// non-human identity shows what it signed.
func nonHumanIsNoHuman(t *testing.T) {
	s := nonHumanScene(t)
	w := s.w
	s.deploys.SignInTo(nil)
	Refused(w, s.deploys.CreateTenant, &pb.CreateTenantRequest{
		Name: "Delta", IdentifierId: s.laptop.Has(leavingOwn).GetId(), ClientRequestId: randomHex(16),
	}, connect.CodePermissionDenied, refusal.CallerIsNonHuman)
	Refused(w, w.Product.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: s.deploys.Access},
		connect.CodeUnauthenticated, refusal.RefreshTokenInvalid)
	nonHumanTold(s.deploys, s.deploys.shows(s.laptop.Access), refusal.Malformed)
	nonHumanTold(s.deploys, s.deploys.shows(s.laptop.Enter(s.acme).Access), refusal.Malformed)
}

// TestACompanysOwnNonHumanOutlivesItsMaker makes a non-human identity that is a company's own, managed from inside
// it. It stays when its maker leaves, and the maker's keys do not.
func TestACompanysOwnNonHumanOutlivesItsMaker(t *testing.T) {
	t.Parallel()
	kindsShow(t,
		kindsPart{"who makes it, sees it and may do what with it", nonHumanOfACompany},
		kindsPart{"whoever added its key loses the duty, or is switched off", nonHumanWhoseAdderIsOut},
		kindsPart{"whoever added its key leaves", nonHumanWhoseAdderLeft},
	)
}

// nonHumanOfACompany shows Billing to those who may see it, and tries to take it out of Acme.
func nonHumanOfACompany(t *testing.T) {
	s := nonHumanBilling(t)
	w, acme, billing := s.w, s.acme, s.billing
	pats := doorsAdmin(acme, "pat@acme.example", identity.DutyPeople)
	mine := nonHumanIDs(billing)
	Equal(t, "what Omar sees of Acme's own", nonHumanListed(w, doorsAt(s.omars, acme), acme), mine)
	Refused(w, doorsAt(pats, acme).ListNonHumanIdentities, &pb.ListNonHumanIdentitiesRequest{TenantId: acme.ID},
		connect.CodePermissionDenied, refusal.CallerTenantDuty)

	billing.SignInTo(acme) // This reads the token: it is no person's, for Acme, and has no address.
	nonHumanRefused(billing, s.beta, refusal.TenantNotMember)
	nonHumanRefused(billing, nil, refusal.NonHumanCompanyMissing)
	Refused(w, s.beta.Admin().AddNonHumanIdentityTenantMember, nonHumanInto(s.beta, billing),
		connect.CodePermissionDenied, refusal.NamedIdentityUnknown)

	bobs := nonHumanAt(s.bobs, acme)
	toBob := &pb.TransferNonHumanIdentityRequest{NonHumanIdentityId: billing.ID, NewOwnerUserId: s.bobs.Person.ID}
	Refused(w, bobs.TransferNonHumanIdentity, toBob, connect.CodeFailedPrecondition, refusal.NonHumanCompanysOwn)
	Equal(t, "how many Bob has in their own space", len(nonHumanListed(w, s.bobs, nil)), 0)
	Refused(w, billing.CreateNonHumanIdentity, nonHumanMade(acme, "Ledger"),
		connect.CodePermissionDenied, refusal.CallerIsNonHuman)
	w.Pass(20 * time.Minute)
	Refused(w, s.bobs.Enter(acme).CreateNonHumanIdentity, nonHumanMade(acme, "Ledger"),
		connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
	Equal(t, "what Acme has after those two", nonHumanListed(w, doorsAt(s.omars, acme), acme), mine)

	nonHumanSeenByStaff(billing, toBob)
}

// nonHumanSeenByStaff has the product's staff look at a company's own identity, stop it and start it again, and do
// nothing else with it.
func nonHumanSeenByStaff(n *NonHuman, toSomebody *pb.TransferNonHumanIdentityRequest) {
	w, product := n.w, n.product
	w.T.Helper()
	owner := product.signedInOwner()
	seen := Do(w, owner.ListProjectNonHumanIdentities, &pb.ListProjectNonHumanIdentitiesRequest{ProjectId: product.ID})
	Equal(w.T, "what the product's staff see", nonHumanIDsOf(seen.GetNonHumanIdentities()), nonHumanIDs(n))

	Do(w, owner.DeactivateProjectNonHumanIdentity, &pb.DeactivateProjectNonHumanIdentityRequest{
		ProjectId: product.ID,
		Request:   &pb.DeactivateNonHumanIdentityRequest{NonHumanIdentityId: n.ID, Reason: "A key was found in the open."},
	})
	nonHumanRefused(n, n.Company, refusal.IdentityInactive)
	Do(w, owner.ReactivateProjectNonHumanIdentity, &pb.ReactivateProjectNonHumanIdentityRequest{
		ProjectId: product.ID, Request: &pb.ReactivateNonHumanIdentityRequest{NonHumanIdentityId: n.ID},
	})
	n.SignInTo(n.Company)

	_, asks := n.newKey()
	Refused(w, owner.AddProjectNonHumanIdentityKey,
		&pb.AddProjectNonHumanIdentityKeyRequest{ProjectId: product.ID, Request: asks},
		connect.CodeFailedPrecondition, refusal.NonHumanCompanysOwn)
	Refused(w, owner.TransferProjectNonHumanIdentity,
		&pb.TransferProjectNonHumanIdentityRequest{ProjectId: product.ID, Request: toSomebody},
		connect.CodeFailedPrecondition, refusal.NonHumanCompanysOwn)
}

// nonHumanWhoseAdderIsOut takes from Bob the duty their key hangs on, and then Bob's place for a while. Each time the
// key opens nothing until Bob has it back, and Acme's admins are told.
func nonHumanWhoseAdderIsOut(t *testing.T) {
	s := nonHumanBilling(t)
	w, acme, bob := s.w, s.acme, s.bobs.Person
	stops := []struct {
		what       string
		stop, undo func()
	}{
		{
			"Bob loses the duty",
			func() { doorsGivesRole(acme.Admin(), bob, identity.RoleAdmin, identity.DutyPeople) },
			func() { doorsGivesRole(acme.Admin(), bob, identity.RoleAdmin, identity.DutyNonHuman) },
		},
		{
			"Bob is switched off",
			func() {
				Do(w, acme.Admin().SuspendTenantMember, &pb.SuspendTenantMemberRequest{TenantId: acme.ID, UserId: bob.ID})
			},
			func() {
				Do(w, acme.Admin().RestoreTenantMember, &pb.RestoreTenantMemberRequest{TenantId: acme.ID, UserId: bob.ID})
			},
		},
	}
	for i, one := range stops {
		visit := nonHumanEnters(s.billing, acme)
		mailed := guestMailed(w, nonHumanFounder, "non_human_key_changed")
		one.stop()
		visit.stopped(refusal.SessionEnded)
		nonHumanRefused(s.billing, acme, refusal.NonHumanAdderOut)
		Equal(t, "how many letters tell an admin when "+one.what,
			guestMailed(w, nonHumanFounder, "non_human_key_changed")-mailed, 1)

		heard := guestHeard(w, "non_human.key_stopped", bob)
		Equal(t, "how often the product heard by then of a key that stopped", len(heard), i+1)
		for _, event := range heard {
			said := identity.Event{TenantID: event.TenantID, NonHumanID: event.NonHumanID, Count: event.Count}
			Equal(t, "which key stopped", said, identity.Event{TenantID: acme.ID, NonHumanID: s.billing.ID, Count: 1})
		}
		one.undo()
		s.billing.SignInTo(acme)
	}
	Equal(t, "how many keys it needed for that", len(s.billing.keys), 1)
}

// nonHumanWhoseAdderLeft has Bob leave Acme, with a key that Billing made itself in the place of Bob's.
func nonHumanWhoseAdderLeft(t *testing.T) {
	s := nonHumanBilling(t)
	w, acme, billing, bob := s.w, s.acme, s.billing, s.bobs.Person
	pats := doorsAdmin(acme, "pat@acme.example", identity.DutyNonHuman)
	rotated := nonHumanRotates(billing)
	Equal(t, "who added the key it made itself", rotated.GetFirstAddedBy(), bob.ID)
	billing.SignInTo(acme)
	Do(w, doorsAt(pats, acme).RemoveTenantMember, leavingOf(acme, pats.Person))
	billing.SignInTo(acme) // Pat had the duty and added no key.

	bobsKeys := slices.Clone(billing.keys)
	stay := func(when string) {
		t.Helper()
		for i, key := range bobsKeys {
			refused := nonHumanWith(billing, key).TryTo(acme)
			if refused == nil || refused.Reason != refusal.KeyStopped {
				t.Errorf("key %d of Bob's must stay revoked %s, and was answered with %v", i+1, when, refused)
			}
		}
	}
	Do(w, doorsAt(s.bobs, acme).RemoveTenantMember, leavingOf(acme, bob))
	stay("once Bob left")

	omars := nonHumanAt(s.omars, acme)
	Equal(t, "what Acme still has", nonHumanListed(w, omars, acme), nonHumanIDs(billing))
	keys := nonHumanKeys(omars, billing)
	Equal(t, "how many keys hung on Bob", len(keys), 2)
	for _, key := range keys {
		Equal(t, "why a key of Bob's stopped", key.GetRevocationReason(),
			pb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_ADDER_LEFT)
	}
	Equal(t, "who added the new key", billing.AddKey(omars).GetFirstAddedBy(), s.omars.Person.ID)
	billing.SignInTo(acme)

	doorsJoins(acme.Admin(), s.bobs, "bob@example.com")
	doorsGivesRole(acme.Admin(), bob, identity.RoleAdmin, identity.DutyNonHuman)
	stay("now that Bob is back")
	billing.SignInTo(acme)
}

// nonHumansOfAlice are two non-human identities of Alice's, who works at Acme and at Beta. Deploys works at both, and
// Reports at Acme alone.
type nonHumansOfAlice struct {
	w                *World
	acme, beta       *Company
	laptop           *Device
	deploys, reports *NonHuman
}

// nonHumanScene has two companies that let their members bring in non-human identities of their own, and Alice who did.
// Acme takes no key that is older than ninety days.
func nonHumanScene(t *testing.T) *nonHumansOfAlice {
	t.Helper()
	w := New(t)
	s := &nonHumansOfAlice{
		w:    w,
		acme: w.Company("Acme", w.Person("bob@acme.example"), "acme.example"),
		beta: w.Company("Beta", w.Person("dana@beta.example"), "beta.example"),
	}
	s.acme.Admin().SetRule(productsMembersMayAdd)
	s.beta.Admin().SetRule(func(r *pb.TenantRule) {
		r.NonHuman = &pb.NonHumanRule{MayAdd: pb.NonHumanAdd_NON_HUMAN_ADD_MEMBERS}
	})

	s.laptop = doorsColleague(s.acme, leavingOwn, arrivalAlices)
	appPasskey(s.laptop)
	doorsJoins(s.beta.Admin(), s.laptop, leavingOwn)
	visit := nonHumanAt(s.laptop, s.acme)
	s.deploys, s.reports = visit.AddNonHuman("Deploys"), visit.AddNonHuman("Reports")
	Do(w, s.laptop.Enter(s.beta).AddNonHumanIdentityTenantMember, nonHumanInto(s.beta, s.deploys))
	return s
}

// nonHumanFounder is the owner of Acme where Billing works, who makes none of its keys.
const nonHumanFounder = "fay@acme.example"

// nonHumanAtWork is Billing, which is Acme's own. Bob made it and added its key, and Omar has the same duty.
type nonHumanAtWork struct {
	w           *World
	acme, beta  *Company
	bobs, omars *Device
	billing     *NonHuman
}

// nonHumanBilling has Acme with the three of them, and Beta where none of them is.
func nonHumanBilling(t *testing.T) *nonHumanAtWork {
	t.Helper()
	w := New(t)
	s := &nonHumanAtWork{
		w:    w,
		acme: w.Company("Acme", w.Person(nonHumanFounder), "acme.example"),
		beta: w.Company("Beta", w.Person("dana@beta.example"), "beta.example"),
	}
	s.bobs = doorsColleague(s.acme, "bob@example.com", "bob@acme.example")
	appPasskey(s.bobs)
	doorsGivesRole(s.acme.Admin(), s.bobs.Person, identity.RoleAdmin, identity.DutyNonHuman)
	s.omars = doorsAdmin(s.acme, "omar@acme.example", identity.DutyNonHuman)
	s.billing = nonHumanAt(s.bobs, s.acme).AddNonHuman("Billing")
	return s
}

// nonHumanFresh is a device with a passkey shown this moment. A key is added only by somebody who just proved who
// they are.
func nonHumanFresh(d *Device) *Device {
	d.w.T.Helper()
	d.Renew()
	d.Prove(d.firstStep())
	return d
}

// nonHumanAt is nonHumanFresh at a company's door.
func nonHumanAt(d *Device, c *Company) *Visit {
	d.w.T.Helper()
	return nonHumanFresh(d).Enter(c)
}

// nonHumanBack signs somebody in on another device, for when the session of the one they had is over.
func nonHumanBack(before *Device) *Device {
	before.w.T.Helper()
	d := before.Person.Device("Tablet " + randomHex(2))
	d.SignIn(before.Person.signsInWith()...)
	return d
}

// nonHumanInto asks a company to take a non-human identity in.
func nonHumanInto(c *Company, n *NonHuman) *pb.AddNonHumanIdentityTenantMemberRequest {
	return &pb.AddNonHumanIdentityTenantMemberRequest{TenantId: c.ID, NonHumanIdentityId: n.ID}
}

// nonHumanMade asks for a new one that is a company's own.
func nonHumanMade(c *Company, name string) *pb.CreateNonHumanIdentityRequest {
	return &pb.CreateNonHumanIdentityRequest{Name: name, TenantId: c.ID, ClientRequestId: randomHex(16)}
}

// nonHumanIDs are the ids of non-human identities, in order.
func nonHumanIDs(all ...*NonHuman) []string {
	ids := make([]string, 0, len(all))
	for _, n := range all {
		ids = append(ids, n.ID)
	}
	slices.Sort(ids)
	return ids
}

// nonHumanIDsOf is nonHumanIDs for what a list has.
func nonHumanIDsOf(listed []*pb.User) []string {
	ids := make([]string, 0, len(listed))
	for _, one := range listed {
		ids = append(ids, one.GetId())
	}
	slices.Sort(ids)
	return ids
}

// nonHumanListed are the ids of a company's own identities, or of the caller's where c is nil.
func nonHumanListed(w *World, by Client, c *Company) []string {
	w.T.Helper()
	listed := Do(w, by.ListNonHumanIdentities, &pb.ListNonHumanIdentitiesRequest{TenantId: idOf(c)})
	return nonHumanIDsOf(listed.GetNonHumanIdentities())
}

// nonHumanKeys are all keys an identity ever had, the newest first.
func nonHumanKeys(by Client, n *NonHuman) []*pb.NonHumanIdentityKey {
	n.w.T.Helper()
	return Do(n.w, by.ListNonHumanIdentityKeys, &pb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: n.ID}).GetKeys()
}

// nonHumanWith is the same identity with one key alone, so it signs with that one and not with its newest.
func nonHumanWith(n *NonHuman, key *nonHumanKey) *NonHuman {
	one := *n
	one.keys = []*nonHumanKey{key}
	return &one
}

// nonHumanHeard checks that the product's listeners heard one event of a kind about an identity at a company.
func nonHumanHeard(c *Company, kind string, n *NonHuman) {
	c.w.T.Helper()
	elsewhere := func(e identity.Event) bool { return e.TenantID != c.ID }
	heard := slices.DeleteFunc(guestHeard(c.w, kind, &Person{ID: n.ID}), elsewhere)
	Equal(c.w.T, "how often the product heard "+kind+" about "+n.Name+" at "+c.Name, len(heard), 1)
}

// nonHumanRefused checks that the newest key of an identity opens nothing at a company, or in its own space where c is
// nil, and why.
func nonHumanRefused(n *NonHuman, c *Company, reason refusal.Reason) {
	n.w.T.Helper()
	nonHumanTold(n, n.TryTo(c), reason)
}

// nonHumanTold checks a refusal of what an identity signed. The reason is only in the service's own log: the caller is
// told the same for every one.
func nonHumanTold(n *NonHuman, refused *Refusal, reason refusal.Reason) {
	n.w.T.Helper()
	if refused == nil {
		n.w.T.Errorf("%s was let in, and must be refused: %s", n.Name, reason)
		return
	}
	Equal(n.w.T, "why "+n.Name+" is refused", refused.Reason, reason)
	if refused.Code != connect.CodeUnauthenticated || refused.Says != nonHumanNo || refused.Detail != nil {
		n.w.T.Errorf("%s was refused for %s, and is told more than any refused key: %v, %q, %v",
			n.Name, reason, refused.Code, refused.Says, refused.Detail)
	}
}

// nonHumanDoor calls from the network an identity stands in, with no token of before.
func nonHumanDoor(n *NonHuman) Client {
	return n.w.client(n.product.Host, oneHeader("X-Forwarded-For", n.Network))
}

// nonHumanRotates has an identity put a key it made itself in the place of its newest. It signs with the new one from
// now on.
func nonHumanRotates(n *NonHuman) *pb.NonHumanIdentityKey {
	n.w.T.Helper()
	key, asks := n.newKey()
	signed := raceAsserts(n, func(a *jwt.NonHumanIdentityAssertion) {
		a.Type = jwt.NonHumanIdentityRotationType
		a.NewKey = &jwt.NonHumanIdentityNewKey{
			Name: asks.GetName(), Algorithm: jwt.NonHumanIdentityAlgES256, PublicKey: asks.GetPublicKey(),
		}
	})
	rotated := Do(n.w, nonHumanDoor(n).RotateNonHumanIdentityKey, &pb.RotateNonHumanIdentityKeyRequest{Assertion: signed})
	return n.keeps(key, rotated.GetKey())
}

// nonHumanVisit is an identity's session at a company, with the newest token of it.
type nonHumanVisit struct {
	n          *NonHuman
	id, access string
}

// nonHumanEnters starts such a session.
func nonHumanEnters(n *NonHuman, c *Company) *nonHumanVisit {
	n.w.T.Helper()
	in := Do(n.w, nonHumanDoor(n).SignInNonHumanIdentity, &pb.SignInNonHumanIdentityRequest{Assertion: n.asserts(c)})
	v := &nonHumanVisit{n: n, id: in.GetToken().GetSessionId()}
	v.holds(in.GetToken())
	return v
}

// holds takes the token that the service gave.
func (v *nonHumanVisit) holds(token *pb.NonHumanIdentitySessionToken) {
	v.access = token.GetAccessToken()
	v.n.w.secret("the token of a non-human identity", v.access)
}

// renews asks for the session's next token, as a program does before the one it has runs out.
func (v *nonHumanVisit) renews() *Refusal {
	v.n.w.T.Helper()
	signed := raceAsserts(v.n, func(a *jwt.NonHumanIdentityAssertion) { a.SessionID = v.id })
	renewed, refused := Try(v.n.w, nonHumanDoor(v.n).RenewNonHumanIdentitySession,
		&pb.RenewNonHumanIdentitySessionRequest{Assertion: signed})
	if refused == nil {
		v.holds(renewed.GetToken())
	}
	return refused
}

// goesOn checks that the session is renewed.
func (v *nonHumanVisit) goesOn() {
	v.n.w.T.Helper()
	if refused := v.renews(); refused != nil {
		v.n.w.T.Errorf("the session of %s must go on, and was refused: %v (%s)", v.n.Name, refused.Code, refused.Reason)
	}
}

// stopped checks that the session is not renewed, and why.
func (v *nonHumanVisit) stopped(reason refusal.Reason) {
	v.n.w.T.Helper()
	nonHumanTold(v.n, v.renews(), reason)
}
