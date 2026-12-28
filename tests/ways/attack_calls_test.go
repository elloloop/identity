//go:build e2e

package ways

import (
	"testing"
	"time"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// TestATokenOfOneCompanyIsUsedForAnother sends every call that names a company with a good token of another company.
func TestATokenOfOneCompanyIsUsedForAnother(t *testing.T) {
	t.Parallel()
	w := New(t)
	s := &attackCrossing{
		w:       w,
		acme:    w.Company("Acme", w.Person("mallory@acme.example"), "acme.example", "acme-post.example"),
		beta:    w.Company("Beta", w.Person("dana@beta.example"), "beta.example", "beta-post.example"),
		calls:   attackCalls(t, identity.AskTenant),
		nobodys: attackNobodys(),
	}
	s.own, s.theirs = attackNamesOf(s.acme), attackNamesOf(s.beta)
	w.Pass(time.Minute)

	s.namesIt("a call about Beta with a token of Acme's", nil)
	s.says()
	s.reachesIn()
	s.writesInto()
	s.namesTwo()
	s.isRefusedAll("a call that names no company", s.mallory(), s.own.with(attackNames{"tenant_id": ""}),
		connect.CodePermissionDenied, refusal.CallerOtherTenant)

	lines := attackLines(w, s.beta.ID, "call_refused")
	for _, call := range s.calls {
		Equal(t, "the lines Beta's list has of "+call+", which was tried on it twice", lines[call], 2)
	}
	s.isTold()

	before := s.mallory()
	Do(w, w.Staffed().AdminSuspendTenant, &pb.AdminSuspendTenantRequest{
		ProjectId: w.Product.ID, TenantId: s.acme.ID, Reason: "An invoice is open",
	})
	s.isRefusedAll("a call with a token from before its company was suspended", before, s.own,
		connect.CodeUnauthenticated, refusal.TokenTenantRejected)
}

// TestAnAdminActsOnSomebodyAbove has an admin with one duty reach for the owner's place in every way there is.
func TestAnAdminActsOnSomebodyAbove(t *testing.T) {
	t.Parallel()
	s := newAttackClimb(New(t, attackedMayMakeAccounts()...))
	s.climbs("an admin who made each call about the owner", s.callsEach)
	s.climbs("an admin who gave more than she has", s.givesMore)
	s.secondAccount()
	s.eachOther()
	s.byTheDirectory()
	s.lastOwner()
	s.lowered()
}

// TestAStrangerActsOnAChild has an adult who is no guardian call everything that names a child.
func TestAStrangerActsOnAChild(t *testing.T) {
	t.Parallel()
	s := &attackChild{productsFamily: newProductsFamily(t, productsRobinBorn), calls: attackGuards(t)}
	s.kimSigns()
	s.kimJoins()
	mallory := attackParent(s.productsFamily)
	mallory.Recently()
	stranger := attackerOn(mallory, "the parent of another child")
	s.spares("the parent of another child", func() { s.isNobodys(stranger, attackOnesOwn, s.every()) })

	s.kims.Recently()
	kim := attackerOn(s.kims, "the other parent, who answers for nobody")
	s.spares("the other parent", func() { s.isNobodys(kim, productsKimsSecret, s.every()) })

	robin := attackerOn(s.tablet, "the child")
	for _, call := range s.every() {
		robin.isRefused(call, attackOnChild(t, call, s.robin(), childSecret), connect.CodePermissionDenied, refusal.CallerIsChild)
	}
	s.spares("a parent's open laptop", s.withoutProof)

	s.takesBack()
	// One network may ask for only so many of these calls a minute, and the ones before were asked from theirs.
	s.Founder.Network, mallory.Network = s.w.newNetwork(), s.w.newNetwork()
	pat := attackerOn(s.Founder, "the parent who took the consent back")
	attackChangesNothing(s.w, "a parent who took the consent back", []string{s.robin()}, func() {
		s.isNobodys(pat, productsPatsSecret, s.calls["manages"])
	})
	mallory.Renew()
	s.waits(stranger)
	s.kimConsents()
}

// TestSomebodyWidensANonHuman tries to get more than one's own rights by way of a non-human identity.
func TestSomebodyWidensANonHuman(t *testing.T) {
	t.Parallel()
	s := newAttackWidened(New(t, Set("non_human_identities.allow_admin_roles", true)))
	s.atCompany()
	s.atProduct()
	s.gives()
	s.ownerLowered()
	s.staffLowered()
}

// TestAUserOfAProductRunsIt calls everything that runs a product as somebody who only uses it.
func TestAUserOfAProductRunsIt(t *testing.T) {
	t.Parallel()
	s := newAttackProduct(New(t))
	s.byUser()
	s.fromConsole()
	s.withAnothersToken()
	s.byThePath()
	s.byNonHuman()
	s.withoutProof()
	s.lowered()
}

// TestANonHumanMakesASignInForSomebody has a non-human admin try to hold somebody's sign-in.
func TestANonHumanMakesASignInForSomebody(t *testing.T) {
	t.Parallel()
	options := append(attackedMayMakeAccounts(), Set("non_human_identities.allow_admin_roles", true), Set("ways.programs.on", true))
	s := newAttackRobot(New(t, options...))
	s.byAdmins()
	s.byPrograms()
}

// TestStaffJoinACompanyUnseen has one of the product's staff try to get into a customer's company with nobody
// noticing.
func TestStaffJoinACompanyUnseen(t *testing.T) {
	t.Parallel()
	s := newAttackStaffed(New(t))
	s.himself()
	s.callsEach()
	s.withoutTwoSteps()
	s.addsColleague()
	s.whileNoMailLeaves()
}

// TestStaffTakeOverACompanyThatHasAnOwner names an owner for a company whose owner is there.
func TestStaffTakeOverACompanyThatHasAnOwner(t *testing.T) {
	t.Parallel()
	s := newAttackStaffed(New(t))
	friend := s.w.Person("friend@example.com").SignUp()
	friend.MakePasskey("Laptop")
	s.takesOver(s.acme, friend.Person, "while the owner can sign in")
	s.lowers()
	s.whileItsSignInIsGone(friend.Person)
	s.switchedOff(friend)
}

// TestTheServersSecretIsTriedAfterTheFirstDay uses the server's one secret where people act by name.
func TestTheServersSecretIsTriedAfterTheFirstDay(t *testing.T) {
	t.Parallel()
	s := newAttackHost(New(t))
	s.first()
	s.twoAtOnce()
	s.bySecret()
	s.byName()
	s.last()
}

// TestARecordIsAvoided tries to act on a company or an app and leave no line.
func TestARecordIsAvoided(t *testing.T) {
	t.Parallel()
	for call, sent := range attackRecorded(t) {
		t.Run(call, func(t *testing.T) {
			t.Parallel()
			r := newAttackRecord(t, call, sent)
			r.refused()
			r.unwritten()
			r.written()
		})
	}
	for what, tries := range map[string]func(*testing.T){
		"what somebody was before":    attackBefore,
		"a line that is in the way":   attackLinesStay,
		"text that looks like a line": attackForges,
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			tries(t)
		})
	}
}

// TestSessionsEndWithoutAReason ends sessions in every way there is, and reads why.
func TestSessionsEndWithoutAReason(t *testing.T) {
	t.Parallel()
	attackEndsAll(t)
	for what, ends := range map[string]func(*testing.T){
		"two causes at the same moment": attackEndsTwice,
		"a hundred sessions at once":    attackEndsAHundred,
		"the line cannot be written":    attackEndsUnwritten,
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			ends(t)
		})
	}
}
