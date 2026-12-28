//go:build e2e

package ways

import (
	"slices"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// attackOnesOwn is the password of a grown-up who goes for somebody else's child. It is a good one, so only the child
// stands between them and an answer.
const attackOnesOwn = "A lamp left on in the hall, 2 of them!"

// attackGuards are the calls of the table that act on a child, by what they ask of whoever calls: that they answer for
// the child, or that the child waits for somebody who does.
func attackGuards(t testing.TB) map[string][]string {
	t.Helper()
	calls := map[string][]string{}
	for call, rule := range identity.Asks {
		if rule.Guardian != "" {
			calls[rule.Guardian] = append(calls[rule.Guardian], call)
		}
	}
	for _, asks := range []string{"manages", "awaits"} {
		if len(calls[asks]) == 0 {
			t.Fatalf("no call of the table is about a child whose guardian %s", asks)
		}
		slices.Sort(calls[asks])
	}
	if len(calls) != 2 {
		t.Fatalf("the table asks for a guardian in %d ways, and this knows two", len(calls))
	}
	return calls
}

// attackOnChild makes a whole request of a call about a child, with a password shown again where the call takes one.
func attackOnChild(t testing.TB, call, childID, password string) proto.Message {
	t.Helper()
	req := attackRequest(t, call, attackNobodys().with(attackNames{"child_user_id": childID}))
	fields := req.ProtoReflect().Descriptor().Fields()
	for path, value := range map[string]string{
		"email": "gran@example.com", "new_password": "A boat with a blue door! 7", "password": "A kite over the green hill! 4",
		"policy_version": productsNotice, "reason": "It is late",
		"step_up_password": password, "username": "robin.two",
	} {
		if fields.ByName(protoreflect.Name(path)) != nil {
			attackPut(req, path, value)
		}
	}
	return req
}

// attackChild is a child of Pat's, and the calls that act on one.
type attackChild struct {
	*productsFamily
	calls map[string][]string
}

func (s *attackChild) every() []string { return slices.Concat(s.calls["manages"], s.calls["awaits"]) }

// isNobodys makes each of these calls about Robin as somebody who may not, and then about a child that nobody has. Both
// have one answer.
func (s *attackChild) isNobodys(who attacker, password string, calls []string) {
	s.w.T.Helper()
	for _, call := range calls {
		robins := who.isRefused(call, attackOnChild(s.w.T, call, s.robin(), password), connect.CodePermissionDenied, refusal.NamedChildUnknown)
		nobodys := who.isRefused(call, attackOnChild(s.w.T, call, identity.NewID(), password), connect.CodePermissionDenied, refusal.NamedChildUnknown)
		attackAlike(s.w, call+" by "+who.who, robins, nobodys)
	}
}

// spares fails where an attack changed a row of Robin's, or the tablet is signed out by it.
func (s *attackChild) spares(what string, attack func()) {
	s.w.T.Helper()
	attackChangesNothing(s.w, what, []string{s.robin()}, attack)
	s.tablet.Works()
}

// withoutProof has Pat's own open session, with nobody at it who can show who they are, do each thing that asks for
// that once more.
func (s *attackChild) withoutProof() {
	s.w.T.Helper()
	s.Founder.Renew()
	left := attackerOn(s.Founder, "whoever found the parent's laptop open")
	tried := 0
	for _, call := range s.calls["manages"] {
		if attackInput(s.w.T, call).Fields().ByName("step_up_password") == nil {
			continue
		}
		tried++
		left.isRefused(call, attackOnChild(s.w.T, call, s.robin(), ""), connect.CodeUnauthenticated, refusal.GuardianStepUpFailed)
	}
	if tried == 0 {
		s.w.T.Error("no call about a child asks its guardian to show who they are, so nothing was tried")
	}
	left.isRefused("DeleteManagedChildAccount", attackOnChild(s.w.T, "DeleteManagedChildAccount", s.robin(), "a guess"),
		connect.CodeUnauthenticated, refusal.GuardianStepUpFailed)
}

// waits has a stranger reach for a child that nobody answers for by now, without showing who they are.
func (s *attackChild) waits(stranger attacker) {
	s.w.T.Helper()
	attackChangesNothing(s.w, "a stranger at a child who waits for consent", []string{s.robin()}, func() {
		s.isNobodys(stranger, attackOnesOwn, s.calls["manages"])
		for _, password := range []string{"", "a guess"} {
			stranger.isRefused("GrantParentalConsent", attackOnChild(s.w.T, "GrantParentalConsent", s.robin(), password),
				connect.CodeUnauthenticated, refusal.GuardianStepUpFailed)
		}
	})
}

// attackParent makes a stranger who answers for a child of their own, and has a password and a passkey to show.
func attackParent(s *productsFamily) *Device {
	s.w.T.Helper()
	elms := s.w.Company("The Elms", s.w.Person("mallory@example.com"))
	elms.Founder.SetPassword(attackOnesOwn)
	ask := s.asks("wren")
	ask.TenantId, ask.StepUpPassword, ask.Password = elms.ID, attackOnesOwn, childSecret
	Do(s.w, elms.Admin().CreateManagedChildAccount, ask)
	return elms.Founder
}
