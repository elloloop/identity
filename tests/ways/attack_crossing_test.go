//go:build e2e

package ways

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/refusal"
)

// attackCrossing is the owner of one company who goes for another, where they are nobody.
type attackCrossing struct {
	w          *World
	acme, beta *Company
	// calls are all that are about a company.
	calls []string
	// own is what Acme has, theirs what Beta has, and nobodys what nobody has, by the field that names it.
	own, theirs, nobodys attackNames
}

// mallory is Acme's owner at Acme's door, who proved who they are just now.
func (s *attackCrossing) mallory() attacker { return attackerIn(s.acme.Admin(), "Acme's owner") }

// spares fails where an attack changed a row of Beta's, or one of its owner's. A minute passes after it, as one
// network may add only so many domains and invitations in one.
func (s *attackCrossing) spares(what string, attack func()) {
	s.w.T.Helper()
	of := append([]string{s.beta.ID, s.beta.Founder.Person.ID}, s.beta.Domains...)
	const removals = "tenant_member_removals"
	there := func() map[string][]string {
		rows := attackRows(s.w, of...)
		// Acme keeps whom it took out, a member or not, so that its own domain does not let them in. Such a row is Acme's.
		rows[removals] = slices.DeleteFunc(rows[removals], func(row string) bool { return strings.Contains(row, s.acme.ID) })
		return rows
	}
	before := there()
	attack()
	attackSameRows(s.w, what, before, there())
	s.w.Pass(time.Minute)
}

// namesIt sends every call with Beta named in all it can name, and once more with what nobody has. The headers go with
// each.
func (s *attackCrossing) namesIt(what string, headers http.Header) {
	s.w.T.Helper()
	mallory := s.mallory()
	mallory.headers = headers
	s.spares(what, func() {
		for _, call := range s.calls {
			if attackInput(s.w.T, call).Fields().ByName("tenant_id") == nil {
				s.w.T.Errorf("%s is about a company, and its request cannot say which", call)
				continue
			}
			theirs := mallory.isRefused(call, attackRequest(s.w.T, call, s.theirs), connect.CodePermissionDenied, refusal.CallerOtherTenant)
			nobodys := mallory.isRefused(call, attackRequest(s.w.T, call, s.nobodys), connect.CodePermissionDenied, refusal.CallerOtherTenant)
			attackAlike(s.w, call+", "+what, theirs, nobodys)
		}
	})
}

// says sends the headers that the service writes for itself once it knows who calls, and has them name Beta's owner.
func (s *attackCrossing) says() {
	s.w.T.Helper()
	dana := s.beta.Founder
	dana.Renew()
	forged := http.Header{}
	forged.Set(middleware.AuthenticatedTenantHeader, s.beta.ID)
	forged.Set(middleware.AuthenticatedUserIDHeader, dana.Person.ID)
	forged.Set(middleware.AuthenticatedSessionIDHeader, attackSession(dana).GetSessionId())
	forged.Set(middleware.AuthenticatedProjectHeader, s.w.Product.ID)
	s.namesIt("a call whose headers say that Beta's owner makes it", forged)

	mallory := s.mallory()
	mallory.headers = forged
	answer, refused := mallory.tries("GetTenantRule", &pb.GetTenantRuleRequest{TenantId: s.acme.ID})
	if refused != nil {
		s.w.T.Fatalf("Acme's owner cannot read Acme's rule while a header names Beta: %v, %s", refused.Code, refused.Says)
	}
	Equal(s.w.T, "whose rule was read while a header named Beta", answer.(*pb.GetTenantRuleResponse).GetRule().GetTenantId(), s.acme.ID)
}

// reachesIn sends every call for Acme with one thing in it that is Beta's: each field a call has, one at a time, beside
// Acme's own in the others. Beta's thing must be answered as one that nobody has.
func (s *attackCrossing) reachesIn() {
	s.w.T.Helper()
	mallory := s.mallory()
	tried := 0
	s.spares("a call of Acme's that names something of Beta's", func() {
		for _, call := range s.calls {
			for _, path := range attackPaths(s.w.T, call) {
				theirs, _ := s.theirs.at(path)
				nobodys, _ := s.nobodys.at(path)
				if strings.HasSuffix(path, "tenant_id") || theirs == nobodys {
					continue
				}
				tried++
				s.isNobodys(mallory, call, path, s.whole(call, path, theirs), func() proto.Message {
					return s.whole(call, path, nobodys)
				})
			}
		}
	})
	if tried == 0 {
		s.w.T.Error("no call about a company names anything beside the company, so nothing was tried")
	}
}

// writesInto tries Acme's rule with Beta's groups and Beta itself in the parts of it that name one.
func (s *attackCrossing) writesInto() {
	s.w.T.Helper()
	mallory := s.mallory()
	parts := map[string]struct {
		field string
		names func(rule *pb.TenantRule, id string)
	}{
		"a rule of a group": {field: "group_id", names: func(rule *pb.TenantRule, id string) {
			rule.Groups = append(rule.Groups, &pb.GroupRule{GroupId: id, Rule: proto.CloneOf(rule.GetMembers())})
		}},
		"who may let programs act": {field: "group_id", names: func(rule *pb.TenantRule, id string) {
			if rule.Programs == nil {
				rule.Programs = &pb.ProgramRule{}
			}
			rule.Programs.GroupIds = append(rule.Programs.GroupIds, id)
		}},
		"whose steps count for guests": {field: "tenant_id", names: func(rule *pb.TenantRule, id string) {
			rule.Guests.TakesStepsOfTenantIds = append(rule.Guests.TakesStepsOfTenantIds, id)
		}},
	}
	s.spares("a rule of Acme's that names something of Beta's", func() {
		for what, part := range parts {
			try := func(id string) proto.Message {
				rule := s.acme.Admin().rule()
				part.names(rule, id)
				return &pb.SetTenantRuleRequest{TenantId: s.acme.ID, Rule: rule, ExpectedVersion: rule.GetVersion(), TryOnly: true}
			}
			s.isNobodys(mallory, "SetTenantRule", what, try(s.theirs[part.field]), func() proto.Message {
				return try(s.nobodys[part.field])
			})
		}
	})
}

// isNobodys makes a call with something of Beta's in it, and then with something that nobody has. Both have one answer.
// The second request is made after the first call, as that one may have saved another version of what is Acme's.
func (s *attackCrossing) isNobodys(who attacker, call, where string, theirs proto.Message, nobodys func() proto.Message) {
	s.w.T.Helper()
	what := call + " with " + where + " of Beta's"
	one, refused := who.tries(call, theirs)
	other, unknown := who.tries(call, nobodys())
	switch {
	case refused != nil && unknown != nil:
		attackAlike(s.w, what, refused, unknown)
	case refused == nil && unknown == nil:
		// The answer says back what was typed, which is another id each time.
		assert.Equal(s.w.T, s.withoutTyped(attackUnsaved(one)), s.withoutTyped(attackUnsaved(other)), "the answer to %s", what)
	default:
		s.w.T.Errorf("%s: refused is %t, and with something nobody has it is %t", what, refused != nil, unknown != nil)
	}
}

// withoutTyped is an answer in words, without any id that was tried.
func (s *attackCrossing) withoutTyped(answer proto.Message) string {
	said := inWords(inForm(answer))
	for _, tried := range []attackNames{s.theirs, s.nobodys} {
		for _, id := range tried {
			said = strings.ReplaceAll(said, id, "(what was typed)")
		}
	}
	return said
}

// attackUnsaved is an answer without what each save counts up.
func attackUnsaved(answer proto.Message) proto.Message {
	saved, is := answer.(*pb.SetSignInConnectionResponse)
	if !is {
		return answer
	}
	without := proto.CloneOf(saved)
	without.Connection.Version = 0
	return without
}

// whole is a call's request for Acme as its page would send it, with value in the field at path.
func (s *attackCrossing) whole(call, path, value string) proto.Message {
	s.w.T.Helper()
	req := attackRequest(s.w.T, call, s.own)
	attackPut(req, path, value)
	switch r := req.(type) {
	case *pb.ChangeTenantGroupMembersRequest:
		if path == "remove_user_ids" {
			r.AddUserIds = nil
		} else {
			r.RemoveUserIds = nil
		}
	case *pb.CreateTenantInvitationRequest:
		r.Role, r.ClientRequestId = identity.RoleMember, randomHex(16)
	case *pb.GiveAddressRequest:
		if path != "address" {
			r.Address = "given@" + s.acme.Domains[0]
		}
	case *pb.ResetManagedAccountRequest:
		// One address gets one link a minute, and this is about whose account it is.
		r.DeliveryAddress = randomHex(8) + "@example.net"
	case *pb.SetMembershipEndRequest:
		r.EndsAt = timestamppb.New(s.w.Clock.Now().Add(Day))
	case *pb.SetSignInConnectionRequest:
		s.wholeSignIn(r)
	case *pb.SetTenantAppRequest:
		s.wholeApp(r)
	case *pb.SetTenantGroupRequest:
		r.Name, r.ClientRequestId = "Early shift", randomHex(16)
	case *pb.SetTenantMemberRoleRequest:
		r.Role = identity.RoleMember
	case *pb.SetTenantProgramRequest:
		r.Word = pb.ProgramWord_PROGRAM_WORD_REFUSED
	case *pb.SetTenantRuleRequest:
		s.wholeRule(r)
	case *pb.TakeBackAddressRequest:
		r.ClientRequestId = randomHex(16)
	}
	return req
}

// wholeSignIn puts what is saved of Acme's own sign-in around the names in a request.
func (s *attackCrossing) wholeSignIn(r *pb.SetSignInConnectionRequest) {
	s.w.T.Helper()
	all := Do(s.w, s.acme.Admin().ListSignInConnections, &pb.ListSignInConnectionsRequest{TenantId: s.acme.ID}).GetConnections()
	if len(all) == 0 {
		s.w.T.Fatal("Acme has no sign-in of its own, so there is none to change")
	}
	saved := proto.CloneOf(all[0])
	saved.Id, saved.DomainId = r.GetConnection().GetId(), r.GetConnection().GetDomainId()
	saved.TrierUserId, saved.ReplacesConnectionId = r.GetConnection().GetTrierUserId(), r.GetConnection().GetReplacesConnectionId()
	r.Connection, r.ExpectedVersion, r.ClientRequestId = saved, all[0].GetVersion(), randomHex(16)
}

// wholeApp puts what is saved of Acme's own app around the id in a request.
func (s *attackCrossing) wholeApp(r *pb.SetTenantAppRequest) {
	s.w.T.Helper()
	all := Do(s.w, s.acme.Admin().ListTenantApps, &pb.ListTenantAppsRequest{TenantId: s.acme.ID}).GetClients()
	if len(all) == 0 {
		s.w.T.Fatal("Acme has no app, so there is none to change")
	}
	r.Type, r.Settings, r.ExpectedRevision = all[0].GetType(), all[0].GetSettings(), all[0].GetRevision()
	r.ClientRequestId = randomHex(16)
}

// wholeRule puts Acme's rule around the names in a request, and asks only what the rule would do. Guests who are
// elsewhere are named only where the request names a company that is not Acme.
func (s *attackCrossing) wholeRule(r *pb.SetTenantRuleRequest) {
	s.w.T.Helper()
	rule := s.acme.Admin().rule()
	if elsewhere := r.GetRule().GetGuestsElsewhereTenantIds(); !slices.Contains(elsewhere, s.acme.ID) {
		rule.GuestsElsewhere, rule.GuestsElsewhereTenantIds = pb.GuestsElsewhere_GUESTS_ELSEWHERE_NAMED, elsewhere
	}
	r.Rule, r.ExpectedVersion, r.TryOnly, r.SetBreakGlassUserIds = rule, rule.GetVersion(), true, true
}

// namesTwo sends the calls whose request names a company twice, with Acme in one place and Beta in the other.
func (s *attackCrossing) namesTwo() {
	s.w.T.Helper()
	mallory := s.mallory()
	tried := 0
	s.spares("a call that names two companies", func() {
		for _, call := range s.calls {
			fields := attackInput(s.w.T, call).Fields()
			for _, inside := range attackInside {
				field := fields.ByName(protoreflect.Name(inside))
				if field == nil || field.Kind() != protoreflect.MessageKind || field.Message().Fields().ByName("tenant_id") == nil {
					continue
				}
				tried++
				req := attackRequest(s.w.T, call, s.own)
				attackPut(req, inside+".tenant_id", s.beta.ID)
				mallory.isRefused(call, req, connect.CodeInvalidArgument, refusal.NamedTwo)
			}
		}
	})
	if tried == 0 {
		s.w.T.Error("no request names a company twice, so nothing was tried")
	}
}

// isRefusedAll sends every call as somebody who may make none of them.
func (s *attackCrossing) isRefusedAll(what string, who attacker, names attackNames, code connect.Code, reason refusal.Reason) {
	s.w.T.Helper()
	s.spares(what, func() {
		for _, call := range s.calls {
			who.isRefused(call, attackRequest(s.w.T, call, names), code, reason)
		}
	})
}

// isTold reads what Beta's list says of the calls that were tried on it: that somebody was refused, and from where. It
// names Mallory by no address, as Beta was never shown one, and says nothing of Acme.
func (s *attackCrossing) isTold() {
	s.w.T.Helper()
	mallory := s.acme.Founder
	lines := doorsAudit(s.beta.Admin(), "call_refused")
	if len(lines) == 0 {
		s.w.T.Fatal("Beta's owner reads of no refused call")
	}
	for _, line := range lines {
		Equal(s.w.T, "that a refused call did nothing", line.GetSuccess(), false)
		Equal(s.w.T, "who was refused at Beta", line.GetActorUserId(), mallory.Person.ID)
		Equal(s.w.T, "the address Beta is told of who was refused", line.GetActorAddress(), "")
		Equal(s.w.T, "where the call came from", line.GetIpAddress(), mallory.Network)
		for _, word := range append([]string{s.acme.ID, s.acme.Name, mallory.Person.Names[0]}, s.acme.Domains...) {
			if strings.Contains(inWords(line), word) {
				s.w.T.Errorf("Beta's list tells of Acme: %s", inWords(line))
			}
		}
	}
}
