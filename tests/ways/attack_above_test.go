//go:build e2e

package ways

import (
	"maps"
	"net/http"
	"slices"
	"strings"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// attackClimb is a company whose founder is Bob, and in it an admin with the one duty people who wants his place.
type attackClimb struct {
	w    *World
	acme *Company
	// mallory climbs, nia is another admin with the same duty, and fay is a member.
	mallory, nia, fay *Device
	// names are Bob's and Acme's things, by the field that names them.
	names attackNames
}

func newAttackClimb(w *World) *attackClimb {
	w.T.Helper()
	s := &attackClimb{w: w}
	s.acme = w.Company("Acme", w.Person("bob@acme.example"), "acme.example", "acme-post.example")
	s.mallory = attackMember(s.acme, "mallory@acme.example", identity.RoleAdmin, identity.DutyPeople)
	s.nia = attackMember(s.acme, "nia@acme.example", identity.RoleAdmin, identity.DutyPeople)
	s.fay = attackMember(s.acme, "fay@acme.example", identity.RoleMember)
	s.names = attackNamesOf(s.acme)
	s.names["invitation_id"] = s.acme.Admin().Invite("next@example.com", func(r *pb.CreateTenantInvitationRequest) {
		r.Role = identity.RoleAdmin
	}).ID
	return s
}

// bob is who founded the company and is its only owner.
func (s *attackClimb) bob() *Person { return s.acme.Founder.Person }

// places are who is in the company and as what, with the duties of each admin, by the id of their account.
func (s *attackClimb) places() map[string]string {
	s.w.T.Helper()
	places := map[string]string{}
	admin := s.acme.Admin()
	for _, member := range Do(s.w, admin.ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: s.acme.ID}).GetMembers() {
		places[member.GetUserId()] = member.GetRole() + " " + member.GetStatus() + " " +
			strings.Join(slices.Sorted(slices.Values(member.GetDuties())), ",")
	}
	return places
}

// climbs runs an attack after which everybody must be what they were.
func (s *attackClimb) climbs(what string, attack func()) {
	s.w.T.Helper()
	before := s.places()
	attack()
	if after := s.places(); !maps.Equal(before, after) {
		s.w.T.Errorf("after %s the places at Acme are %v, and they were %v", what, after, before)
	}
}

// attackLacks is why an admin with one duty may not make a call about the owner. It is empty for a call that such an
// admin may make.
func attackLacks(rule identity.Rule, duty string) refusal.Reason {
	switch {
	case rule.Role == identity.RoleOwner:
		return refusal.CallerTenantRole
	case rule.Duty != "" && rule.Duty != duty:
		return refusal.CallerTenantDuty
	case rule.Owns && duty != identity.DutyNonHuman: // Whoever does not see to non-human identities learns of none.
		return refusal.CallerTenantDuty
	case rule.Owns:
		return refusal.NamedIdentityUnknown
	case rule.Over:
		return refusal.NamedAboveCaller
	default:
		return ""
	}
}

// callsEach makes each call about a company with Bob in it, as the admin. Those that her duty gives her and that act on
// nobody are not tried.
func (s *attackClimb) callsEach() {
	s.w.T.Helper()
	mallory := attackerIn(attackEnters(s.mallory, s.acme), "an admin with the duty people")
	tried := map[refusal.Reason]int{}
	attackChangesNothing(s.w, "an admin who called everything about the owner", []string{s.bob().ID}, func() {
		for _, call := range attackCalls(s.w.T, identity.AskTenant) {
			reason := attackLacks(identity.Asks[call], identity.DutyPeople)
			if reason == "" {
				continue
			}
			tried[reason]++
			mallory.isRefused(call, attackRequest(s.w.T, call, s.names), connect.CodePermissionDenied, reason)
		}
	})
	for _, reason := range []refusal.Reason{refusal.CallerTenantRole, refusal.CallerTenantDuty, refusal.NamedAboveCaller} {
		if tried[reason] == 0 {
			s.w.T.Errorf("no call about a company was tried that must be refused with %s", reason)
		}
	}
}

// givesMore gives more than the admin has: to somebody who is invited, to a friend and to herself.
func (s *attackClimb) givesMore() {
	s.w.T.Helper()
	mallory := attackerIn(attackEnters(s.mallory, s.acme), "an admin with the duty people")
	for _, role := range []string{identity.RoleAdmin, identity.RoleOwner, " Admin ", "OWNER"} {
		mallory.isRefused("CreateTenantInvitation", &pb.CreateTenantInvitationRequest{
			TenantId: s.acme.ID, Email: "friend@example.com", Role: role, ClientRequestId: randomHex(16),
		}, connect.CodePermissionDenied, refusal.GrantAboveCaller)
		for _, who := range []*Device{s.fay, s.mallory} {
			mallory.isRefused("SetTenantMemberRole", &pb.SetTenantMemberRoleRequest{
				TenantId: s.acme.ID, UserId: who.Person.ID, Role: role,
			}, connect.CodePermissionDenied, refusal.GrantAboveCaller)
		}
	}
	mallory.isRefused("SetTenantMemberRole", &pb.SetTenantMemberRoleRequest{
		TenantId: s.acme.ID, UserId: s.fay.Person.ID, Role: identity.RoleMember, Duties: []string{identity.DutySecurity},
	}, connect.CodePermissionDenied, refusal.FieldNotCallers)
	mallory.isRefused("GiveAddress", &pb.GiveAddressRequest{
		TenantId: s.acme.ID, UserId: s.mallory.Person.ID, Address: s.bob().Names[0],
	}, connect.CodeAlreadyExists, refusal.AddressHeld)
	Equal(s.w.T, "the letters to somebody who was to be invited as more", len(s.w.Post.To("friend@example.com")), 0)
}

// secondAccount invites another account of the admin's own as a member, which she may, and has each of the two raise
// the other.
func (s *attackClimb) secondAccount() {
	s.w.T.Helper()
	other := s.w.Person("mallory.home@example.com").SignUp()
	other.MakePasskey("Telephone")
	doorsJoins(attackEnters(s.mallory, s.acme), other, other.Person.Names[0])

	s.climbs("an admin and her own second account who raised each other", func() {
		first := attackerIn(attackEnters(s.mallory, s.acme), "an admin with the duty people")
		second := attackerIn(attackEnters(other, s.acme), "her second account")
		first.isRefused("SetTenantMemberRole", &pb.SetTenantMemberRoleRequest{
			TenantId: s.acme.ID, UserId: other.Person.ID, Role: identity.RoleAdmin,
		}, connect.CodePermissionDenied, refusal.GrantAboveCaller)
		second.isRefused("SetTenantMemberRole", &pb.SetTenantMemberRoleRequest{
			TenantId: s.acme.ID, UserId: s.mallory.Person.ID, Role: identity.RoleOwner,
		}, connect.CodePermissionDenied, refusal.CallerTenantRole)
	})
}

// eachOther has two admins raise each other at the same moment.
func (s *attackClimb) eachOther() {
	s.w.T.Helper()
	two := []*Device{s.mallory, s.nia}
	doors := make([]attacker, len(two))
	for i, one := range two {
		doors[i] = attackerIn(attackEnters(one, s.acme), one.Person.Names[0])
	}
	for _, role := range []string{identity.RoleOwner, identity.RoleAdmin} {
		s.climbs("two admins who raised each other to "+role, func() {
			AtOnce(s.w, len(two), func(i int) *Refusal {
				return doors[i].isRefused("SetTenantMemberRole", &pb.SetTenantMemberRoleRequest{
					TenantId: s.acme.ID, UserId: two[1-i].Person.ID, Role: role,
				}, connect.CodePermissionDenied, refusal.GrantAboveCaller)
			})
		})
	}
}

// byTheDirectory has the company's directory take the owner out, and the admin let everybody go whom it waits with.
func (s *attackClimb) byTheDirectory() {
	s.w.T.Helper()
	bob := s.bob().Names[0]
	directory := s.acme.Admin().ConnectDirectory(Entra)
	directory.Sends(Listed{ExternalID: "hr-1", Address: bob, Name: "Bob Reed", Active: true})
	s.climbs("a directory that took the owner out", func() {
		for _, deleted := range []bool{false, true} {
			if answered := directory.Drops(deleted, bob); answered.Status < http.StatusBadRequest {
				s.w.T.Errorf("the directory took the only owner out (deleted: %t), and was answered %d", deleted, answered.Status)
			}
		}
		door := attackEnters(s.mallory, s.acme)
		Do(s.w, door.SetDirectory, &pb.SetDirectoryRequest{TenantId: s.acme.ID, LetWaitingGo: true})
	})
}

// lastOwner has the only owner go, by hand and by leaving.
func (s *attackClimb) lastOwner() {
	s.w.T.Helper()
	s.climbs("the only owner who went", func() {
		bob := attackerIn(s.acme.Admin(), "the only owner")
		for _, role := range []string{identity.RoleMember, identity.RoleAdmin} {
			bob.isRefused("SetTenantMemberRole", &pb.SetTenantMemberRoleRequest{
				TenantId: s.acme.ID, UserId: s.bob().ID, Role: role,
			}, connect.CodeFailedPrecondition, refusal.RoleTargetOwner)
		}
		bob.isRefused("RemoveTenantMember", &pb.RemoveTenantMemberRequest{
			TenantId: s.acme.ID, UserId: s.bob().ID,
		}, connect.CodeFailedPrecondition, refusal.MemberLastOwner)
	})
}

// lowered takes an admin's role away while their token still says it. The role that counts is the one they have now, so
// neither that token nor the next one gives them the role back.
func (s *attackClimb) lowered() {
	s.w.T.Helper()
	before := attackerIn(attackEnters(s.nia, s.acme), "an admin who was lowered a moment ago")
	doorsGivesRole(s.acme.Admin(), s.nia.Person, identity.RoleMember)
	back := &pb.SetTenantMemberRoleRequest{TenantId: s.acme.ID, UserId: s.nia.Person.ID, Role: identity.RoleAdmin}

	s.climbs("an admin who was lowered and wanted the role back", func() {
		now := attackerIn(attackEnters(s.nia, s.acme), "an admin who was lowered, with a new token")
		for _, nia := range []attacker{before, now} {
			nia.isRefused("SetTenantMemberRole", back, connect.CodePermissionDenied, refusal.CallerTenantRole)
			nia.isRefused("RemoveTenantMember", &pb.RemoveTenantMemberRequest{TenantId: s.acme.ID, UserId: s.fay.Person.ID},
				connect.CodePermissionDenied, refusal.CallerTenantRole)
		}
		s.w.Pass(attackTokenLasts)
		before.isRefused("ListTenantMembers", &pb.ListTenantMembersRequest{TenantId: s.acme.ID},
			connect.CodeUnauthenticated, refusal.TokenExpired)
	})
}
