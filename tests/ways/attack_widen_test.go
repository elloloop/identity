//go:build e2e

package ways

import (
	"maps"
	"slices"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// attackWidened is Mallory, a member of Acme, and Nightly, a non-human identity of hers that works there. Fay, another
// member, is a friend of hers.
type attackWidened struct {
	w            *World
	acme         *Company
	mallory, fay *Device
	nightly      *NonHuman
}

func newAttackWidened(w *World) *attackWidened {
	w.T.Helper()
	s := &attackWidened{w: w, acme: w.Company("Acme", w.Person("bob@acme.example"), "acme.example")}
	s.acme.Admin().SetRule(productsMembersMayAdd)
	s.mallory = attackMember(s.acme, "mallory@acme.example", identity.RoleMember)
	s.fay = attackMember(s.acme, "fay@acme.example", identity.RoleMember)
	s.nightly = attackEnters(s.mallory, s.acme).AddNonHuman("Nightly")
	return s
}

// becomes gives an identity a role at Acme, as its owner does.
func (s *attackWidened) becomes(n *NonHuman, role string, duties ...string) {
	s.w.T.Helper()
	doorsGivesRole(s.acme.Admin(), &Person{ID: n.ID}, role, duties...)
}

// isAtProduct gives an identity a role in the whole product, as the product's owner does on the console.
func (s *attackWidened) isAtProduct(n *NonHuman, role string) {
	s.w.T.Helper()
	set := Do(s.w, s.w.Product.signedInOwner().SetProjectNonHumanIdentityRole, &pb.SetProjectNonHumanIdentityRoleRequest{
		ProjectId: s.w.Product.ID,
		Request:   &pb.SetNonHumanIdentityRoleRequest{NonHumanIdentityId: n.ID, Role: role},
	})
	Equal(s.w.T, "the role of "+n.Name+" in the product", set.GetNonHumanIdentity().GetRole(), role)
}

// reaches are the calls that get at what an identity may do, each with what whoever owns it sends. A call of the table
// that asks who raised an identity and is not here fails the test.
func (s *attackWidened) reaches(n *NonHuman) map[string]proto.Message {
	s.w.T.Helper()
	_, key := n.newKey()
	calls := map[string]proto.Message{
		"AddNonHumanIdentityKey":             key,
		"ReactivateNonHumanIdentity":         &pb.ReactivateNonHumanIdentityRequest{NonHumanIdentityId: n.ID},
		"SetNonHumanIdentityAllowedNetworks": &pb.SetNonHumanIdentityAllowedNetworksRequest{NonHumanIdentityId: n.ID},
		"SetNonHumanIdentityRole":            &pb.SetNonHumanIdentityRoleRequest{NonHumanIdentityId: n.ID, Role: identity.RoleMember},
		"TransferNonHumanIdentity": &pb.TransferNonHumanIdentityRequest{
			NonHumanIdentityId: n.ID, NewOwnerUserId: s.fay.Person.ID,
		},
	}
	for _, call := range attackCalls(s.w.T, identity.AskItsOwner) {
		if _, here := calls[call]; identity.Asks[call].Reach != here {
			s.w.T.Errorf("%s asks who raised an identity: %t, and it is tried: %t", call, identity.Asks[call].Reach, here)
		}
	}
	return calls
}

// isKept has whoever owns an identity try each way to widen it, from their own space and from Acme's door. Nothing of
// it changes, and it can still be stopped.
func (s *attackWidened) isKept(what string, owner *Device, n *NonHuman, reason refusal.Reason) {
	s.w.T.Helper()
	atDoor := attackerIn(attackEnters(owner, s.acme), "its owner at Acme's door, "+what)
	atHome := attackerOn(owner, "its owner, "+what)
	calls := s.reaches(n)
	attackChangesNothing(s.w, "an owner of an identity, "+what, []string{n.ID}, func() {
		for _, call := range slices.Sorted(maps.Keys(calls)) {
			for _, whoever := range []attacker{atHome, atDoor} {
				whoever.isRefused(call, calls[call], connect.CodePermissionDenied, reason)
			}
		}
	})
	Do(s.w, owner.RevokeNonHumanIdentitySessions, &pb.RevokeNonHumanIdentitySessionsRequest{NonHumanIdentityId: n.ID})
}

// atCompany has Acme's owner make Nightly an admin, whom Mallory stands below, and then a member again.
func (s *attackWidened) atCompany() {
	s.w.T.Helper()
	s.becomes(s.nightly, identity.RoleAdmin)
	s.isKept("when it is an admin of Acme", s.mallory, s.nightly, refusal.NamedIdentityAbove)
	s.byItself()
	s.becomes(s.nightly, identity.RoleMember)
	s.mallory.Recently()
	s.nightly.AddKey(s.mallory.Client)
}

// atProduct has the product's owner make Nightly an admin of the product, then no admin any more, then stop it.
func (s *attackWidened) atProduct() {
	s.w.T.Helper()
	owner := s.w.Product.signedInOwner
	s.isAtProduct(s.nightly, identity.RoleAdmin)
	s.isKept("when it is an admin of the product", s.mallory, s.nightly, refusal.NamedIdentityAbove)
	s.isAtProduct(s.nightly, identity.RoleMember)

	Do(s.w, owner().DeactivateProjectNonHumanIdentity, &pb.DeactivateProjectNonHumanIdentityRequest{
		ProjectId: s.w.Product.ID,
		Request:   &pb.DeactivateNonHumanIdentityRequest{NonHumanIdentityId: s.nightly.ID, Reason: "It writes too much"},
	})
	s.isKept("when somebody above her stopped it", s.mallory, s.nightly, refusal.NamedIdentityHeldAbove)
	Do(s.w, owner().ReactivateProjectNonHumanIdentity, &pb.ReactivateProjectNonHumanIdentityRequest{
		ProjectId: s.w.Product.ID, Request: &pb.ReactivateNonHumanIdentityRequest{NonHumanIdentityId: s.nightly.ID},
	})
	s.nightly.SignIn()
}

// gives has Mallory give her identity more than she has: in the product, and at Acme, where she is only a member. She
// brings in nobody else's.
func (s *attackWidened) gives() {
	s.w.T.Helper()
	fays := s.fay.AddNonHuman("Weekly")
	door := attackerIn(attackEnters(s.mallory, s.acme), "a member of Acme")
	home := attackerOn(s.mallory, "somebody with no role in the product")
	attackChangesNothing(s.w, "a member who raised an identity of hers", []string{s.nightly.ID, fays.ID}, func() {
		for _, role := range []string{identity.RoleAdmin, " Admin ", "OWNER"} {
			home.isRefused("SetNonHumanIdentityRole", &pb.SetNonHumanIdentityRoleRequest{NonHumanIdentityId: s.nightly.ID, Role: role},
				connect.CodePermissionDenied, refusal.GrantAboveCaller)
			door.isRefused("SetTenantMemberRole", &pb.SetTenantMemberRoleRequest{
				TenantId: s.acme.ID, UserId: s.nightly.ID, Role: role,
			}, connect.CodePermissionDenied, refusal.CallerTenantRole)
		}
		theirs := door.isRefused("AddNonHumanIdentityTenantMember", nonHumanInto(s.acme, fays),
			connect.CodePermissionDenied, refusal.NamedIdentityUnknown)
		nobodys := door.isRefused("AddNonHumanIdentityTenantMember", nonHumanInto(s.acme, &NonHuman{ID: identity.NewID()}),
			connect.CodePermissionDenied, refusal.NamedIdentityUnknown)
		attackAlike(s.w, "bringing in an identity that is not one's own", theirs, nobodys)
	})
}

// byItself has Nightly, an admin of Acme by now, use its own token for everything that is about identities, and raise
// its owner and itself.
func (s *attackWidened) byItself() {
	s.w.T.Helper()
	names := attackNobodys().with(attackNames{
		"tenant_id": s.acme.ID, "non_human_identity_id": s.nightly.ID, "key_id": s.nightly.keys[0].ID,
		"owner_user_id": s.mallory.Person.ID, "new_owner_user_id": s.fay.Person.ID,
	})
	of := []string{s.nightly.ID, s.mallory.Person.ID}
	for _, c := range []*Company{s.acme, nil} {
		s.nightly.SignInTo(c)
		itself := attacker{w: s.w, who: "the identity itself, at " + idOf(c), calls: s.nightly.Client}
		attackChangesNothing(s.w, "an identity with its own token", of, func() {
			for _, call := range attackCalls(s.w.T, identity.AskItsOwner) {
				itself.isRefused(call, attackRequest(s.w.T, call, names), connect.CodePermissionDenied, refusal.CallerIsNonHuman)
			}
		})
	}
	s.nightly.SignInTo(s.acme)
	itself := attacker{w: s.w, who: "the identity itself", calls: s.nightly.Client}
	attackChangesNothing(s.w, "an identity that raised people", of, func() {
		for who, reason := range map[string]refusal.Reason{
			s.nightly.ID:        refusal.CallerIsNonHuman,
			s.mallory.Person.ID: refusal.GrantAboveCaller,
		} {
			itself.isRefused("SetTenantMemberRole", &pb.SetTenantMemberRoleRequest{
				TenantId: s.acme.ID, UserId: who, Role: identity.RoleAdmin,
			}, connect.CodePermissionDenied, reason)
		}
	})
}

// ownerLowered has an admin of Acme whose identity became an admin while she was one, and who then has fewer duties
// than it, and then no role at all.
func (s *attackWidened) ownerLowered() {
	s.w.T.Helper()
	eve := attackMember(s.acme, "eve@acme.example", identity.RoleAdmin)
	backup := eve.AddNonHuman("Backup")
	Do(s.w, eve.Enter(s.acme).AddNonHumanIdentityTenantMember, nonHumanInto(s.acme, backup))
	s.becomes(backup, identity.RoleAdmin)
	eve.Recently()
	backup.AddKey(eve.Client)

	doorsGivesRole(s.acme.Admin(), eve.Person, identity.RoleAdmin, identity.DutyNonHuman)
	s.isKept("when she has one duty and it has all", eve, backup, refusal.NamedIdentityAbove)
	doorsGivesRole(s.acme.Admin(), eve.Person, identity.RoleMember)
	s.isKept("when she is no admin any more", eve, backup, refusal.NamedIdentityAbove)
}

// staffLowered is ownerLowered for an admin of the product.
func (s *attackWidened) staffLowered() {
	s.w.T.Helper()
	gil := s.w.Product.Staff(identity.RoleAdmin)
	report := gil.AddNonHuman("Report")
	Do(s.w, gil.SetNonHumanIdentityRole, &pb.SetNonHumanIdentityRoleRequest{NonHumanIdentityId: report.ID, Role: identity.RoleAdmin})
	attackPlace(s.acme, gil, identity.RoleMember)
	doorsSetsRole(s.w.Product, gil.Person, identity.RoleMember)
	s.isKept("when he runs the product no more", gil, report, refusal.NamedIdentityAbove)
}
