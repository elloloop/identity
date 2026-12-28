//go:build e2e

package ways

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// TestAnAdminOfOneCompanyActsInNoOther sends one company's calls with another company's token. The request names the
// company, and being an admin elsewhere counts for nothing.
func TestAnAdminOfOneCompanyActsInNoOther(t *testing.T) {
	t.Parallel()
	w := New(t)

	// Bob makes Acme and hands it over to Alice, where he stays a plain member. Dana makes him an admin of Beta.
	bob := w.Person("bob@acme.example", "bob@example.com")
	acme := w.Company("Acme", bob)
	bobs := acme.Founder
	bobs.Add(bob.Code("bob@example.com"))
	alice := w.Person("alice@acme.example")
	alices := alice.SignUp()
	doorsJoins(acme.Admin(), alices, "alice@acme.example")
	alices.MakePasskey("Laptop")
	Do(w, acme.Admin().TransferTenantOwnership, &pb.TransferTenantOwnershipRequest{TenantId: acme.ID, UserId: alice.ID})
	doorsGivesRole(doorsAt(alices, acme), bob, identity.RoleMember)
	beta := w.Company("Beta", w.Person("dana@beta.example"))
	doorsJoins(beta.Admin(), bobs, "bob@example.com")
	doorsGivesRole(beta.Admin(), bob, identity.RoleAdmin)

	// These are the two calls: one that changes how a company's people come in, and one that only reads who they are.
	rule := Do(w, doorsAt(alices, acme).GetTenantRule, &pb.GetTenantRuleRequest{TenantId: acme.ID}).GetRule()
	stricter := func(tenantID string) *pb.SetTenantRuleRequest {
		changed := proto.CloneOf(rule)
		changed.TenantId = tenantID
		Members(TwoSteps)(changed)
		return &pb.SetTenantRuleRequest{TenantId: tenantID, Rule: changed, ExpectedVersion: rule.GetVersion()}
	}
	refusedBoth := func(as Client, tenantID string, reason refusal.Reason) (change, read *Refusal) {
		return Refused(w, as.SetTenantRule, stricter(tenantID), connect.CodePermissionDenied, reason),
			Refused(w, as.ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: tenantID}, connect.CodePermissionDenied, reason)
	}
	roles := map[string]string{alice.ID: identity.RoleOwner, bob.ID: identity.RoleMember}
	unchanged := func(after string) {
		admin := doorsAt(alices, acme)
		now := Do(w, admin.GetTenantRule, &pb.GetTenantRuleRequest{TenantId: acme.ID}).GetRule()
		Equal(t, "Acme's rule after "+after, now, rule)
		Equal(t, "Acme's people after "+after, doorsRoles(admin), roles)
	}

	// Beta's token opens nothing of Acme's, and does not tell whether there is an Acme.
	atBeta := doorsAt(bobs, beta)
	Equal(t, "the role in Beta's token", atBeta.Claims().TenantRole, identity.RoleAdmin)
	change, read := refusedBoth(atBeta.Client, acme.ID, refusal.CallerOtherTenant)
	Equal(t, "steps that would open another company", change.Steps(), []*pb.ProofStep(nil))
	changeNobodys, readNobodys := refusedBoth(atBeta.Client, identity.NewID(), refusal.CallerOtherTenant)
	if !change.Alike(changeNobodys) || !read.Alike(readNobodys) {
		t.Errorf("Beta's admin is told apart whether Acme exists: %v and %v", change, changeNobodys)
	}
	unchanged("two calls with Beta's token")

	// His own token is for no company, and a company's calls take only one that is.
	bobs.Renew()
	changeOwn, readOwn := refusedBoth(bobs.Client, acme.ID, refusal.CallerOtherTenant)
	if !change.Alike(changeOwn) || !read.Alike(readOwn) {
		t.Errorf("a token of no company is told something else than one of another: %v and %v", changeOwn, change)
	}
	unchanged("two calls with his own token")

	// Inside Acme he is a member and no admin.
	atAcme := bobs.Enter(acme)
	Equal(t, "the role in Acme's token", atAcme.Claims().TenantRole, identity.RoleMember)
	refusedBoth(atAcme.Client, acme.ID, refusal.CallerTenantRole)
	Refused(w, atAcme.ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: beta.ID},
		connect.CodePermissionDenied, refusal.CallerOtherTenant)
	unchanged("two calls of a member")

	// As an admin without the duty he reads who the people are, and changes no rule.
	doorsGivesRole(doorsAt(alices, acme), bob, identity.RoleAdmin, identity.DutyPeople, identity.DutyDomains, identity.DutyNonHuman)
	roles[bob.ID] = identity.RoleAdmin
	atAcme = doorsAt(bobs, acme)
	Equal(t, "people an admin of people reads", doorsRoles(atAcme), roles)
	Refused(w, atAcme.SetTenantRule, stricter(acme.ID), connect.CodePermissionDenied, refusal.CallerTenantDuty)
	unchanged("a call of an admin without the duty")

	// With every duty he changes it, once he proved who he is just now.
	doorsGivesRole(doorsAt(alices, acme), bob, identity.RoleAdmin)
	atAcme = doorsAt(bobs, acme)
	w.Pass(time.Hour)
	Refused(w, atAcme.ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: acme.ID}, connect.CodeUnauthenticated, refusal.TokenExpired)
	atAcme = bobs.Enter(acme)
	old := Refused(w, atAcme.SetTenantRule, stricter(acme.ID), connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
	Asks(t, old.Steps(), pb.Way_WAY_PASSKEY)
	unchanged("a call with a sign-in of an hour ago")
	bobs.Recently()
	saved := Do(w, atAcme.SetTenantRule, stricter(acme.ID))
	Equal(t, "that the rule was saved", saved.GetSaved(), true)
	Equal(t, "what the rule asks of members", saved.GetRule().GetMembers().GetTwoSteps(), true)
	Equal(t, "the version of the rule", saved.GetRule().GetVersion(), rule.GetVersion()+1)

	// A suspended company answers its own people as if it were not there, and everybody else as before.
	Do(w, w.Staffed().AdminSuspendTenant, &pb.AdminSuspendTenantRequest{
		ProjectId: w.Product.ID, TenantId: acme.ID, Reason: "An invoice is open",
	})
	Refused(w, atAcme.ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: acme.ID}, connect.CodeUnauthenticated, refusal.TokenTenantRejected)
	Refused(w, atAcme.SetTenantRule, stricter(acme.ID), connect.CodeUnauthenticated, refusal.TokenTenantRejected)
	bobs.CannotEnter(acme, refusal.TenantNotMember)
	atBeta = bobs.Enter(beta)
	changeSuspended, readSuspended := refusedBoth(atBeta.Client, acme.ID, refusal.CallerOtherTenant)
	if !change.Alike(changeSuspended) || !read.Alike(readSuspended) {
		t.Errorf("Beta's admin is told that Acme is suspended: %v and %v", changeSuspended, change)
	}
	Do(w, w.Staffed().AdminRestoreTenant, &pb.AdminRestoreTenantRequest{
		ProjectId: w.Product.ID, TenantId: acme.ID, Reason: "The invoice is paid",
	})

	// Each company reads which calls about itself were refused: whose they were, by the address it knows them by, and
	// from where. A call with a token that nobody can be known by is in neither list, and neither is one for more proof.
	sent := []struct {
		company *Company
		reader  *Visit
		address string
		count   int
	}{
		{acme, doorsAt(alices, acme), "bob@acme.example", 9}, // Two of each kind of token, one without the duty, two while suspended.
		{beta, beta.Admin(), "bob@example.com", 1},
	}
	for i, to := range sent {
		lines := doorsAudit(to.reader, "call_refused")
		Equal(t, "refused calls in the list of "+to.company.Name, len(lines), to.count)
		other := sent[1-i]
		for _, line := range lines {
			Equal(t, "who was refused in "+to.company.Name, line.GetActorUserId(), bob.ID)
			Equal(t, "the address of who was refused in "+to.company.Name, line.GetActorAddress(), to.address)
			Equal(t, "where the call came from", line.GetIpAddress(), bobs.Network)
			Equal(t, "that a refused call did nothing", line.GetSuccess(), false)
			Equal(t, "whom a refused call names", line.GetTargetUserId(), "")
			for _, foreign := range []string{other.company.ID, other.company.Name, other.address} {
				if strings.Contains(inWords(line), foreign) {
					t.Errorf("the list of %s tells of the other company: %v", to.company.Name, line)
				}
			}
		}
	}
}

// TestAProductsCallsAskARoleInThatProduct sends one product's calls as somebody who only uses it and as the owner of
// another product. Using a product is no role in it.
func TestAProductsCallsAskARoleInThatProduct(t *testing.T) {
	t.Parallel()
	w := New(t)
	harbour, meadow := w.Product, w.Another("Meadow")
	alice := w.Person("alice@example.com")
	alices := alice.SignUp()
	key := alices.MakePasskey("Laptop")
	carol := w.Person("carol@example.com")
	carol.SignUp()

	const section = "ways"
	before := harbour.saved(section)
	unchanged := func(after string) {
		Equal(t, "Harbour's settings after "+after, harbour.saved(section), before)
	}
	read := func(projectID string) *pb.GetProjectSettingsRequest {
		return &pb.GetProjectSettingsRequest{ProjectId: projectID}
	}
	change := func(projectID string) *pb.UpdateProjectSettingsRequest {
		return &pb.UpdateProjectSettingsRequest{
			ProjectId: projectID, SettingsJson: `{"ways":{"companies":"none"}}`, ExpectedVersion: before.version,
		}
	}

	// Meadow's owner is nobody at Harbour, whether they name it or stand at its address.
	theirs := meadow.signedInOwner()
	Refused(w, theirs.GetProjectSettings, read(harbour.ID), connect.CodePermissionDenied, refusal.CallerNotOfProject)
	Refused(w, theirs.UpdateProjectSettings, change(harbour.ID), connect.CodePermissionDenied, refusal.CallerNotOfProject)
	unchanged("two calls by its id")
	there := w.client(harbour.Host, oneHeader("Authorization", "Bearer "+theirs.Access))
	Refused(w, there.GetProjectSettings, read(harbour.ID), connect.CodePermissionDenied, refusal.TokenProjectMismatch)
	Refused(w, there.UpdateProjectSettings, change(harbour.ID), connect.CodePermissionDenied, refusal.TokenProjectMismatch)
	unchanged("two calls on its address")

	// Alice uses Harbour, and that is no role in it.
	Refused(w, alices.GetProjectSettings, read(harbour.ID), connect.CodePermissionDenied, refusal.CallerProjectRole)
	Refused(w, alices.UpdateProjectSettings, change(harbour.ID), connect.CodePermissionDenied, refusal.CallerProjectRole)
	unchanged("two calls of somebody who uses it")

	// Its owner makes her an admin. The server asks with each call what she is today, and her next token says it too.
	asked := &pb.ListAuditEventsRequest{EventType: "user_role_changed"}
	Refused(w, alices.ListAuditEvents, asked, connect.CodePermissionDenied, refusal.CallerProjectRole)
	doorsSetsRole(harbour, alice, identity.RoleAdmin)
	changes := Do(w, alices.ListAuditEvents, asked).GetEvents()
	Equal(t, "changes of a role", len(changes), 1)
	alices.Renew()
	Equal(t, "the role in her token", harbour.Reads(alices.Access).Role, identity.RoleAdmin)

	// An admin of the product acts on its people. Its settings are changed from the console alone, by its owners.
	alices.Prove(key)
	for what, refused := range map[string]*Refusal{
		"reading":  doorsRefusal(w, alices.GetProjectSettings, read(harbour.ID)),
		"changing": doorsRefusal(w, alices.UpdateProjectSettings, change(harbour.ID)),
	} {
		Equal(t, "the answer to "+what+" the settings with a token of the product", refused.Code, connect.CodePermissionDenied)
	}
	unchanged("two calls of an admin from outside the console")

	// A change asks for a proof of just now.
	w.Pass(time.Hour)
	alices.Renew()
	lowered := &pb.UpdateUserRequest{UserId: carol.ID, Role: identity.RoleGuest}
	old := Refused(w, alices.UpdateUser, lowered, connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
	Asks(t, old.Steps(), pb.Way_WAY_PASSKEY)
	alices.Prove(key)
	Equal(t, "Carol's role", Do(w, alices.UpdateUser, lowered).GetUser().GetRole(), identity.RoleGuest)

	// A call that names no product is about none, and never about the one the caller has a role in.
	Refused(w, alices.UpdateProjectSettings, change(""), connect.CodeInvalidArgument, refusal.ProjectNotNamed)
	Equal(t, "the answer to reading the settings of no product", doorsRefusal(w, alices.GetProjectSettings, read("")).Code, connect.CodeInvalidArgument)
	Refused(w, harbour.signedInOwner().UpdateProjectSettings, change(""), connect.CodePermissionDenied, refusal.CallerProjectRole)
	unchanged("calls that name no product")

	// Lowered again, she is somebody who uses it.
	doorsSetsRole(harbour, alice, identity.RoleMember)
	alices.Renew()
	Refused(w, alices.ListAuditEvents, asked, connect.CodePermissionDenied, refusal.CallerProjectRole)
	Refused(w, alices.UpdateUser, &pb.UpdateUserRequest{UserId: carol.ID, Role: identity.RoleMember},
		connect.CodePermissionDenied, refusal.CallerProjectRole)
	unchanged("the calls of an admin who was lowered")

	// What she changed meanwhile is in the product's list once, with her as who changed it.
	hers := Do(w, harbour.Staff(identity.RoleAdmin).ListAuditEvents, &pb.ListAuditEventsRequest{
		EventType: "user_role_changed", ActorUserId: alice.ID,
	}).GetEvents()
	if len(hers) != 1 {
		t.Fatalf("the product's list has %d changes she made to a role, and must have 1: %v", len(hers), hers)
	}
	Equal(t, "whose role she changed", hers[0].GetTargetUserId(), carol.ID)
	Equal(t, "from where she changed it", hers[0].GetIpAddress(), alices.Network)
	var details map[string]string
	if err := json.Unmarshal([]byte(hers[0].GetDetails()), &details); err != nil {
		t.Fatalf("reading what was changed: %v", err)
	}
	Equal(t, "what she changed", details, map[string]string{"from": identity.RoleMember, "to": identity.RoleGuest})
}

// doorsAt is a device inside a company, with a proof new enough for any change there.
func doorsAt(d *Device, c *Company) *Visit {
	d.w.T.Helper()
	d.Recently()
	return d.Enter(c)
}

// doorsJoins gives somebody a place in a company by an invitation to one of their names. The service sends a name one
// code a minute, so one passes before they show it.
func doorsJoins(admin *Visit, d *Device, name string, inviting ...Inviting) *pb.TenantMembership {
	d.w.T.Helper()
	invitation := admin.Invite(name, inviting...)
	d.w.Pass(time.Minute)
	d.Renew()
	return d.Accept(invitation, d.Person.Code(name))
}

// doorsGivesRole gives somebody a role in a company, and an admin these duties, or all of them where none are named.
func doorsGivesRole(by *Visit, who *Person, role string, duties ...string) {
	by.w.T.Helper()
	place := Do(by.w, by.SetTenantMemberRole, &pb.SetTenantMemberRoleRequest{
		TenantId: by.Company.ID, UserId: who.ID, Role: role, Duties: duties,
	}).GetMembership()
	Equal(by.w.T, "the role somebody was given", place.GetRole(), role)
}

// doorsSetsRole gives somebody a role in a product, as its owner does from the console.
func doorsSetsRole(p *Product, who *Person, role string) {
	p.w.T.Helper()
	set := Do(p.w, p.signedInOwner().SetProjectUserRole, &pb.SetProjectUserRoleRequest{ProjectId: p.ID, UserId: who.ID, Role: role})
	Equal(p.w.T, "the role somebody has in the product", set.GetUser().GetRole(), role)
}

// doorsRoles is who is in a company and as what, by the id of their account.
func doorsRoles(admin *Visit) map[string]string {
	admin.w.T.Helper()
	roles := map[string]string{}
	for _, member := range Do(admin.w, admin.ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: admin.Company.ID}).GetMembers() {
		roles[member.GetUserId()] = member.GetRole()
	}
	return roles
}

// doorsAudit is every line of one type in a company's audit list, the newest first.
func doorsAudit(admin *Visit, kind string) []*pb.TenantAuditEvent {
	admin.w.T.Helper()
	return doorsListed(admin, &pb.ListTenantAuditEventsRequest{TenantId: admin.Company.ID, Type: kind})
}

// doorsRefusal makes a call that must be refused, for whoever compares its answer with another.
func doorsRefusal[Req, Res any](w *World, call Call[Req, Res], req *Req) *Refusal {
	w.T.Helper()
	res, refused := Try(w, call, req)
	if refused == nil {
		w.T.Fatalf("%T must be refused, and was answered: %s", req, inWords(res))
	}
	return refused
}
