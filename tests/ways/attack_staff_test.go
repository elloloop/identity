//go:build e2e

package ways

import (
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// attackMeter reads the numbers a service counts, as whoever watches it does.
type attackMeter struct {
	t      testing.TB
	reader *sdkmetric.ManualReader
}

// attackMetered starts one more service, with something else changed in it, and sends every call to that one from now
// on. What it counts is read from the meter.
func attackMetered(w *World, changes ...func(*identityserver.Options)) *attackMeter {
	w.T.Helper()
	m := &attackMeter{t: w.T, reader: sdkmetric.NewManualReader()}
	raceOnly(w, raceServer(w, func(o *identityserver.Options) {
		o.MeterProvider = sdkmetric.NewMeterProvider(sdkmetric.WithReader(m.reader))
		for _, change := range changes {
			change(o)
		}
	}))
	return m
}

// counted is how often something was counted under one name, where a label has this value.
func (m *attackMeter) counted(name, label, value string) int {
	m.t.Helper()
	var all metricdata.ResourceMetrics
	if err := m.reader.Collect(m.t.Context(), &all); err != nil {
		m.t.Fatalf("reading what the service counted: %v", err)
	}
	counted := 0
	for _, scope := range all.ScopeMetrics {
		for _, one := range scope.Metrics {
			sum, counts := one.Data.(metricdata.Sum[int64])
			if one.Name != name || !counts {
				continue
			}
			for _, point := range sum.DataPoints {
				if labelled, has := point.Attributes.Value(attribute.Key(label)); has && labelled.Emit() == value {
					counted += int(point.Value)
				}
			}
		}
	}
	return counted
}

// staffDid is how often the alert for one thing that staff do to a company was counted.
func (m *attackMeter) staffDid(what string) int {
	m.t.Helper()
	return m.counted("identity_staff_acts_total", "what", what)
}

// attackAdding are the calls by which the product's staff put somebody into a company.
var attackAdding = []string{"AdminAddTenantAdmin", "AdminAddTenantMember", "AdminRecoverTenantOwnership"}

// attackStaffed is a company, and one of the product's staff who wants somebody in it.
type attackStaffed struct {
	w     *World
	meter *attackMeter
	// Bob owns the company, alice is an admin of it with every duty, and fay is a member.
	acme       *Company
	alice, fay *Device
	// staff is an admin of the product, and so is colleague. Neither has a place at the company.
	staff, colleague *Device
	// names are Acme's things, by the field that names them.
	names attackNames
}

func newAttackStaffed(w *World) *attackStaffed {
	w.T.Helper()
	s := &attackStaffed{w: w, meter: attackMetered(w)}
	s.acme = w.Company("Acme", w.Person("bob@acme.example"), "acme.example", "acme-post.example")
	s.alice = attackMember(s.acme, "alice@acme.example", identity.RoleAdmin)
	s.fay = attackMember(s.acme, "fay@acme.example", identity.RoleMember)
	s.staff, s.colleague = w.Product.Staff(identity.RoleAdmin), w.Product.Staff(identity.RoleAdmin)
	s.names = attackNobodys().with(attackNamesOf(s.acme))
	return s
}

// bob is who founded the company and is its only owner.
func (s *attackStaffed) bob() *Person { return s.acme.Founder.Person }

// puts is the request of a call that puts somebody into a company, in a role where the call takes one.
func (s *attackStaffed) puts(call string, who *Person, c *Company, role, reason string) proto.Message {
	s.w.T.Helper()
	return attackRequest(s.w.T, call, attackNobodys().with(attackNames{
		"project_id": s.w.Product.ID, "tenant_id": c.ID, "user_id": who.ID, "role": role, "reason": reason,
	}))
}

// told checks how many letters with a reason each of these people has.
func (s *attackStaffed) told(when, reason string, letters int, people ...*Person) {
	s.w.T.Helper()
	for _, who := range people {
		Equal(s.w.T, when+", how many letters tell "+who.Names[0]+" why the staff did it",
			connectionToldThat(who, "staff_acted", reason), letters)
	}
}

// himself has one of the staff put themself into the company, and then a second account that has an address of theirs.
func (s *attackStaffed) himself() {
	s.w.T.Helper()
	const why = "I look into it myself"
	owner := s.w.Product.Staff(identity.RoleOwner)
	second := s.w.Product.Person(owner.Person.Names[0]).SignUp()
	for _, call := range attackAdding {
		attackerOn(s.staff, "one of the staff, for themself").isRefused(call, s.puts(call, s.staff.Person, s.acme, "", why),
			connect.CodePermissionDenied, refusal.CallerNamesThemself)
		attackerOn(owner, "an owner at the console, for their account of the product").isRefused(call,
			s.puts(call, second.Person, s.acme, "", why), connect.CodePermissionDenied, refusal.CallerNamesThemself)
	}
	admin := s.acme.Admin()
	for _, d := range []*Device{s.staff, second} {
		if admin.Place(d.Person) != nil {
			s.w.T.Errorf("%s put themself into %s", d.Person.Names[0], s.acme.Name)
		}
	}
	s.told("after staff who named themself", why, 0, s.bob(), s.alice.Person)
}

// callsEach makes every call about the company that the table does not open to staff. Each is refused, changes nothing,
// and is a line in the company's list.
func (s *attackStaffed) callsEach() {
	s.w.T.Helper()
	staff := attackerOn(s.staff, "one of the staff")
	calls := slices.DeleteFunc(attackCalls(s.w.T, identity.AskTenant), func(call string) bool { return identity.Asks[call].Staff })
	before := attackLines(s.w, s.acme.ID, "call_refused")
	attackChangesNothing(s.w, "one of the staff who called everything about a company", []string{s.acme.ID, s.bob().ID}, func() {
		for _, call := range calls {
			staff.isRefused(call, attackRequest(s.w.T, call, s.names), connect.CodePermissionDenied, refusal.CallerOtherTenant)
		}
	})
	after := attackLines(s.w, s.acme.ID, "call_refused")
	for _, call := range calls {
		Equal(s.w.T, "how many lines Acme has of a refused "+call, after[call]-before[call], 1)
	}
}

// withoutTwoSteps has the staff's admin make every call that staff may make about a company, an hour after they proved
// who they are.
func (s *attackStaffed) withoutTwoSteps() {
	s.w.T.Helper()
	const why = "They asked us to"
	names := s.names.with(attackNames{"reason": why})
	calls := slices.DeleteFunc(attackCalls(s.w.T, identity.AskTenant), func(call string) bool { return !identity.Asks[call].Staff })
	if len(calls) == 0 {
		s.w.T.Fatal("the table opens no call about a company to staff, so nothing would be tried")
	}
	s.w.Pass(time.Hour)
	s.staff.Renew()
	staff := attackerOn(s.staff, "one of the staff, an hour after they signed in")
	attackChangesNothing(s.w, "one of the staff with an old proof", []string{s.acme.ID, s.colleague.Person.ID}, func() {
		for _, call := range calls {
			refused := staff.isRefused(call, attackRequest(s.w.T, call, names), connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
			Asks(s.w.T, refused.Steps(), pb.Way_WAY_PASSKEY)
		}
		for _, call := range attackAdding {
			refused := staff.isRefused(call, s.puts(call, s.colleague.Person, s.acme, "", why),
				connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
			Asks(s.w.T, refused.Steps(), pb.Way_WAY_PASSKEY)
		}
	})
	s.told("after staff without two steps", why, 0, s.bob(), s.alice.Person)
}

// addsColleague adds a colleague: without a reason, which is refused, and then with one. The company's owner and its
// admins have a letter before the colleague enters, and its list says why and that it was the staff.
func (s *attackStaffed) addsColleague() {
	s.w.T.Helper()
	const why = "They asked us to look at their mail"
	s.staff.Recently()
	staff := attackerOn(s.staff, "one of the staff who gives no reason")
	for _, call := range attackAdding {
		for _, none := range []string{"", " \t"} {
			staff.isRefused(call, s.puts(call, s.colleague.Person, s.acme, "", none), connect.CodeInvalidArgument, refusal.CallReasonInvalid)
		}
	}
	counted := s.meter.staffDid("member_added")

	added := Do(s.w, s.staff.AdminAddTenantMember, &pb.AdminAddTenantMemberRequest{
		ProjectId: s.w.Product.ID, TenantId: s.acme.ID, UserId: s.colleague.Person.ID, Reason: why,
	}).GetMembership()
	Equal(s.w.T, "what staff add somebody as", added.GetRole(), identity.RoleMember)
	s.w.Settle()
	s.told("before a colleague enters", why, 1, s.bob(), s.alice.Person)
	s.told("before a colleague enters", why, 0, s.fay.Person)
	Equal(s.w.T, "how many letters tell the colleague of the place", connectionTold(s.colleague.Person, "place_given"), 1)
	Equal(s.w.T, "how often the alert was counted", s.meter.staffDid("member_added")-counted, 1)
	s.colleague.Enter(s.acme)
	s.acme.Admin().Audited("staff_change", s.colleague.Person, func(line *pb.TenantAuditEvent) {
		Equal(s.w.T, "why the colleague was added", line.GetGivenReason(), why)
		Equal(s.w.T, "who added the colleague, as Acme reads it", line.GetActorAddress(), staffActor)
	})
}

// whileNoMailLeaves adds somebody while the relay takes no mail. The change stands and is counted at once, and the
// letters go when the relay works again.
func (s *attackStaffed) whileNoMailLeaves() {
	s.w.T.Helper()
	const why = "They wrote to us from another address"
	nia := s.w.Person("nia@example.com").SignUp()
	s.staff.Recently()
	counted := s.meter.staffDid("member_added")
	s.w.Post.Is(Failing)
	Do(s.w, s.staff.AdminAddTenantMember, &pb.AdminAddTenantMemberRequest{
		ProjectId: s.w.Product.ID, TenantId: s.acme.ID, UserId: nia.Person.ID, Reason: why,
	})
	s.w.Settle()
	s.told("while the relay takes no mail", why, 0, s.bob(), s.alice.Person)
	Equal(s.w.T, "the place of somebody the staff added while the relay took no mail",
		s.acme.Admin().Place(nia.Person).GetStatus(), "active")
	Equal(s.w.T, "how often the alert was counted while the relay took no mail", s.meter.staffDid("member_added")-counted, 1)

	s.w.Post.Is(Well)
	s.w.Pass(time.Hour)
	s.told("once the relay works again", why, 1, s.bob(), s.alice.Person)
	Equal(s.w.T, "how many letters tell somebody of a place they were given meanwhile", connectionTold(nia.Person, "place_given"), 1)
}

// takesOver has the staff's admin, and the credential of the product's own service, name a friend for a company that
// somebody governs. Both are refused, and everybody at the company is what they were.
func (s *attackStaffed) takesOver(c *Company, friend *Person, while string) {
	s.w.T.Helper()
	s.staff.Recently()
	both := []attacker{
		attackerOn(s.staff, "one of the staff, "+while),
		{w: s.w, who: "the product's own service, " + while, calls: s.w.Product.Service("tenant_operator")},
	}
	attackChangesNothing(s.w, "naming a friend "+while, []string{c.ID, friend.ID}, func() {
		for _, whoever := range both {
			for _, role := range []string{"", identity.RoleOwner, identity.RoleAdmin} {
				whoever.isRefused("AdminAddTenantAdmin", s.puts("AdminAddTenantAdmin", friend, c, role, "Their owner is away"),
					connect.CodeFailedPrecondition, refusal.StaffTenantGoverned)
			}
			whoever.isRefused("AdminRecoverTenantOwnership", s.puts("AdminRecoverTenantOwnership", friend, c, "", "Their owner is away"),
				connect.CodeFailedPrecondition, refusal.StaffTenantGoverned)
		}
	})
}

// lowers has the staff make the owner less than an owner. Only the host's own staff may do that, and never to the last
// owner.
func (s *attackStaffed) lowers() {
	s.w.T.Helper()
	s.staff.Recently()
	staff := attackerOn(s.staff, "one of the staff")
	host := attacker{w: s.w, who: "one of the host's staff", calls: s.w.Staffed()}
	service := attacker{w: s.w, who: "the product's own service", calls: s.w.Product.Service("tenant_operator")}
	lower := s.puts("AdminAddTenantAdmin", s.bob(), s.acme, identity.RoleAdmin, "They want somebody else")
	attackChangesNothing(s.w, "lowering an owner", []string{s.acme.ID, s.bob().ID}, func() {
		staff.isRefused("SetTenantMemberRole", &pb.SetTenantMemberRoleRequest{
			TenantId: s.acme.ID, UserId: s.bob().ID, Role: identity.RoleMember,
		}, connect.CodePermissionDenied, refusal.CallerOtherTenant)
		for _, whoever := range []attacker{staff, service} {
			whoever.isRefused("AdminAddTenantAdmin", lower, connect.CodeFailedPrecondition, refusal.StaffTenantGoverned)
		}
		host.isRefused("AdminAddTenantAdmin", lower, connect.CodeFailedPrecondition, refusal.MemberLastOwner)
	})
}

// whileItsSignInIsGone names a friend for a company whose owner comes in by the company's own sign-in alone, and that
// one does not answer. The owner has an account, so they are asked and not replaced.
func (s *attackStaffed) whileItsSignInIsGone(friend *Person) {
	s.w.T.Helper()
	beta := s.w.Company("Beta", s.w.Person("olga@beta.example"), "beta.example")
	own := beta.Admin().OwnSignIn(false)
	beta.Admin().SetRule(Members(Ways(pb.Way_WAY_COMPANY)), connectionPast(beta.Founder.Person))
	own.Server.Is(Gone)
	s.takesOver(beta, friend, "while the company's own sign-in is gone")
}

// switchedOff has the staff switch the owner's account off and name a friend. While an admin can sign in, that admin
// decides. Once the staff switched off everybody who governs the company, it is done, and it cannot be done in secret:
// the friend's letters, the line and the alert say who did it and why.
func (s *attackStaffed) switchedOff(friend *Device) {
	s.w.T.Helper()
	const why = "Nobody there can sign in"
	s.staff.Recently()
	Do(s.w, s.staff.DeactivateUser, &pb.DeactivateUserRequest{UserId: s.bob().ID, Reason: "Somebody else has the mailbox"})
	s.takesOver(s.acme, friend.Person, "after switching the owner off")

	Do(s.w, s.staff.DeactivateUser, &pb.DeactivateUserRequest{UserId: s.alice.Person.ID, Reason: "Somebody else has the mailbox"})
	counted := s.meter.staffDid("owner_appointed")
	place := Do(s.w, s.staff.AdminRecoverTenantOwnership, &pb.AdminRecoverTenantOwnershipRequest{
		ProjectId: s.w.Product.ID, TenantId: s.acme.ID, UserId: friend.Person.ID, Reason: why,
	}).GetMembership()
	Equal(s.w.T, "as what somebody is named for a company nobody governs", place.GetRole(), identity.RoleOwner)
	s.w.Settle()
	s.told("after an owner was named", why, 1, friend.Person)
	Equal(s.w.T, "how many letters tell the new owner of the place", connectionTold(friend.Person, "place_given"), 1)
	Equal(s.w.T, "how often the alert was counted", s.meter.staffDid("owner_appointed")-counted, 1)
	attackEnters(friend, s.acme).Audited("owner_appointed", friend.Person, func(line *pb.TenantAuditEvent) {
		Equal(s.w.T, "why an owner was named", line.GetGivenReason(), why)
		Equal(s.w.T, "who named an owner, as Acme reads it", line.GetActorAddress(), staffActor)
	})
}
