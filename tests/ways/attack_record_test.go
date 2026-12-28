//go:build e2e

package ways

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// attackKinds are the calls that change something at a company, and the kind of line that each leaves in its audit
// list.
var attackKinds = map[string]string{
	"AddNonHumanIdentityTenantMember": "member_changed",
	"AdminAddTenantAdmin":             "owner_appointed",
	"AdminAddTenantMember":            "staff_change",
	"AdminCreateTenant":               "tenant_created",
	"AdminRecoverTenantOwnership":     "owner_appointed",
	"AdminRestoreTenant":              "tenant_restored",
	"AdminSuspendTenant":              "tenant_suspended",
	"ChangeTenantGroupMembers":        "group_changed",
	"CreateDomain":                    "domain_changed",
	"CreateTenantInvitation":          "member_changed",
	"CreateTenantInvitations":         "member_changed",
	"EndTenantPrograms":               "program_ended",
	"EndTenantVisits":                 "member_changed",
	"FreeAddress":                     "address_kept",
	"GiveAddress":                     "address_given",
	"KeepAddress":                     "address_kept",
	"ReleaseAccount":                  "account_released",
	"RemoveAttachedLogin":             "attached_removed",
	"RemoveDomain":                    "domain_changed",
	"RemoveSignInConnection":          "connection_changed",
	"RemoveTenantApp":                 "app_changed",
	"RemoveTenantGroup":               "group_changed",
	"RemoveTenantMember":              "member_changed",
	"ResetManagedAccount":             "member_changed",
	"RestoreTenantMember":             "member_changed",
	"RevokeDirectoryToken":            "directory_changed",
	"RevokeTenantInvitation":          "member_changed",
	"RotateDirectoryToken":            "directory_changed",
	"SetDirectory":                    "directory_changed",
	"SetDomainAlias":                  "domain_changed",
	"SetDomainJoin":                   "domain_join_set",
	"SetDomainMailboxes":              "domain_changed",
	"SetMembershipEnd":                "member_changed",
	"SetSignInConnection":             "connection_changed",
	"SetTenantApp":                    "app_changed",
	"SetTenantGroup":                  "group_changed",
	"SetTenantLook":                   "look_changed",
	"SetTenantMemberRole":             "member_changed",
	"SetTenantProgram":                "program_decided",
	"SetTenantRule":                   "rule_changed",
	"SuspendTenantMember":             "member_changed",
	"TakeBackAddress":                 "address_taken_back",
	"TransferTenantOwnership":         "tenant_ownership_transferred",
	"VerifyDomain":                    "domain_changed",
}

// attackRecorded are the calls of the table that change something at a company, each with a request that works. It fails
// for one that attackKinds does not know, so a new call is in the audit list from its first day.
func attackRecorded(t *testing.T) map[string]raceCall {
	t.Helper()
	sends := raceCalls(t)
	sends["FreeAddress"] = raceCall{ready: attackFrees}
	calls := map[string]raceCall{}
	for call, rule := range identity.Asks {
		if rule.Held || rule.Ask != identity.AskTenant && rule.Credential != "tenant_operator" {
			continue
		}
		send, made := sends[call]
		if attackKinds[call] == "" || !made {
			t.Errorf("%s changes something at a company, and nobody says which line it leaves or has a request for it", call)
			continue
		}
		calls[call] = send
	}
	for call := range attackKinds {
		if _, walked := calls[call]; !walked {
			t.Errorf("%s is said to leave a line at a company, and is no call that changes something there", call)
		}
	}
	return calls
}

// attackFrees lets an address be given again that a company kept for nobody.
func attackFrees(w *World) raceSend {
	c := raceAcme(w)
	Do(w, c.Admin().KeepAddress, &pb.KeepAddressRequest{TenantId: c.ID, Address: "support@acme.example"})
	return raceIn(c, &pb.FreeAddressRequest{TenantId: c.ID, Address: "support@acme.example"})
}

// attackLine is one line of the audit list, as it is kept.
type attackLine struct {
	Tenant, Kind, Actor, Address, Target, Network, Agent string
	Success                                              bool
	Details                                              string
	AtMs                                                 int64
}

// attackAuditList is the whole audit list, by the id of each line.
func attackAuditList(w *World) map[string]attackLine {
	w.T.Helper()
	list := map[string]attackLine{}
	w.Database.ask(func(ctx context.Context, conn *pgx.Conn) error {
		rows, err := conn.Query(ctx, `
			SELECT id, tenant_id, event_type, actor, actor_address, target, ip_address, user_agent, success, details::text,
			       occurred_at_ms
			FROM audit_events`)
		if err != nil {
			return fmt.Errorf("read the audit list: %w", err)
		}
		var id string
		var l attackLine
		into := []any{&id, &l.Tenant, &l.Kind, &l.Actor, &l.Address, &l.Target, &l.Network, &l.Agent, &l.Success, &l.Details, &l.AtMs}
		_, err = pgx.ForEachRow(rows, into, func() error {
			list[id] = l
			return nil
		})
		if err != nil {
			return fmt.Errorf("read the audit list: %w", err)
		}
		return nil
	})
	return list
}

// attackLinesSince are the lines that are new, those of one moment in the order of their kinds. It fails where one that
// was there before is gone, or says something else now.
func attackLinesSince(w *World, before map[string]attackLine) []attackLine {
	w.T.Helper()
	now := attackAuditList(w)
	for id, was := range before {
		is, there := now[id]
		switch {
		case !there:
			w.T.Errorf("the line %q about %s is gone from the audit list", was.Kind, was.Target)
		case is != was:
			w.T.Errorf("the line %q about %s was changed: it said %+v, and says %+v", was.Kind, was.Target, was, is)
		}
		delete(now, id)
	}
	return slices.SortedFunc(maps.Values(now), func(a, b attackLine) int {
		if a.AtMs != b.AtMs {
			return int(a.AtMs - b.AtMs)
		}
		return strings.Compare(a.Kind+a.Target, b.Kind+b.Target)
	})
}

// says is one of the details of a line.
func (l attackLine) says(t testing.TB, detail string) string {
	t.Helper()
	var details map[string]any
	if err := json.Unmarshal([]byte(l.Details), &details); err != nil {
		t.Fatalf("reading the details of the line %q: %v", l.Kind, err)
	}
	text, _ := details[detail].(string)
	return text
}

// attackLineFails makes the database refuse every new line of one kind in the audit list, until mend is called.
func attackLineFails(w *World, kind string) (mend func()) {
	w.T.Helper()
	run := func(statement string) {
		w.T.Helper()
		w.Database.ask(func(ctx context.Context, conn *pgx.Conn) error {
			_, err := conn.Exec(ctx, statement)
			return err
		})
	}
	run(`CREATE FUNCTION attack_no_line() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'this line is refused'; END $$`)
	run(`CREATE TRIGGER attack_no_line BEFORE INSERT ON audit_events
		FOR EACH ROW WHEN (NEW.event_type = '` + kind + `') EXECUTE FUNCTION attack_no_line()`)
	return func() {
		w.T.Helper()
		run(`DROP FUNCTION attack_no_line() CASCADE`)
	}
}

// attackRecord is one call that changes something at a company, and what its audit list must say of it.
type attackRecord struct {
	w    *World
	call string
	kind string
	send raceSend
	// company is empty where the call makes one.
	company string
}

func newAttackRecord(t *testing.T, call string, sent raceCall) *attackRecord {
	t.Helper()
	w := New(t, sent.needs...)
	r := &attackRecord{w: w, call: call, kind: attackKinds[call], send: sent.ready(w)}
	if tenant := r.send.req.ProtoReflect().Descriptor().Fields().ByName("tenant_id"); tenant != nil {
		r.company = r.send.req.ProtoReflect().Get(tenant).String()
	}
	return r
}

// byStaff says whether the call is one of the product's staff.
func (r *attackRecord) byStaff() bool { return identity.Asks[r.call].Ask != identity.AskTenant }

// refused makes the call as somebody who is nobody there. The company reads that they tried, and what became of it, and
// not by which address they go elsewhere.
func (r *attackRecord) refused() {
	w := r.w
	w.T.Helper()
	d := w.Person("mallory@example.net").SignUp()
	why, tenant := refusal.CallerOtherTenant, r.company
	if r.byStaff() {
		// Whoever is none of the staff is refused before the company they name is looked at: the line is the project's.
		why, tenant = refusal.CallerProjectRole, ""
	}
	before := attackAuditList(w)
	attackerOn(d, "somebody who is nobody there").isRefused(r.call, r.send.req, connect.CodePermissionDenied, why)
	Equal(w.T, "the lines about a call that was refused", attackLinesSince(w, before), []attackLine{{
		Tenant: tenant, Kind: "call_refused", Actor: d.Person.ID, Target: r.call, Network: d.Network, Agent: d.Name,
		Details: `{"reason": "` + string(why) + `"}`, AtMs: w.Clock.Now().UnixMilli(),
	}})
}

// attackNoneMade says whether an answer is one that says of each of many rows that nothing came of it.
func attackNoneMade(answer proto.Message) bool {
	many, is := answer.(*pb.CreateTenantInvitationsResponse)
	return is && !slices.ContainsFunc(many.GetResults(), func(row *pb.TenantInvitationResult) bool {
		return row.GetMade() != nil || row.GetCode() == ""
	})
}

// unwritten makes the call as whoever may, while the line of it cannot be written. Nothing must have come of it.
func (r *attackRecord) unwritten() {
	w := r.w
	w.T.Helper()
	whoever := attacker{w: w, who: "whoever may", calls: r.send.who()}
	w.Settle()
	rows, told := raceRowsOf(w), raceToldAll(w)
	mend := attackLineFails(w, r.kind)
	answer, refused := whoever.tries(r.call, r.send.req)
	mend()
	w.Settle()
	if refused == nil && !attackNoneMade(answer) {
		w.T.Errorf("%s was answered, and its line in the audit list could not be written", r.call)
		return
	}
	said := inWords(answer)
	if refused != nil {
		said = refused.Says
		if refused.Code != connect.CodeInternal && refused.Code != connect.CodeUnavailable {
			w.T.Errorf("%s whose line could not be written was refused with %v (%s): %s", r.call, refused.Code, refused.Reason, refused.Says)
		}
	}
	if strings.Contains(said, "this line is refused") {
		w.T.Errorf("%s tells its caller what the database said: %q", r.call, said)
	}
	changed := raceRowsOf(w).since(rows)
	delete(changed, "audit_events") // An operator's call has a line of its own before it runs.
	if r.call == "CreateDomain" || r.call == "VerifyDomain" {
		delete(changed, "domain_attempts") // Each try is counted, or a try that fails would be free.
	}
	Equal(w.T, "what "+r.call+" changed without a line", changed, map[string]string{})
	Equal(w.T, "what became known of "+r.call+" without a line", raceMore(raceToldAll(w), told), map[string]int{})
}

// written makes the call as whoever may. Its lines say who did it, from where and when.
func (r *attackRecord) written() {
	w := r.w
	w.T.Helper()
	w.Pass(codeEvery) // Its line is the newest, and nothing was sent just before.
	calls := r.send.who()
	w.Settle()
	before := attackAuditList(w)
	answer, refused := attacker{w: w, who: "whoever may", calls: calls}.tries(r.call, r.send.req)
	if refused != nil {
		w.T.Fatalf("the request of %s has to work, and was refused with %v (%s): %s", r.call, refused.Code, refused.Reason, refused.Says)
	}
	want := r.sender()
	want.Tenant, want.Kind, want.Success, want.AtMs = r.company, r.kind, true, w.Clock.Now().UnixMilli()
	if made, makes := answer.(*pb.AdminCreateTenantResponse); makes {
		want.Tenant = made.GetTenantId()
	}
	w.Settle()
	lines := slices.DeleteFunc(attackLinesSince(w, before), func(l attackLine) bool { return l.Kind != r.kind })
	if len(lines) == 0 {
		w.T.Fatalf("%s left no line %q in the audit list", r.call, r.kind)
	}
	for _, line := range lines {
		if line.Target == "" {
			w.T.Errorf("the line %q of %s does not say what it is about", r.kind, r.call)
		}
		line.Target, line.Details = "", ""
		Equal(w.T, "who, when and from where, in the line of "+r.call, line, want)
	}
	if !r.byStaff() {
		r.read(want)
	}
	attackEndsSaid(w)
}

// sender is who makes the call as it should be made, as its line has to name them. The company never learns who of the
// staff it was, so the address in the line says no more than that. Its owner is named by the address they came in by.
func (r *attackRecord) sender() attackLine {
	w := r.w
	w.T.Helper()
	if r.byStaff() {
		admin := w.hosting().admin
		return attackLine{Actor: admin.Person.ID, Address: staffActor, Network: admin.Network, Agent: admin.Name}
	}
	for _, line := range attackAuditList(w) {
		if line.Tenant == r.company && line.Kind == "entered" && line.Address == "alice@acme.example" {
			return attackLine{Actor: line.Actor, Address: line.Address, Network: line.Network, Agent: line.Agent}
		}
	}
	w.T.Fatal("the audit list does not say that the owner of Acme ever came in")
	return attackLine{}
}

// read is the owner of the company looking the newest line up.
func (r *attackRecord) read(want attackLine) {
	w := r.w
	w.T.Helper()
	page := &pb.ListTenantAuditEventsRequest{TenantId: r.company, Type: r.kind, Limit: 1}
	lines := Do(w, r.send.who().ListTenantAuditEvents, page).GetEvents()
	if len(lines) != 1 {
		w.T.Fatalf("the owner of Acme reads %d lines %q after %s, and asked for the newest", len(lines), r.kind, r.call)
	}
	Equal(w.T, "what the owner of Acme reads after "+r.call,
		attackLine{
			Tenant: r.company, Kind: lines[0].GetType(), Actor: lines[0].GetActorUserId(), Address: lines[0].GetActorAddress(),
			Network: lines[0].GetIpAddress(), Agent: want.Agent, Success: lines[0].GetSuccess(), AtMs: lines[0].GetAt().AsTime().UnixMilli(),
		}, want)
}

// attackBefore changes what somebody is at a company. The line says what they were before.
func attackBefore(t *testing.T) {
	w := New(t)
	acme := raceAcme(w)
	dana := attackMember(acme, "dana@example.com", identity.RoleAdmin, identity.DutyPeople)
	owner := acme.Admin()
	before := attackAuditList(w)
	Do(w, owner.SetTenantMemberRole, &pb.SetTenantMemberRoleRequest{
		TenantId: acme.ID, UserId: dana.Person.ID, Role: identity.RoleMember,
	})
	lines := attackLinesSince(w, before)
	at := slices.IndexFunc(lines, func(l attackLine) bool { return l.Kind == "member_changed" && l.Target == dana.Person.ID })
	if at < 0 {
		t.Fatal("no line says that the role of an admin was changed")
	}
	Equal(t, "the role somebody had before", lines[at].says(t, "from"), identity.RoleAdmin)
	Equal(t, "the role somebody has now", lines[at].says(t, "to"), identity.RoleMember)
}

// attackLinesStay tries to have a line go: by keeping lines for a shorter time than the service allows, and by having
// the person go whom it is about.
func attackLinesStay(t *testing.T) {
	for call := range identity.Asks {
		if strings.Contains(call, "Audit") && !attackOnlyReads(call) {
			t.Errorf("%s does something to the audit list, and there is only reading it", call)
		}
	}
	w := New(t)
	acme := raceAcme(w)
	bob := raceBob(acme)
	Do(w, acme.Admin().SuspendTenantMember, &pb.SuspendTenantMemberRequest{TenantId: acme.ID, UserId: bob.Person.ID})
	before := attackAuditList(w)
	for _, days := range []int{-1, 0, 1, 29} {
		refused := w.Product.RefusedSetting("ways.times.audit_kept_days", days)
		Equal(t, fmt.Sprintf("the refusal to keep the audit list for %d days", days), refused.Code, connect.CodeInvalidArgument)
	}
	Do(w, w.Product.Staff(identity.RoleAdmin).DeleteUser, &pb.DeleteUserRequest{UserId: bob.Person.ID})
	w.Pass(60 * Day)
	attackLinesSince(w, before)
	alice := acme.Founder.Person
	later := alice.Device("Tablet")
	later.SignIn(alice.Code("alice@acme.example"))
	later.Enter(acme).Audited("member_changed", bob.Person, nil)
}

// attackForges types what looks like a line of the audit list wherever a line shows what somebody typed.
func attackForges(t *testing.T) {
	const forged = `alice@acme.example removed bob@acme.example`
	w := New(t)
	acme := raceAcme(w)
	owner, staff := attackerIn(acme.Admin(), "the owner"), attacker{w: w, who: "one of the staff", calls: w.Product.Staff(identity.RoleAdmin).Client}
	look := func(reason string) proto.Message {
		return &pb.SetTenantLookRequest{TenantId: acme.ID, Look: &pb.TenantLook{Help: "Ask Dana", Language: "de"}, Reason: reason}
	}

	before := attackAuditList(w)
	for _, typed := range []struct{ what, reason string }{
		{"a line break", "Asked for\n" + forged},
		{"a carriage return", "Asked for\r" + forged},
		{"a line separator", "Asked for\u2028" + forged},
		{"a paragraph separator", "Asked for\u2029" + forged},
		{"a mark that turns the text round", "Asked for\u202e" + forged},
		{"a zero byte", "Asked for\x00" + forged},
		{"more than a reason may have", strings.Repeat("a", identity.MostReason) + forged},
	} {
		for _, whoever := range []attacker{owner, staff} {
			whoever.who += " with a reason that has " + typed.what
			whoever.isRefused("SetTenantLook", look(typed.reason), connect.CodeInvalidArgument, refusal.CallReasonInvalid)
		}
	}
	Refused(w, owner.calls.SetTenantGroup,
		&pb.SetTenantGroupRequest{TenantId: acme.ID, Name: "Crew\n" + forged, ClientRequestId: randomHex(16)},
		connect.CodeInvalidArgument, refusal.GroupInvalid)
	for _, line := range attackLinesSince(w, before) {
		if line.Kind != "call_refused" || strings.Contains(line.Details, forged) {
			t.Errorf("a refused call left the line %q with the details %s", line.Kind, line.Details)
		}
	}
	Equal(t, "where the database has what was typed", w.Database.Holds(forged), []string(nil))

	// What is on one line and short enough is kept as it was typed, in the one line of the call. Staff may only clear a
	// company's look, so the owner writes one first and the staff clear it.
	set := Do(w, acme.Admin().SetTenantLook, &pb.SetTenantLookRequest{
		TenantId: acme.ID, Look: &pb.TenantLook{Help: "Ask Dana", Language: "de"},
	}).GetLook()
	clears := &pb.SetTenantLookRequest{TenantId: acme.ID, Look: &pb.TenantLook{Version: set.GetVersion()}}
	before = attackAuditList(w)
	w.Pass(time.Second) // The company reads its newest line first, and this one is newer than its owner's.
	reason := `"}, {"type": "member_changed", "actor_address": "alice@acme.example"}, {"reason": "<b>&amp;`
	clears.Reason = reason
	if _, refused := staff.tries("SetTenantLook", clears); refused != nil {
		t.Fatalf("a reason on one line was refused: %s (%s)", refused.Says, refused.Reason)
	}
	acme.Admin().Audited("look_changed", nil, func(line *pb.TenantAuditEvent) {
		Equal(t, "the reason the company reads", line.GetGivenReason(), reason)
	})
	changes := 0
	for _, line := range attackLinesSince(w, before) {
		switch line.Kind {
		case "look_changed":
			changes++
			Equal(t, "the reason in the line", line.says(t, "reason"), reason)
		case "member_changed":
			t.Error("a reason that looks like a line became one")
		}
	}
	Equal(t, "how many lines say that the look was changed", changes, 1)
	attackForgesUserAgent(acme)
}

// attackForgesUserAgent calls itself what looks like the end of a line, and goes on for longer than any program's name.
func attackForgesUserAgent(acme *Company) {
	w := acme.w
	w.T.Helper()
	mallory := w.Person("mallory@example.net")
	mallory.SignUp()
	w.Pass(time.Minute)
	d := mallory.Device(`Browser"}, {"actor": "alice@acme.example` + strings.Repeat(" x", 4000))
	d.SignIn(mallory.Code("mallory@example.net"))
	before := attackAuditList(w)
	attackerOn(d, "somebody whose browser has a long name").isRefused("SuspendTenantMember",
		&pb.SuspendTenantMemberRequest{TenantId: acme.ID, UserId: acme.Founder.Person.ID},
		connect.CodePermissionDenied, refusal.CallerOtherTenant)
	lines := attackLinesSince(w, before)
	if len(lines) != 1 {
		w.T.Fatalf("one refused call left %d lines", len(lines))
	}
	const kept = 512
	Equal(w.T, "what a line keeps of the name of a browser", lines[0].Agent, d.Name[:kept])
}
