//go:build e2e

package ways

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/settings"
)

// raceRepeat is what becomes of a request that is sent a second time.
type raceRepeat int

const (
	// raceOnce does its work once. The second is told so, or answered as the first was.
	raceOnce raceRepeat = iota
	// racePromised is answered as the first was, and nothing is written for it.
	racePromised
	// raceAnew does a thing of its own each time it is sent, such as a new key or a new sign-in to begin.
	raceAnew
)

// raceSend is one request that works, and who sends it. Who that is, is asked before each sending, so a day later their
// session is one that may still change something.
type raceSend struct {
	who func() Client
	req proto.Message
}

// raceCall is what one call of the contract is sent twice with, and what the second may do.
type raceCall struct {
	again raceRepeat
	needs []Option
	// ready makes whatever the request is about.
	ready func(w *World) raceSend
	// differs are the fields of the answer that are another thing each time, such as a token.
	differs []string
	// adds are the tables that the second may write to as well, at most as much as the first did.
	adds []string
	// told is a code that tells this call's sender that it was done, where that is none of raceTells.
	told connect.Code
	// late is why the same request is refused a day later, where it is not judged as the second was. With uses it is so
	// only where the answer was used.
	late refusal.Reason
	// uses uses what an answer gave, and returns what it was refused with, or nil. It is for a call that is answered again
	// a day later as long as nobody did, and that then takes back what it gave before.
	uses func(w *World, sends raceSend, answer proto.Message) *Refusal
	// tomorrow says that the same words a day later ask for another thing, such as a new code for the same address. What
	// they come to is not judged then.
	tomorrow bool
	// other puts something else in the request, for a call that knows a repeat by its request id: under the same id that
	// is no repeat.
	other func(inside proto.Message)
}

// raceTells are the codes a second request may be refused with. Each says that things are not as the request wants them:
// it is there, it is gone, it was done, or the proof it came with is spent.
var raceTells = []connect.Code{
	connect.CodeAlreadyExists, connect.CodeNotFound, connect.CodeFailedPrecondition, connect.CodeAborted,
	connect.CodeUnauthenticated, connect.CodePermissionDenied,
}

// raceReads are the calls that change nothing, so sending one twice needs no test. A new call is in this list or is sent
// twice below.
var raceReads = []string{
	"AdminDescribeProjectSettings", "AdminGetNonHumanIdentity", "AdminGetOIDCClient", "AdminGetProjectAssurance",
	"AdminGetProjectSCIMToken", "AdminGetServerSettings", "AdminGetTenant", "AdminListNativeProducts",
	"AdminListNonHumanIdentities", "AdminListNonHumanIdentityKeys", "AdminListNonHumanIdentitySessions",
	"AdminListOIDCClients", "AdminListPlatformAdmins", "AdminListProjectMembers", "AdminListProjectOAuthProviders",
	"AdminListProjectSecrets", "AdminListProjects", "AdminListResourceServers", "AdminListTenants",
	"AdminListWebhookSubscriptions", "CheckAppAccess", "CheckAppPassword", "CheckManagedAddresses", "CheckSender",
	"ClassifyAccounts", "DescribeProjectSettings", "ExportMyData", "FindWays", "GetCurrentUser", "GetDirectory",
	"GetGuardians", "GetIdentityVerificationStatus", "GetLook", "GetManagedChildAuthorization", "GetManagedChildProfile",
	"GetMessagePreview", "GetOIDCAuthorization", "GetProjectConfig",
	"GetProjectEmailDelivery", "GetProjectNonHumanIdentity", "GetProjectOIDCClient", "GetProjectSCIMToken",
	"GetProjectSettings", "GetProjectUser", "GetQrLoginSession", "GetTenantInvitation", "GetTenantRule", "GetUser",
	"ListAppPasswords", "ListAuditEvents", "ListGroupMembers", "ListGroups", "ListHelpRequests", "ListIdentifiers",
	"ListIncomingNonHumanIdentityTransfers", "ListJoinableTenants", "ListManagedChildren", "ListMessageKinds",
	"ListMyApps", "ListMyProjects", "ListMySessions", "ListMyTenants", "ListNonHumanIdentities",
	"ListNonHumanIdentityKeys", "ListNonHumanIdentitySessions",
	"ListPasskeys", "ListProjectAuthDomains", "ListProjectNonHumanIdentities", "ListProjectNonHumanIdentityKeys",
	"ListProjectNonHumanIdentitySessions", "ListProjectOIDCClients", "ListProjectResourceServers", "ListProjectSecrets",
	"ListProjectUsers", "ListProjectWebhookSubscriptions", "ListSignInConnections", "ListSurfaces", "ListTenantAddresses",
	"ListTenantApps", "ListTenantAuditEvents", "ListTenantDomains", "ListTenantInvitations", "ListTenantMembers",
	"ListUsers", "LookupUsers", "MatchTenantMemberPhones",
	"GetAskingProgram", "GetGuardianInvitation", "ListMyPrograms", "ListProgramServices", "ListProjectPrograms", "ListTenantGroupMembers",
	"ListTenantGroups", "ListTenantProgramGrants", "ListTenantPrograms",
}

// raceNotHere are the calls that no test here can make a request for that works, and why.
var raceNotHere = map[string]string{
	"CreateFirstPlatformAdmin": "it works once for a host, and every World begins with it",
	"IssueAssuranceToken":      "the maker of the device signs what it says, and nobody here can",
	"RefreshAssuranceToken":    "it goes on from a device that IssueAssuranceToken took in",
}

// raceCalls are all the calls that change something, each with a request that works.
func raceCalls(t *testing.T) map[string]raceCall {
	t.Helper()
	all := map[string]raceCall{}
	for _, calls := range []map[string]raceCall{
		raceDoorCalls(), raceOfficeCalls(), raceAccountCalls(), raceProofCalls(), raceArrivalCalls(), raceFamilyCalls(),
		raceNonHumanCalls(), raceProductCalls(), raceProgramCalls(), raceCrewCalls(),
	} {
		for name, call := range calls {
			if _, twice := all[name]; twice {
				t.Fatalf("%s is in two of the tables", name)
			}
			all[name] = call
		}
	}
	return all
}

// raceEveryCall fails for a call of the contract that is in none of the lists, or in more than one, and for a name in
// them that the contract does not have. A call that another one took the place of is judged by that one.
func raceEveryCall(t *testing.T, calls map[string]raceCall) {
	t.Helper()
	in := func(name string) (lists int) {
		if _, sent := calls[name]; sent {
			lists++
		}
		if _, left := raceNotHere[name]; left {
			lists++
		}
		if slices.Contains(raceReads, name) {
			lists++
		}
		return lists
	}
	for name, rule := range identity.Asks {
		if rule.As != "" {
			name = rule.As
		}
		if n := in(name); n != 1 {
			t.Errorf("%s is in %d of the lists here: say that it reads, or give it a request that works", name, n)
		}
	}
	known := func(name string) {
		if _, is := identity.Asks[name]; !is {
			t.Errorf("%s is no call of the contract", name)
		}
	}
	for name := range calls {
		known(name)
	}
	for name := range raceNotHere {
		known(name)
	}
	for _, name := range raceReads {
		known(name)
	}
}

// raceTokens are the fields of an answer that signs somebody in which are others each time.
var raceTokens = []string{"id_token", "access_token", "refresh_token"}

// raceSessions are the tables a sign-in writes to.
var raceSessions = []string{"sessions", "refresh_tokens", "session_proofs"}

// racePassword is a password that nobody had before.
func racePassword(w *World) string {
	password := "A long pass phrase: " + randomHex(8)
	w.secret("a password", password)
	return password
}

// raceFrom sends from somebody's own device, with a proof that is new enough to change their account.
func raceFrom(d *Device, req proto.Message) raceSend {
	return raceSend{req: req, who: func() Client {
		d.Recently()
		return d.Client
	}}
}

// raceIn sends as the owner of a company, from inside it.
func raceIn(c *Company, req proto.Message) raceSend {
	return raceSend{req: req, who: func() Client { return c.Admin().Client }}
}

// raceAs sends as whoever this client is, with what it holds. It is for a call that needs no session, or that ends the
// one it is made with.
func raceAs(c Client, req proto.Message) raceSend {
	return raceSend{req: req, who: func() Client { return c }}
}

// raceTaken is what sending a request came to: its answer or its refusal, and what it left behind.
type raceTaken struct {
	answer  proto.Message
	refused *Refusal
	// changed is what is another in each table, and grown by how many rows it grew.
	changed map[string]string
	grown   map[string]int
	// told is how many letters and events more there are, by their kind.
	told map[string]int
}

// raceTakes sends one request a number of times at the same moment, and returns what each came to. What was left behind
// is told of all of them together.
func raceTakes(w *World, call string, send raceSend, times int) []raceTaken {
	w.T.Helper()
	sends := attackCall(w.T, send.who(), call, nil)
	// Asking what was told may have the product's owner sign in again, so the rows are read after it.
	told := raceToldAll(w)
	rows := raceRowsOf(w)
	taken := AtOnce(w, times, func(int) raceTaken {
		req := send.req
		answer, refused := Try(w, sends, &req)
		if refused != nil {
			return raceTaken{refused: refused}
		}
		return raceTaken{answer: *answer}
	})
	w.Settle()
	now, known := raceRowsOf(w), raceMore(raceToldAll(w), told)
	for i := range taken {
		taken[i].changed, taken[i].grown, taken[i].told = now.since(rows), now.grown(rows), known
	}
	return taken
}

// raceSentTwice sends one request, the same once more when its answer is taken as lost, and the same a day later.
func raceSentTwice(t *testing.T, name string, call raceCall) raceTaken {
	t.Helper()
	w := New(t, append([]Option{Servers(2)}, call.needs...)...)
	send := call.ready(w)
	first := raceTakes(w, name, send, 1)[0]
	if first.refused != nil {
		t.Fatalf("the request of %s has to work, and was refused with %v (%s): %s",
			name, first.refused.Code, first.refused.Reason, first.refused.Says)
	}
	call.judges(w, name+" sent again after its answer was lost", first, raceTakes(w, name, send, 1)[0])
	call.isNoRepeat(w, name, send)

	// What answers a repeat is kept for as long as the project says, so this is the last minute of it.
	kept := settingOf(w.Product, "ways.times.request_kept_seconds", settings.DefaultWays().Times.RequestKeptSeconds)
	w.Pass(time.Duration(kept)*time.Second - time.Minute)
	if call.late != "" && call.uses == nil {
		later := raceTakes(w, name, send, 1)[0]
		if later.refused == nil || later.refused.Reason != call.late {
			t.Errorf("%s sent again a day later must be refused with %s, and came to %s", name, call.late, later)
		}
		if len(later.told) > 0 {
			t.Errorf("%s was refused a day later, and yet it was told of: %v", name, later.told)
		}
	} else if call.again != raceAnew && !call.tomorrow {
		call.judges(w, name+" sent again a day later", first, raceTakes(w, name, send, 1)[0])
	}
	if call.uses != nil {
		call.tookBack(w, name, send, first)
		raceLateOfUsed(t, name, call)
	}
	raceNothingBroke(w)
	return first
}

// tookBack fails the test where what the first answer gave is still good after the request was answered a day later.
func (c raceCall) tookBack(w *World, name string, send raceSend, first raceTaken) {
	w.T.Helper()
	if refused := c.uses(w, send, first.answer); refused == nil || refused.Reason != c.late {
		w.T.Errorf("what %s gave first was taken back a day later and must be refused with %s, and came to %s",
			name, c.late, raceTaken{refused: refused})
	}
}

// raceLateOfUsed sends one request, uses what the answer gave, and sends the same a day later. Two hold it then, so it is
// refused, and what the answer gave is over.
func raceLateOfUsed(t *testing.T, name string, call raceCall) {
	t.Helper()
	w := New(t, append([]Option{Servers(2)}, call.needs...)...)
	send := call.ready(w)
	first := raceTakes(w, name, send, 1)[0]
	if first.refused != nil {
		t.Fatalf("the request of %s has to work, and came to %s", name, first)
	}
	if refused := call.uses(w, send, first.answer); refused != nil {
		t.Fatalf("what %s gave has to work, and came to %s", name, raceTaken{refused: refused})
	}
	w.Pass(Day)
	later := raceTakes(w, name, send, 1)[0]
	if later.refused == nil || later.refused.Reason != call.late {
		t.Errorf("%s sent again a day after its answer was used must be refused with %s, and came to %s", name, call.late, later)
	}
	if refused := call.uses(w, send, first.answer); refused == nil || refused.Reason != refusal.SessionOver {
		t.Errorf("the session has to end where %s came again, and its token came to %s", name, raceTaken{refused: refused})
	}
	raceNothingBroke(w)
}

// raceSentAtOnce sends one request twice at the same moment, to two services, and compares what is there afterwards
// with what the request does alone.
func raceSentAtOnce(t *testing.T, name string, call raceCall, alone raceTaken) {
	t.Helper()
	w := New(t, append([]Option{Servers(2)}, call.needs...)...)
	both := raceTakes(w, name, call.ready(w), 2)
	var answers []proto.Message
	for _, one := range both {
		if one.refused == nil {
			answers = append(answers, one.answer)
			continue
		}
		if call.again != raceOnce {
			t.Errorf("%s sent twice at once must be answered both times, and one came to %s", name, one)
		}
		call.tells(w, name+" sent twice at once", one.refused)
	}
	switch {
	case len(answers) == 0:
		t.Errorf("%s sent twice at once was refused both times: %s and %s", name, both[0], both[1])
	case len(answers) == 2 && call.again != raceAnew:
		call.alike(w, name+" sent twice at once", answers[0], answers[1])
	}
	twice := call.again == raceAnew
	call.grewAs(t, name, "rows of", alone.grown, both[0].grown, func(table string) bool {
		return twice || slices.Contains(call.adds, table) || call.again == raceOnce && slices.Contains(raceTellings, table)
	})
	call.grewAs(t, name, "of", alone.told, both[0].told, func(string) bool { return twice })
	raceNothingBroke(w)
}

// raceTellings are the tables that say what was done. A call that is no promise to answer alike may say it again.
var raceTellings = []string{"audit_events", "event_deliveries"}

// grewAs compares what two requests at the same moment left with what one leaves alone. Where mayAdd says so, it may be
// up to twice as much.
func (c raceCall) grewAs(t testing.TB, name, what string, alone, both map[string]int, mayAdd func(string) bool) {
	t.Helper()
	together := maps.Clone(alone)
	maps.Copy(together, both)
	for _, kind := range slices.Sorted(maps.Keys(together)) {
		one, two := alone[kind], both[kind]
		if two == one || mayAdd(kind) && min(one, 2*one, 0) <= two && two <= max(one, 2*one, 0) && two != 0 {
			continue
		}
		t.Errorf("%s sent twice at once left %d more %s %s, and once alone it leaves %d", name, two, what, kind, one)
	}
}

// judges compares what the second sending came to with the first.
func (c raceCall) judges(w *World, what string, first, second raceTaken) {
	w.T.Helper()
	if second.refused != nil {
		if c.again != raceOnce {
			w.T.Errorf("%s must be answered, and came to %s", what, second)
			return
		}
		c.tells(w, what, second.refused)
		c.leftNothing(w, what, second)
		return
	}
	if c.again != raceAnew {
		c.alike(w, what, first.answer, second.answer)
	}
	if c.again == racePromised {
		c.leftNothing(w, what, second)
		return
	}
	for table, rows := range second.grown {
		mayAdd := c.again == raceAnew || slices.Contains(c.adds, table) || slices.Contains(raceTellings, table)
		if rows > 0 && (!mayAdd || rows > max(first.grown[table], 0)) {
			w.T.Errorf("%s left %d rows more in %s, and the first left %d", what, rows, table, first.grown[table])
		}
	}
	for kind, n := range second.told {
		if c.again != raceAnew || n > first.told[kind] {
			w.T.Errorf("%s was told %d times more as %s, and the first %d times", what, n, kind, first.told[kind])
		}
	}
}

// leftNothing fails the test where a repeat wrote something, or told somebody.
func (c raceCall) leftNothing(w *World, what string, second raceTaken) {
	w.T.Helper()
	for table, change := range second.changed {
		if !slices.Contains(c.adds, table) {
			w.T.Errorf("%s changed what is in %s: %s", what, table, change)
		}
	}
	if len(second.told) > 0 {
		w.T.Errorf("%s was told once more: %v", what, second.told)
	}
}

// tells fails the test where the refusal of a repeat does not say that things are as the request wanted them.
func (c raceCall) tells(w *World, what string, refused *Refusal) {
	w.T.Helper()
	if !slices.Contains(raceTells, refused.Code) && (c.told == 0 || refused.Code != c.told) {
		w.T.Errorf("%s was refused with %v (%s), which does not tell that it was done. It says %q",
			what, refused.Code, refused.Reason, refused.Says)
	}
	if refused.Says == "" {
		w.T.Errorf("%s was refused with %v (%s) and no sentence", what, refused.Code, refused.Reason)
	}
}

// raceMoments are the fields that say when something was written last, and how often. A call that writes the same once
// more may answer with others.
var raceMoments = []string{"updated_at", "updated_at_ms", "set_at_ms", "email_verified_at", "revision", "version"}

// alike fails the test where two answers differ in more than the fields that may. It names the fields and not what is
// in them, as an answer may hold a token.
func (c raceCall) alike(w *World, what string, one, other proto.Message) {
	w.T.Helper()
	for _, field := range raceUnlike("", one.ProtoReflect(), other.ProtoReflect()) {
		may := slices.ContainsFunc(c.differs, func(allowed string) bool {
			return field == allowed || strings.HasPrefix(field, allowed+".")
		}) || c.again == raceOnce && slices.ContainsFunc(strings.Split(field, "."), func(part string) bool {
			return slices.Contains(raceMoments, part)
		})
		if !may {
			w.T.Errorf("%s was answered with another %s", what, field)
		}
	}
}

// raceUnlike returns the fields, by their path, in which two messages of one kind differ. The messages of a list are
// compared one by one, and a path does not say which of them.
func raceUnlike(path string, one, other protoreflect.Message) []string {
	var unlike []string
	fields := one.Descriptor().Fields()
	for i := range fields.Len() {
		field := fields.Get(i)
		name := path + string(field.Name())
		if one.Has(field) != other.Has(field) {
			unlike = append(unlike, name)
			continue
		}
		if field.Kind() == protoreflect.MessageKind && field.IsList() {
			these, those := one.Get(field).List(), other.Get(field).List()
			if these.Len() != those.Len() {
				unlike = append(unlike, name)
				continue
			}
			for at := range these.Len() {
				unlike = append(unlike, raceUnlike(name+".", these.Get(at).Message(), those.Get(at).Message())...)
			}
			continue
		}
		if field.Kind() == protoreflect.MessageKind && !field.IsMap() {
			if one.Has(field) {
				unlike = append(unlike, raceUnlike(name+".", one.Get(field).Message(), other.Get(field).Message())...)
			}
			continue
		}
		if !one.Get(field).Equal(other.Get(field)) {
			unlike = append(unlike, name)
		}
	}
	return unlike
}

// isNoRepeat sends the request once more under the same request id, and with something else in it. Every request that
// has such an id says what else.
func (c raceCall) isNoRepeat(w *World, name string, send raceSend) {
	w.T.Helper()
	changed := proto.Clone(send.req)
	inner := raceInside(changed.ProtoReflect())
	id := inner.Descriptor().Fields().ByName("client_request_id")
	if id == nil {
		return
	}
	if inner.Get(id).String() == "" || c.other == nil {
		w.T.Fatalf("%s knows a repeat by its request id: send one, and say what else could be in the request", name)
	}
	c.other(inner.Interface())
	taken := raceTakes(w, name, raceSend{who: send.who, req: changed}, 1)[0]
	reused := []refusal.Reason{refusal.RequestIDReused, refusal.NonHumanRequestReused}
	if taken.refused == nil || taken.refused.Code != connect.CodeAlreadyExists || !slices.Contains(reused, taken.refused.Reason) {
		w.T.Errorf("%s with something else in it under one request id must be refused as a request id used twice, and came to %s",
			name, taken)
	}
	c.leftNothing(w, name+" with a request id used twice", taken)
}

// raceInside is the message a request is about: the one it carries for somebody else, or itself.
func raceInside(m protoreflect.Message) protoreflect.Message {
	field := m.Descriptor().Fields().ByName("request")
	if field == nil || field.Kind() != protoreflect.MessageKind {
		return m
	}
	return m.Mutable(field).Message()
}

// String says what came of a sending, without what is in an answer.
func (t raceTaken) String() string {
	if t.refused == nil {
		return "an answer"
	}
	return t.refused.Code.String() + " (" + string(t.refused.Reason) + ")"
}
