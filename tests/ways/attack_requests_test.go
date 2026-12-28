//go:build e2e

package ways

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// attackNames are what a request names, by the field it goes in. A field of a message inside the request is found by its
// path, such as "connection.id", and else by its own name.
type attackNames map[string]string

// with returns the names with others in place of some of them.
func (n attackNames) with(others attackNames) attackNames {
	all := maps.Clone(n)
	maps.Copy(all, others)
	return all
}

// at returns what is named in a field, and false for a field that none of these names is for.
func (n attackNames) at(path string) (string, bool) {
	if value, named := n[path]; named {
		return value, true
	}
	value, named := n[path[strings.LastIndex(path, ".")+1:]]
	return value, named
}

// attackIDs are the fields a request names something by. A field that ends as they do and is not here fails the test
// that meets it, so what it names is attacked from its first day.
var attackIDs = []string{
	"actor_user_id", "acts_as_user_id", "add_user_ids", "admission_id", "after_client_id",
	"after_proof_id", "alias_of_domain_id", "app_password_id", "app_session_id", "attached_login_id",
	"break_glass_user_ids", "challenge_id", "child_user_id", "client_id", "connection.id", "connection_id",
	"credential_id", "domain_id", "grant_id", "group_id", "guardian_user_id",
	"guests_elsewhere_tenant_ids", "identifier_id", "invitation_id", "key_id", "login_challenge_id",
	"managed_child_user_id", "message_id", "new_owner_user_id", "non_human_identity_id", "owner_user_id", "pick_user_id",
	"project_id", "proof_id", "provider_user_id", "remove_user_ids", "replaces_connection_id", "request_id",
	"resource_id", "resource_server_id", "session_id", "storage_scope_id", "subscription_id", "target_user_id",
	"tenant_id", "trier_user_id", "user_id", "user_ids", "verification_id",
}

// attackPlain are fields that end as an id does and name nothing that anybody has.
var attackPlain = []string{"client_request_id", "entity_id"}

// attackTokenLasts is longer than any token for a company is good for.
const attackTokenLasts = 6 * time.Minute

// attackInside are the messages inside a request that name something themselves.
var attackInside = []string{"request", "rule", "look", "connection"}

// attackNobodys names, in each field, something that nobody has.
func attackNobodys() attackNames {
	names := attackNames{"address": "nobody@nowhere.example"}
	for _, field := range attackIDs {
		names[field] = identity.NewID()
	}
	return names
}

// attackNamesOf names what one company has, in every field in which a call about a company can name something: its
// owner, a domain and another name of it, an invitation, its own sign-in, an app, a group and a non-human identity. The
// company needs two domains. What a program was let do is named by an id that nobody has.
func attackNamesOf(c *Company) attackNames {
	c.w.T.Helper()
	owner := c.Founder.Person
	domains := Do(c.w, c.Admin().ListTenantDomains, &pb.ListTenantDomainsRequest{TenantId: c.ID}).GetDomains()
	if len(domains) < 2 {
		c.w.T.Fatalf("%s has %d domains, and an attack on its domains needs two", c.Name, len(domains))
	}
	account := c.Founder.identifiers()[0].GetId()
	connection := c.Admin().OwnSignIn(false).Connection.GetId()
	group := Do(c.w, c.Admin().SetTenantGroup, &pb.SetTenantGroupRequest{
		TenantId: c.ID, Name: "Night shift", ClientRequestId: randomHex(16),
	}).GetGroup().GetGroupId()
	return attackNames{
		"tenant_id":                   c.ID,
		"guests_elsewhere_tenant_ids": c.ID,
		"user_id":                     owner.ID,
		"owner_user_id":               owner.ID,
		"trier_user_id":               owner.ID,
		"acts_as_user_id":             owner.ID,
		"add_user_ids":                owner.ID,
		"remove_user_ids":             owner.ID,
		"break_glass_user_ids":        owner.ID,
		"managed_child_user_id":       owner.ID,
		"address":                     owner.Names[0],
		"identifier_id":               account,
		"replaces_identifier_id":      account,
		"attached_login_id":           account,
		"domain_id":                   domains[0].GetId(),
		"alias_of_domain_id":          domains[1].GetId(),
		"connection_id":               connection,
		"connection.id":               connection,
		"replaces_connection_id":      connection,
		"invitation_id":               c.Admin().Invite("invited@" + c.Domains[0]).ID,
		"client_id":                   c.Admin().AddApp("Notes", pb.AppKind_APP_KIND_OIDC).Client.GetClientId(),
		"group_id":                    group,
		"grant_id":                    identity.NewID(),
		"non_human_identity_id":       c.Admin().AddNonHuman("Import").ID,
	}
}

// attackCalls are the calls of the table that ask for one thing, in the order of their names. A table without any would
// make every walk over it pass.
func attackCalls(t testing.TB, asks identity.Ask) []string {
	t.Helper()
	var calls []string
	for call, rule := range identity.Asks {
		if rule.Ask == asks {
			calls = append(calls, call)
		}
	}
	if len(calls) == 0 {
		t.Fatalf("no call of the table asks for %s", asks)
	}
	slices.Sort(calls)
	return calls
}

// attackInput is what a call takes, by the contract.
func attackInput(t testing.TB, call string) protoreflect.MessageDescriptor {
	t.Helper()
	service := pb.File_identity_v1_identity_proto.Services().ByName("IdentityService")
	method := service.Methods().ByName(protoreflect.Name(call))
	if method == nil {
		t.Fatalf("the table has the call %s, and the contract has not", call)
	}
	return method.Input()
}

// attackRequest makes the request of a call with everything in it that names something. It fails for a name that nobody
// chose, so no call is attacked with less than it can name.
func attackRequest(t testing.TB, call string, names attackNames) proto.Message {
	t.Helper()
	kind, err := protoregistry.GlobalTypes.FindMessageByName(attackInput(t, call).FullName())
	if err != nil {
		t.Fatalf("finding the request of %s: %v", call, err)
	}
	made := kind.New()
	attackFill(t, call, "", made, names)
	return made.Interface()
}

// attackFill fills the names of one message, and of the messages inside it that name something.
func attackFill(t testing.TB, call, path string, m protoreflect.Message, names attackNames) {
	t.Helper()
	fields := m.Descriptor().Fields()
	for i := range fields.Len() {
		field := fields.Get(i)
		name := string(field.Name())
		if field.Kind() == protoreflect.MessageKind && !field.IsList() && !field.IsMap() && slices.Contains(attackInside, name) {
			attackFill(t, call, path+name+".", m.Mutable(field).Message(), names)
			continue
		}
		if field.Kind() != protoreflect.StringKind {
			continue
		}
		value, named := names.at(path + name)
		switch {
		case !named && attackLooksLikeID(name):
			t.Errorf("%s can name something in %s, and no attack does", call, path+name)
		case !named:
		case field.IsList():
			m.Mutable(field).List().Append(protoreflect.ValueOfString(value))
		default:
			m.Set(field, protoreflect.ValueOfString(value))
		}
	}
}

// attackPaths are the fields of a call's request that name something, each by its path.
func attackPaths(t testing.TB, call string) []string {
	t.Helper()
	nobodys := attackNobodys()
	var paths []string
	var walk func(path string, of protoreflect.MessageDescriptor)
	walk = func(path string, of protoreflect.MessageDescriptor) {
		for i := range of.Fields().Len() {
			field := of.Fields().Get(i)
			name := path + string(field.Name())
			_, named := nobodys.at(name)
			switch {
			case field.Kind() == protoreflect.StringKind && named:
				paths = append(paths, name)
			case field.Kind() == protoreflect.MessageKind && slices.Contains(attackInside, string(field.Name())):
				walk(name+".", field.Message())
			}
		}
	}
	walk("", attackInput(t, call))
	return paths
}

// attackPut names something in one field of a request, in place of what the field had.
func attackPut(req proto.Message, path, value string) {
	m := req.ProtoReflect()
	inside := strings.Split(path, ".")
	for _, name := range inside[:len(inside)-1] {
		m = m.Mutable(m.Descriptor().Fields().ByName(protoreflect.Name(name))).Message()
	}
	field := m.Descriptor().Fields().ByName(protoreflect.Name(inside[len(inside)-1]))
	if !field.IsList() {
		m.Set(field, protoreflect.ValueOfString(value))
		return
	}
	list := m.Mutable(field).List()
	list.Truncate(0)
	list.Append(protoreflect.ValueOfString(value))
}

// attackClosedToNonHumans says whether a row of the table takes no non-human identity that is not one of the host's own
// staff. One has no recent way in its own space, changes nothing by its session alone, and makes a project's sensitive
// changes only where the row says so.
func attackClosedToNonHumans(call string, rule identity.Rule) bool {
	switch {
	case rule.Human, rule.Ask == identity.AskOwnSpaceRecent:
		return true
	case rule.Ask == identity.AskSession:
		return !attackOnlyReads(call)
	case rule.Ask == identity.AskProject:
		return rule.Recent && !rule.NonHuman
	default:
		return false
	}
}

// attackOnlyReads says whether a call changes nothing, which its name says.
func attackOnlyReads(call string) bool {
	call = strings.TrimPrefix(call, "Admin")
	return strings.HasPrefix(call, "Get") || strings.HasPrefix(call, "List") || strings.HasPrefix(call, "Describe")
}

func attackLooksLikeID(field string) bool {
	return (strings.HasSuffix(field, "_id") || strings.HasSuffix(field, "_ids")) && !slices.Contains(attackPlain, field)
}

// attacker is one session or one credential that calls are tried with. calls sends its token or key, and headers go
// beside them.
type attacker struct {
	w       *World
	who     string
	calls   Client
	headers http.Header
}

// attackerOn is whoever holds a device, in their own space.
func attackerOn(d *Device, who string) attacker { return attacker{w: d.w, who: who, calls: d.Client} }

// attackerIn is whoever is at a company's door.
func attackerIn(v *Visit, who string) attacker { return attacker{w: v.w, who: who, calls: v.Client} }

// attackCall is one call of the contract by its name.
func attackCall(t testing.TB, c Client, name string, headers http.Header) Call[proto.Message, proto.Message] {
	t.Helper()
	method := reflect.ValueOf(c).MethodByName(name)
	if !method.IsValid() {
		t.Fatalf("the table has the call %s, and the client has not", name)
	}
	return func(ctx context.Context, r *connect.Request[proto.Message]) (*connect.Response[proto.Message], error) {
		sent := reflect.New(method.Type().In(1).Elem())
		sent.Elem().FieldByName("Msg").Set(reflect.ValueOf(*r.Msg))
		all := sent.Interface().(connect.AnyRequest).Header()
		maps.Copy(all, r.Header())
		maps.Copy(all, headers)
		out := method.Call([]reflect.Value{reflect.ValueOf(ctx), sent})
		if err, failed := out[1].Interface().(error); failed {
			return nil, err
		}
		answer := out[0].Elem().FieldByName("Msg").Interface().(proto.Message)
		return connect.NewResponse(&answer), nil
	}
}

// tries makes one call, and returns its answer or its refusal.
func (a attacker) tries(call string, req proto.Message) (proto.Message, *Refusal) {
	a.w.T.Helper()
	answer, refused := Try(a.w, attackCall(a.w.T, a.calls, call, a.headers), &req)
	if refused != nil {
		return nil, refused
	}
	return *answer, nil
}

// isRefused makes a call that must be refused, for one reason and with a sentence that says nothing the caller did not
// send. It goes on where one is not, so a walk over the table names every call that fails. An answer is never printed,
// as it may hold a token.
func (a attacker) isRefused(call string, req proto.Message, code connect.Code, reason refusal.Reason) *Refusal {
	a.w.T.Helper()
	_, refused := a.tries(call, req)
	if refused == nil {
		a.w.T.Errorf("%s by %s must be refused with %v (%s), and was answered", call, a.who, code, reason)
		return &Refusal{}
	}
	if refused.Code != code || refused.Reason != reason {
		a.w.T.Errorf("%s by %s was refused with %v (%s), and must be with %v (%s). It says %q",
			call, a.who, refused.Code, refused.Reason, code, reason, refused.Says)
	}
	if refused.Says == "" {
		a.w.T.Errorf("%s by %s was refused with no sentence", call, a.who)
	}
	if told := toldTooMuch(refused, inWords(req)); told != "" {
		a.w.T.Errorf("the refusal of %s tells %s %q, which they did not send. It says %q", call, a.who, told, refused.Says)
	}
	return refused
}

// attackAlike fails the test where the refusal for something somebody has can be told from the one for something nobody
// has.
func attackAlike(w *World, what string, theirs, nobodys *Refusal) {
	w.T.Helper()
	if !theirs.Alike(nobodys) {
		w.T.Errorf("%s: something that is somebody's is refused with %v, %q, and something that is nobody's with %v, %q",
			what, theirs.Code, theirs.Says, nobodys.Code, nobodys.Says)
	}
}

// attackRows are all rows that hold one of these ids or names, by their table. The audit list is left out, as a refused
// attack belongs in it.
func attackRows(w *World, of ...string) map[string][]string {
	w.T.Helper()
	w.Settle()
	like := make([]string, len(of))
	for i, one := range of {
		if one == "" {
			w.T.Fatal("every row holds an empty name, so nothing would be told apart")
		}
		like[i] = "%" + one + "%"
	}
	found := map[string][]string{}
	w.Database.ask(func(ctx context.Context, conn *pgx.Conn) error {
		all, err := tables(ctx, conn)
		if err != nil {
			return err
		}
		for _, table := range all {
			if table.name == "audit_events" {
				continue
			}
			rows, err := conn.Query(ctx, "SELECT one::text FROM "+table.name+" one WHERE one::text LIKE ANY($1) ORDER BY 1", like)
			if err != nil {
				return fmt.Errorf("read %s: %w", table.name, err)
			}
			held, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return fmt.Errorf("read %s: %w", table.name, err)
			}
			if len(held) > 0 {
				found[table.name] = held
			}
		}
		return nil
	})
	return found
}

// attackChangesNothing runs an attack and fails where a row that holds one of these ids or names is another one
// afterwards.
func attackChangesNothing(w *World, what string, of []string, attack func()) {
	w.T.Helper()
	before := attackRows(w, of...)
	attack()
	attackSameRows(w, what, before, attackRows(w, of...))
}

// attackSpares is the same for an attack by people who have sessions of their own in what is looked at. What is kept of a
// session is left out.
func attackSpares(w *World, what string, of []string, attack func()) {
	w.T.Helper()
	there := func() map[string][]string {
		rows := attackRows(w, of...)
		for _, own := range []string{"sessions", "session_proofs", "refresh_tokens"} {
			delete(rows, own)
		}
		return rows
	}
	before := there()
	attack()
	attackSameRows(w, what, before, there())
}

// attackSameRows fails for each table whose rows are others than before. It says which table and not what is in the row,
// which may hold what a secret was made into.
func attackSameRows(w *World, what string, before, after map[string][]string) {
	w.T.Helper()
	together := maps.Clone(before)
	maps.Copy(together, after)
	for _, table := range slices.Sorted(maps.Keys(together)) {
		if !slices.Equal(before[table], after[table]) {
			w.T.Errorf("%s changed what is in %s", what, table)
		}
	}
}

// attackLines counts the lines of one kind in the audit list of a company, by whom or what each is about.
func attackLines(w *World, tenantID, kind string) map[string]int {
	w.T.Helper()
	lines := map[string]int{}
	w.Database.ask(func(ctx context.Context, conn *pgx.Conn) error {
		rows, err := conn.Query(ctx,
			"SELECT target, count(*) FROM audit_events WHERE tenant_id = $1 AND event_type = $2 GROUP BY target", tenantID, kind)
		if err != nil {
			return fmt.Errorf("read the audit list: %w", err)
		}
		var target string
		var count int
		_, err = pgx.ForEachRow(rows, []any{&target, &count}, func() error {
			lines[target] = count
			return nil
		})
		if err != nil {
			return fmt.Errorf("read the audit list: %w", err)
		}
		return nil
	})
	return lines
}

// attackMember gives somebody an account with a passkey and a place at a company, by an invitation and then the role the
// owner gives them.
func attackMember(c *Company, name, role string, duties ...string) *Device {
	w := c.w
	w.T.Helper()
	who := c.product.Person(name)
	d := who.SignUp()
	d.MakePasskey("Laptop")
	attackPlace(c, d, role, duties...)
	return d
}

// attackPlace gives somebody who has an account a place at a company, by their first name.
func attackPlace(c *Company, d *Device, role string, duties ...string) {
	w := c.w
	w.T.Helper()
	w.Pass(time.Minute) // One code a minute goes to a name.
	name := d.Person.Names[0]
	d.Accept(c.Admin().Invite(name), d.Person.Code(name))
	if role == identity.RoleMember {
		return
	}
	Do(w, c.Admin().SetTenantMemberRole, &pb.SetTenantMemberRoleRequest{
		TenantId: c.ID, UserId: d.Person.ID, Role: role, Duties: duties,
	})
}

// attackEnters opens a company with a proof that is new enough for every change there.
func attackEnters(d *Device, c *Company) *Visit {
	c.w.T.Helper()
	d.Recently()
	return d.Enter(c)
}

// attackSession is the session a device holds, as its person's list shows it.
func attackSession(d *Device) *pb.Session {
	d.w.T.Helper()
	sessions := Do(d.w, d.ListMySessions, &pb.ListMySessionsRequest{}).GetSessions()
	at := slices.IndexFunc(sessions, func(one *pb.Session) bool { return one.GetCurrent() })
	if at < 0 {
		d.w.T.Fatalf("the list of sessions does not show the one on %q", d.Name)
	}
	return sessions[at]
}
