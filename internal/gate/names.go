package gate

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// slot is where a field of a request goes. Exactly one of one, many, kept and why is set.
type slot struct {
	// what is the kind of thing in the plural, for the sentence that refuses two of them.
	what string
	// one is a thing a request names once: two different ones are refused, as the gate would then ask about the first
	// and the handler act on the second.
	one func(*identity.Named) *string
	// many is a thing a request may name several of, and each is asked about.
	many func(*identity.Named) *[]string
	// kept is a field that some row keeps for owners, for staff, for the project's admins or for a person. Its name goes
	// to Sets when it is filled.
	kept bool
	// why is the field that says why a call is made. A request that has it and leaves it empty is told apart from one
	// that has none.
	why bool
}

// slots says what a field of a request names, by the field's name in the contract. A name means the same thing in every
// request. A field of a message inside a request is looked up with that message's own field before it, as
// "connection.id", here and in left, and only then by its own name.
var slots = map[string]slot{
	"project_id":               {what: "projects", one: func(n *identity.Named) *string { return &n.ProjectID }},
	"tenant_id":                {what: "tenants", one: func(n *identity.Named) *string { return &n.TenantID }},
	"non_human_identity_id":    {what: "non-human identities", one: func(n *identity.Named) *string { return &n.NonHumanID }},
	"user_id":                  {what: "accounts", one: func(n *identity.Named) *string { return &n.UserID }},
	"address":                  {what: "addresses", one: func(n *identity.Named) *string { return &n.Address }},
	"owner_user_id":            {what: "owners", one: func(n *identity.Named) *string { return &n.OwnerUserID }},
	"child_user_id":            {what: "children", one: func(n *identity.Named) *string { return &n.ChildUserID }},
	"managed_child_user_id":    {what: "children", one: func(n *identity.Named) *string { return &n.ChildUserID }},
	"domain_id":                {many: func(n *identity.Named) *[]string { return &n.DomainIDs }},
	"alias_of_domain_id":       {many: func(n *identity.Named) *[]string { return &n.DomainIDs }},
	"invitation_id":            {what: "invitations", one: func(n *identity.Named) *string { return &n.InvitationID }},
	"connection_id":            {what: "connections", one: func(n *identity.Named) *string { return &n.ConnectionID }},
	"connection.id":            {what: "connections", one: func(n *identity.Named) *string { return &n.ConnectionID }},
	"role":                     {what: "roles", one: func(n *identity.Named) *string { return &n.GrantRole }},
	"enrolment_token":          {what: "tickets", one: func(n *identity.Named) *string { return &n.Ticket }},
	"reason":                   {why: true},
	"duties":                   {kept: true},
	"set_break_glass_user_ids": {kept: true},
	"set_admins_may_change":    {kept: true},
	"project":                  {kept: true},
	"note":                     {kept: true},
	"account_username":         {kept: true},
	"username":                 {kept: true},
}

// The sentences of left, one for each reason a field is not the gate's.
const (
	ofCaller   = "one of the caller's own: every statement asks for the caller's account too"
	ofIdentity = "one of the identity's named: every statement asks for that identity too"
	ofProject  = "one of the project's named: every statement asks for that project too"
	ofTenant   = "the save looks for it inside the tenant named, and does not find another tenant's"
	aFilter    = "a filter of a list the caller may read whole: one nobody knows finds nothing"
	aPage      = "where the page before ended"
	aSecret    = "whoever holds it was given it, and it is long and random"
	aName      = "an address to write to or to add: whose it is now is a state, which the handler reads"
	aSetting   = "a value of a setting, and nothing of ours"
	ofRequest  = "made up by the caller, and looked up under the caller"
	ofPlace    = "the function asks whether the caller may let somebody act as that one, in the place the request names"
	ofYes      = "one of the caller's own, of the tenant named or of the project named: every statement asks for whose it is"
	ofRow      = "the handler asks the gate about each row by itself, as the call that adds one"
)

// left are the fields of requests that look like the name of somebody or something and that the gate compares with
// nothing, each with who does. A field that looks like a name and is in neither table fails the build, so a new one
// cannot be forgotten. Requests of calls that ask nothing are not looked at.
var left = map[string]string{
	"actor_user_id":                     aFilter,
	"target_user_id":                    aFilter,
	"after_client_id":                   aPage,
	"new_owner_user_id":                 "the handler reads whether the new owner may have it, which is a state of theirs and not of the caller",
	"guardian_user_id":                  "the call asks who guards the child, and answers the same for anybody who does not",
	"connection.domain_id":              ofTenant,
	"connection.trier_user_id":          ofTenant,
	"connection.replaces_connection_id": ofTenant,
	"invitations.tenant_id":             ofRow,
	"invitations.role":                  ofRow,
	"invitations.managed_child_user_id": ofRow,
	"access.user_id":                    ofTenant,
	"group_id":                          ofTenant,
	"group_ids":                         ofTenant,
	"add_user_ids":                      ofTenant,
	"remove_user_ids":                   ofTenant,
	"acts_as_user_id":                   ofPlace,
	"grant_id":                          ofYes,
	"break_glass_user_ids":              ofTenant,
	"takes_steps_of_tenant_ids":         "a tenant may trust any other, and gets nothing of theirs by it",
	"guests_elsewhere_tenant_ids":       "a tenant may name any other, and gets nothing of theirs by it",
	"user_ids":                          "the answer leaves out whoever is not in the project",
	"emails":                            "the answer leaves out whoever is not in the tenant named",
	"client_request_id":                 ofRequest,
	"identifier_id":                     ofCaller,
	"replaces_identifier_id":            ofCaller,
	"credential_id":                     ofCaller,
	"session_id":                        "one of the caller's own, or of the identity named: every statement asks for whose it is",
	"app_password_id":                   ofCaller,
	"attached_login_id":                 "one of the account's named: every statement asks for that account too",
	"admission_id":                      ofProject,
	"key_id":                            ofIdentity,
	"subscription_id":                   ofProject,
	"resource_server_id":                ofProject,
	"client_id":                         ofProject,
	"request_id":                        ofProject,
	"message_id":                        ofProject,
	"app_session_id":                    "one of the app's own: the statement asks for that app too",
	"resource_id":                       ofCaller,
	"storage_scope_id":                  aSetting,
	"proof_id":                          "taking a proof asks for the caller's own session",
	"challenge_id":                      aSecret,
	"verification_id":                   aSecret,
	"provider_user_id":                  ofCaller,
	"state_token":                       aSecret,
	"email":                             aName,
	"new_email":                         aName,
	"recovery_email":                    aName,
	"delivery_address":                  aName,
	"client_address":                    "a network address the app reports, compared with the app's rule",
	"app_role":                          aSetting,
	"least_role":                        aSetting,
	"entity_id":                         aSetting,
	"name_id":                           aSetting,
	"apple_key_id":                      aSetting,
	"apple_team_id":                     aSetting,
	"ios_bundle_id":                     aSetting,
	"ios_team_id":                       aSetting,
	"microsoft_tenant_id":               aSetting,
}

// reader reads what one field, at one place in a request, names. path are the fields to go through, from the request.
type reader struct {
	path []protoreflect.FieldDescriptor
	slot slot
}

// field is the one the reader reads.
func (r reader) field() protoreflect.FieldDescriptor { return r.path[len(r.path)-1] }

// read returns what the field holds, and false where a message on the way to it was not sent.
func (r reader) read(m protoreflect.Message) (protoreflect.Value, bool) {
	for _, through := range r.path[:len(r.path)-1] {
		if !m.Has(through) {
			return protoreflect.Value{}, false
		}
		m = m.Get(through).Message()
	}
	return m.Get(r.field()), true
}

// Names reads what the requests of a service name. It is made once, when the server starts, and nothing changes it
// after, so any number of calls may use it at once.
type Names struct {
	calls map[string]request
}

// request is what a call takes, and what reads it.
type request struct {
	message protoreflect.MessageDescriptor
	readers []reader
}

// NewNames prepares the reading of every request of a service. It fails, naming each, for a call that has no row in
// asks, for a row that is about no call, for a row that asks about something its request does not name, for one that
// asks too little of a call that changes something, and for a field that looks like a name and that nobody reads. So a
// server with such a call does not start, and the same function fails the build.
func NewNames(service protoreflect.ServiceDescriptor, asks map[string]identity.Rule) (*Names, error) {
	names := &Names{calls: map[string]request{}}
	found := map[string]fieldsFound{}
	met := map[string]bool{}
	for i := range service.Methods().Len() {
		method := service.Methods().Get(i)
		call, fields := string(method.Name()), readersOf(method.Input())
		found[call] = fields
		names.calls[call] = request{message: method.Input(), readers: fields.readers}
		for _, entry := range fields.entries {
			met[entry] = true
		}
	}
	var problems []error
	for _, call := range slices.Sorted(maps.Keys(found)) {
		if rule, asked := asks[call]; asked {
			problems = append(problems, wrongWith(call, rule, found[call])...)
		} else {
			problems = append(problems, errors.New(call+" has no row in the table of what calls ask"))
		}
	}
	for _, call := range slices.Sorted(maps.Keys(asks)) {
		if _, served := names.calls[call]; !served {
			problems = append(problems, errors.New(call+" has a row in the table of what calls ask, and is no call"))
		}
	}
	for _, entry := range slices.Sorted(maps.Keys(slots)) {
		if !met[entry] {
			problems = append(problems, errors.New(entry+" is in slots, and no request has such a field"))
		}
	}
	for _, entry := range slices.Sorted(maps.Keys(left)) {
		if !met[entry] {
			problems = append(problems, errors.New(entry+" is in left, and no request has such a field"))
		}
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("the table of what calls ask does not fit the service: %w", errors.Join(problems...))
	}
	return names, nil
}

// wrongWith says what is wrong between the row of a call and its request.
func wrongWith(call string, rule identity.Rule, found fieldsFound) []error {
	if rule.Ask == identity.AskNothing {
		return nil
	}
	var problems []error
	for _, field := range found.unread {
		problems = append(problems, errors.New(call+"."+field+" names something: put it in slots or in left"))
	}
	for _, thing := range asksUnnamed(rule, found.readers) {
		problems = append(problems, errors.New(call+" asks about "+thing+" and names none"))
	}
	if rule.Ask == identity.AskOperator && !rule.Recent && !onlyReads(call) {
		problems = append(problems, errors.New(call+" changes something for the operator and asks no recent proof"))
	}
	if rule.NonHuman && (rule.Ask != identity.AskProject || !rule.Recent || rule.Human) {
		problems = append(problems, errors.New(call+" lets a non-human identity make a change that no row keeps from it"))
	}
	return problems
}

// onlyReads says whether a call changes nothing. Its name says so, as every name in the contract does.
func onlyReads(call string) bool {
	call = strings.TrimPrefix(call, "Admin")
	return strings.HasPrefix(call, "Get") || strings.HasPrefix(call, "List") || strings.HasPrefix(call, "Describe")
}

// fieldsFound is what readersOf found in a request.
type fieldsFound struct {
	readers []reader
	// unread are the fields that look like a name and that are in no table, or in one that cannot take them.
	unread []string
	// entries are the names in slots and in left that some field of the request goes by.
	entries []string
}

// readersOf finds every field of a request that names something the gate compares, and every one that looks like it and
// is in no table. It goes down into the messages of a request, and into none twice on one way, so that one that holds
// itself ends.
//
// What stands in a list or in a map is no name the gate can ask about, as there may be any number of them. So a field
// there has no reader, and is unread unless left says who compares it.
func readersOf(request protoreflect.MessageDescriptor) fieldsFound {
	var f fieldsFound
	f.walk(request, nil, false)
	return f
}

// walk looks at the fields of one message, to which path leads. repeated says there may be several of that message.
func (f *fieldsFound) walk(message protoreflect.MessageDescriptor, path []protoreflect.FieldDescriptor, repeated bool) {
	for i := range message.Fields().Len() {
		field := message.Fields().Get(i)
		at := append(slices.Clip(path), field)
		inner := field.Message()
		if field.IsMap() {
			inner = field.MapValue().Message()
		}
		if inner == nil {
			f.look(at, repeated)
			continue
		}
		again := slices.ContainsFunc(at, func(through protoreflect.FieldDescriptor) bool {
			return through.ContainingMessage().FullName() == inner.FullName()
		})
		if !again && inner.ParentFile().Package() != "google.protobuf" {
			f.walk(inner, at, repeated || field.IsList() || field.IsMap())
		}
	}
}

// look puts one field where it belongs. A word of the contract's own, an enum, names nobody.
func (f *fieldsFound) look(path []protoreflect.FieldDescriptor, repeated bool) {
	field := path[len(path)-1]
	if field.Kind() == protoreflect.EnumKind {
		return
	}
	entries := []string{string(field.Name())}
	if len(path) > 1 {
		entries = []string{string(path[len(path)-2].Name()) + "." + entries[0], entries[0]}
	}
	for _, entry := range entries {
		slot, named := slots[entry]
		_, known := left[entry]
		if !named && !known {
			continue
		}
		f.entries = append(f.entries, entry)
		switch {
		case known, repeated && (slot.kept || slot.why):
		case repeated || !slot.takes(field):
			f.unread = append(f.unread, dotted(path))
		default:
			f.readers = append(f.readers, reader{path: path, slot: slot})
		}
		return
	}
	if looksLikeName(field) {
		f.unread = append(f.unread, dotted(path))
	}
}

// dotted writes a path as the contract's readers do.
func dotted(path []protoreflect.FieldDescriptor) string {
	names := make([]string, len(path))
	for i, field := range path {
		names[i] = string(field.Name())
	}
	return strings.Join(names, ".")
}

// takes says whether a slot can hold what a field carries: one text, a text or a list of them, or for a field that only
// some may send whatever says that it was sent.
func (s slot) takes(field protoreflect.FieldDescriptor) bool {
	text := field.Kind() == protoreflect.StringKind
	switch {
	case field.IsMap():
		return false
	case s.kept:
		return text || field.IsList() || field.Kind() == protoreflect.BoolKind
	case s.many != nil:
		return text
	default:
		return text && !field.IsList()
	}
}

// The ends and the words by which looksLikeName knows a name.
var (
	nameEnds  = []string{"_id", "_ids", "_email", "_emails", "_address", "_role", "_token"}
	nameWords = []string{"id", "email", "emails", "address", "role", "username"}
)

// looksLikeName says whether a field may hold the id, the address or the role of somebody or something. Only a text can,
// or a list of them.
func looksLikeName(field protoreflect.FieldDescriptor) bool {
	name := string(field.Name())
	return field.Kind() == protoreflect.StringKind && (slices.Contains(nameWords, name) ||
		slices.ContainsFunc(nameEnds, func(end string) bool { return strings.HasSuffix(name, end) }))
}

// asksUnnamed says what a row asks about that its request has no field for.
func asksUnnamed(rule identity.Rule, readers []reader) []string {
	if rule.Ask == identity.AskNothing {
		return nil
	}
	named := everythingNamed(readers)
	tenant, person, identified := named.TenantID != "", named.UserID != "", named.NonHumanID != ""
	inOwnSpace := rule.Ask == identity.AskOwnSpace || rule.Ask == identity.AskOwnSpaceRecent
	things := []struct {
		asked, named bool
		what         string
	}{
		{rule.Ask == identity.AskTenant || inOwnSpace && rule.Role != "", tenant, "a tenant"},
		{rule.Credential == directoryReader, tenant, "a tenant"},
		{rule.Ask == identity.AskItsOwner, identified || named.OwnerUserID != "" || tenant, "an identity, an owner or a tenant"},
		{rule.Over, person || named.Address != "" || named.InvitationID != "" || tenant, "a person, an address or an invitation"},
		{rule.Self || rule.Other, person, "a person"},
		{rule.Grants, named.GrantRole != "", "a role"},
		{rule.Reach || rule.Owns, identified, "an identity"},
		{rule.Guardian != "", named.ChildUserID != "", "a child"},
		{rule.Ticket != "", named.Ticket != "", "a ticket"},
		{rule.Staff && !rule.Held, named.Reason != nil, "a reason"},
	}
	var unnamed []string
	for _, thing := range things {
		if thing.asked && !thing.named {
			unnamed = append(unnamed, thing.what)
		}
	}
	for _, field := range append([]string{rule.OwnerSets, rule.StaffSets, rule.AdminSets}, rule.HumanSets...) {
		if field != "" && !slices.Contains(named.Sets, field) {
			unnamed = append(unnamed, "a field "+field)
		}
	}
	return unnamed
}

// everythingNamed is what a request with something in every field names.
func everythingNamed(readers []reader) identity.Named {
	var named identity.Named
	for _, r := range readers {
		filled := protoreflect.ValueOfString("something")
		if r.slot.kept {
			filled = protoreflect.ValueOfBool(true)
		}
		r.slot.put(&named, string(r.field().Name()), filled)
	}
	return named
}

// Named reads what a request names. Two different names for one thing are refused, as the gate would ask about the one
// and the handler act on the other. An empty text names nothing, but for the reason, which is read as it was sent.
func (n *Names) Named(procedure string, sent proto.Message) (identity.Named, error) {
	call, known := n.calls[procedure]
	if !known {
		return identity.Named{}, fmt.Errorf("reading what a request names: %q is no call", procedure)
	}
	if sent == nil || sent.ProtoReflect().Descriptor() != call.message {
		return identity.Named{}, errors.New("reading what a request names: not the request of " + procedure)
	}
	var named identity.Named
	for _, r := range call.readers {
		value, there := r.read(sent.ProtoReflect())
		if there && !r.slot.put(&named, string(r.field().Name()), value) {
			return identity.Named{}, identity.Refuse(connect.CodeInvalidArgument, refusal.NamedTwo,
				"the request names two different "+r.slot.what)
		}
	}
	return named, nil
}

// put writes one value where its slot says. It answers false where another value is there already.
func (s slot) put(into *identity.Named, name string, v protoreflect.Value) bool {
	switch {
	case s.one != nil:
		at, text := s.one(into), v.String()
		if text == "" || text == *at {
			return true
		}
		if *at != "" {
			return false
		}
		*at = text
	case s.many != nil:
		at := s.many(into)
		for _, text := range texts(v) {
			if text != "" && !slices.Contains(*at, text) {
				*at = append(*at, text)
			}
		}
	case s.why:
		reason := v.String()
		into.Reason = &reason
	case s.kept && isSent(v):
		into.Sets = append(into.Sets, name)
	}
	return true
}

// texts are the values of a text, or of a list of them.
func texts(v protoreflect.Value) []string {
	list, several := v.Interface().(protoreflect.List)
	if !several {
		return []string{v.String()}
	}
	all := make([]string, list.Len())
	for i := range all {
		all[i] = list.Get(i).String()
	}
	return all
}

// isSent says whether a field has anything in it: a switch that is on, a text or a list that is not empty.
func isSent(v protoreflect.Value) bool {
	switch held := v.Interface().(type) {
	case bool:
		return held
	case string:
		return held != ""
	case protoreflect.List:
		return held.Len() > 0
	default:
		return false
	}
}
