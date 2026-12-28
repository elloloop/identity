package gate

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// rulesService is the contract's own service.
func rulesService() protoreflect.ServiceDescriptor {
	return identitypb.File_identity_v1_identity_proto.Services().ByName("IdentityService")
}

// rulesNames reads the requests of the contract's own service.
func rulesNames(tb testing.TB) *Names {
	tb.Helper()
	names, err := NewNames(rulesService(), identity.Asks)
	require.NoError(tb, err)
	return names
}

// rulesShape is a request that no call has, with the fields listed. A field is written "string tenant_id",
// "repeated string user_ids", "map string labels", "Kind reason" for an enum, and "Inner rule" for a message of others.
// The service Small of its file has one call, Do, that takes it.
func rulesShape(t *testing.T, fields []string, others map[string][]string) protoreflect.MessageDescriptor {
	t.Helper()
	file := &descriptorpb.FileDescriptorProto{
		Name: proto.String("shapes.proto"), Package: proto.String("shapes"), Syntax: proto.String("proto3"),
		EnumType: []*descriptorpb.EnumDescriptorProto{{
			Name:  proto.String("Kind"),
			Value: []*descriptorpb.EnumValueDescriptorProto{{Name: proto.String("KIND_NONE"), Number: proto.Int32(0)}},
		}},
		MessageType: []*descriptorpb.DescriptorProto{rulesMessage("Request", fields)},
		Service: []*descriptorpb.ServiceDescriptorProto{{
			Name: proto.String("Small"),
			Method: []*descriptorpb.MethodDescriptorProto{{
				Name: proto.String("Do"), InputType: proto.String(".shapes.Request"), OutputType: proto.String(".shapes.Request"),
			}},
		}},
	}
	for _, name := range slices.Sorted(maps.Keys(others)) {
		file.MessageType = append(file.MessageType, rulesMessage(name, others[name]))
	}
	made, err := protodesc.NewFile(file, nil)
	require.NoError(t, err)
	return made.Messages().ByName("Request")
}

func rulesMessage(name string, fields []string) *descriptorpb.DescriptorProto {
	message := &descriptorpb.DescriptorProto{Name: proto.String(name)}
	var number int32
	for _, written := range fields {
		number++
		words := strings.Fields(written)
		field := rulesField(words[len(words)-1], number, words[len(words)-2])
		switch words[0] {
		case "repeated":
			field.Label = descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum()
		case "map":
			entry := strings.ToUpper(words[2][:1]) + words[2][1:] + "Entry"
			message.NestedType = append(message.NestedType, &descriptorpb.DescriptorProto{
				Name:    proto.String(entry),
				Field:   []*descriptorpb.FieldDescriptorProto{rulesField("key", 1, "string"), rulesField("value", 2, words[1])},
				Options: &descriptorpb.MessageOptions{MapEntry: proto.Bool(true)},
			})
			field = rulesField(words[2], number, name+"."+entry)
			field.Label = descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum()
		}
		message.Field = append(message.Field, field)
	}
	return message
}

func rulesField(name string, number int32, kind string) *descriptorpb.FieldDescriptorProto {
	field := &descriptorpb.FieldDescriptorProto{
		Name: proto.String(name), Number: proto.Int32(number), Label: descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
	}
	switch kind {
	case "string":
		field.Type = descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum()
	case "bool":
		field.Type = descriptorpb.FieldDescriptorProto_TYPE_BOOL.Enum()
	case "int64":
		field.Type = descriptorpb.FieldDescriptorProto_TYPE_INT64.Enum()
	case "Kind":
		field.Type, field.TypeName = descriptorpb.FieldDescriptorProto_TYPE_ENUM.Enum(), proto.String(".shapes.Kind")
	default:
		field.Type, field.TypeName = descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum(), proto.String(".shapes."+kind)
	}
	return field
}

func TestNewNames(t *testing.T) {
	t.Parallel()
	rulesNames(t)

	change := func(call string, by func(*identity.Rule)) func(map[string]identity.Rule) {
		return func(asks map[string]identity.Rule) {
			rule := asks[call]
			by(&rule)
			asks[call] = rule
		}
	}
	for name, c := range map[string]struct {
		change func(map[string]identity.Rule)
		says   []string
	}{
		"a call without a row": {
			func(asks map[string]identity.Rule) { delete(asks, "SetTenantRule") }, []string{"SetTenantRule has no row"},
		},
		"a row without a call": {
			func(asks map[string]identity.Rule) { asks["OpenEverything"] = identity.Rule{Ask: identity.AskOwnSpace} },
			[]string{"OpenEverything has a row", "is no call"},
		},
		"a tenant asked of a request that names none": {
			change("GetCurrentUser", func(rule *identity.Rule) { rule.Ask = identity.AskTenant }),
			[]string{"GetCurrentUser asks about a tenant and names none"},
		},
		"a change by the operator that asks nothing recent": {
			change("AdminCreateProject", func(rule *identity.Rule) { rule.Recent = false }),
			[]string{"AdminCreateProject changes something"},
		},
		"a call that nobody signs in for, which now asks": {
			change("RefreshToken", func(rule *identity.Rule) { rule.Ask = identity.AskSession }),
			[]string{"RefreshToken.refresh_token names something"},
		},
		"a change by a non-human identity that asks a person nothing recent": {
			change("DeleteUser", func(rule *identity.Rule) { rule.Recent = false }),
			[]string{"DeleteUser lets a non-human identity make a change"},
		},
		"a non-human identity let in and kept out": {
			change("DeleteUser", func(rule *identity.Rule) { rule.Human = true }),
			[]string{"DeleteUser lets a non-human identity make a change"},
		},
		"a non-human identity let in where it is no project's": {
			change("SetTenantRule", func(rule *identity.Rule) { rule.Human, rule.NonHuman = false, true }),
			[]string{"SetTenantRule lets a non-human identity make a change"},
		},
		"two at once": {
			func(asks map[string]identity.Rule) {
				delete(asks, "VerifyDomain")
				delete(asks, "SetTenantRule")
			}, []string{"SetTenantRule has no row", "VerifyDomain has no row"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			asks := maps.Clone(identity.Asks)
			c.change(asks)
			names, err := NewNames(rulesService(), asks)
			require.Error(t, err)
			assert.Nil(t, names)
			for _, says := range c.says {
				assert.ErrorContains(t, err, says)
			}
			var no *identity.Refusal
			assert.NotErrorAs(t, err, &no, "it is a fault and no refusal")
		})
	}

	small := rulesShape(t, []string{"string tenant_id"}, nil).ParentFile().Services().ByName("Small")
	_, err := NewNames(small, map[string]identity.Rule{"Do": {Ask: identity.AskTenant}})
	require.Error(t, err, "an entry that no request has any more is taken out")
	assert.ErrorContains(t, err, "user_id is in slots, and no request has such a field")
	assert.ErrorContains(t, err, "session_id is in left, and no request has such a field")
	assert.NotContains(t, err.Error(), "tenant_id is in slots")
}

func TestReadersOf(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		fields  []string
		others  map[string][]string
		readers []string
		unread  []string
		entries []string
	}{
		"at the top": {
			fields: []string{"string tenant_id", "string name"}, readers: []string{"tenant_id"}, entries: []string{"tenant_id"},
		},
		"inside messages": {
			fields:  []string{"Rule rule", "Look look", "string tenant_id"},
			others:  map[string][]string{"Rule": {"string tenant_id"}, "Look": {"Rule rule", "string user_id"}},
			readers: []string{"rule.tenant_id", "look.rule.tenant_id", "look.user_id", "tenant_id"},
			entries: []string{"tenant_id", "tenant_id", "user_id", "tenant_id"},
		},
		"an id that is a connection's only inside one": {
			fields: []string{"Any connection", "Any other"}, others: map[string][]string{"Any": {"string id"}},
			readers: []string{"connection.id"}, unread: []string{"other.id"}, entries: []string{"connection.id"},
		},
		"a field somebody else compares": {fields: []string{"string session_id"}, entries: []string{"session_id"}},
		"one that is left only inside a connection": {
			fields: []string{"Any connection", "string trier_user_id"}, others: map[string][]string{"Any": {"string trier_user_id"}},
			unread: []string{"trier_user_id"}, entries: []string{"connection.trier_user_id"},
		},
		"a field nobody knows": {fields: []string{"string steward_user_id"}, unread: []string{"steward_user_id"}},
		"a name that is no text": {
			fields: []string{"int64 address", "repeated string tenant_id"}, unread: []string{"address", "tenant_id"}, entries: []string{"address", "tenant_id"},
		},
		"a reason, as a text and as a word of ours": {
			fields: []string{"string reason", "Any inner"}, others: map[string][]string{"Any": {"Kind reason", "Kind role"}},
			readers: []string{"reason"}, entries: []string{"reason"},
		},
		"what only some may send": {
			fields:  []string{"repeated string duties", "bool project", "string note"},
			readers: []string{"duties", "project", "note"}, entries: []string{"duties", "project", "note"},
		},
		"what only some may send, as a number": {fields: []string{"int64 note"}, unread: []string{"note"}, entries: []string{"note"}},
		"several domains":                      {fields: []string{"repeated string domain_id"}, readers: []string{"domain_id"}, entries: []string{"domain_id"}},
		"in a list, where nothing can be asked": {
			fields: []string{"repeated Any inner"}, others: map[string][]string{"Any": {"string tenant_id", "string note", "string steward_id", "string key_id"}},
			unread: []string{"inner.tenant_id", "inner.steward_id"}, entries: []string{"tenant_id", "note", "key_id"},
		},
		"in a map": {
			fields: []string{"map Any inner", "map string labels", "map string note"}, others: map[string][]string{"Any": {"string user_id"}},
			unread: []string{"inner.user_id", "note"}, entries: []string{"user_id", "note"},
		},
		"a message that holds itself": {
			fields: []string{"Any inner"}, others: map[string][]string{"Any": {"Any inner", "string tenant_id", "Request request"}},
			readers: []string{"inner.tenant_id"}, entries: []string{"tenant_id"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := readersOf(rulesShape(t, c.fields, c.others))
			var readers []string
			for _, r := range got.readers {
				readers = append(readers, dotted(r.path))
			}
			assert.Equal(t, c.readers, readers)
			assert.Equal(t, c.unread, got.unread)
			assert.Equal(t, c.entries, got.entries)
		})
	}
}

func TestLooksLikeName(t *testing.T) {
	t.Parallel()
	for field, want := range map[string]bool{
		"string tenant_id":                 true,
		"repeated string steward_user_ids": true,
		"string new_email":                 true,
		"repeated string emails":           true,
		"string delivery_address":          true,
		"string role":                      true,
		"string app_role":                  true,
		"string enrolment_token":           true,
		"string id":                        true,
		"string username":                  true,
		"int64 row_id":                     false,
		"bool role":                        false,
		"Kind role":                        false,
		"string display_name":              false,
		"string code":                      false,
		"string roles_note":                false,
		"string identity":                  false,
	} {
		t.Run(field, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, want, looksLikeName(rulesShape(t, []string{field}, nil).Fields().Get(0)))
		})
	}
}

func TestAsksUnnamed(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		rule  identity.Rule
		field string
		want  string
	}{
		"a tenant's call":           {identity.Rule{Ask: identity.AskTenant}, "string tenant_id", "a tenant"},
		"a role in one's own space": {identity.Rule{Ask: identity.AskOwnSpace, Role: identity.RoleAdmin}, "string tenant_id", "a tenant"},
		"the same, proved recently": {identity.Rule{Ask: identity.AskOwnSpaceRecent, Role: identity.RoleAdmin}, "string tenant_id", "a tenant"},
		"a directory's credential":  {identity.Rule{Ask: identity.AskProject, Credential: directoryReader}, "string tenant_id", "a tenant"},
		"its owner, by itself":      {identity.Rule{Ask: identity.AskItsOwner}, "string non_human_identity_id", "an identity, an owner or a tenant"},
		"its owner, by the owner":   {identity.Rule{Ask: identity.AskItsOwner}, "string owner_user_id", "an identity, an owner or a tenant"},
		"its owner, by the tenant":  {identity.Rule{Ask: identity.AskItsOwner}, "string tenant_id", "an identity, an owner or a tenant"},
		"over a person":             {identity.Rule{Ask: identity.AskProject, Over: true}, "string user_id", "a person, an address or an invitation"},
		"over an address":           {identity.Rule{Ask: identity.AskProject, Over: true}, "string address", "a person, an address or an invitation"},
		"over an invitation":        {identity.Rule{Ask: identity.AskProject, Over: true}, "string invitation_id", "a person, an address or an invitation"},
		"over everybody":            {identity.Rule{Ask: identity.AskProject, Over: true}, "string tenant_id", "a person, an address or an invitation"},
		"oneself":                   {identity.Rule{Ask: identity.AskProject, Self: true}, "string user_id", "a person"},
		"somebody else":             {identity.Rule{Ask: identity.AskProject, Other: true}, "string user_id", "a person"},
		"a role given":              {identity.Rule{Ask: identity.AskProject, Grants: true}, "string role", "a role"},
		"an identity reached":       {identity.Rule{Ask: identity.AskProject, Reach: true}, "string non_human_identity_id", "an identity"},
		"an identity owned":         {identity.Rule{Ask: identity.AskProject, Owns: true}, "string non_human_identity_id", "an identity"},
		"a guardian's child":        {identity.Rule{Ask: identity.AskOwnSpace, Guardian: guardianManages}, "string child_user_id", "a child"},
		"a ticket":                  {identity.Rule{Ask: identity.AskOwnSpace, Ticket: "enrolment"}, "string enrolment_token", "a ticket"},
		"staff who say why":         {identity.Rule{Ask: identity.AskProject, Staff: true}, "string reason", "a reason"},
		"what an owner sets":        {identity.Rule{Ask: identity.AskProject, OwnerSets: "duties"}, "repeated string duties", "a field duties"},
		"what staff set":            {identity.Rule{Ask: identity.AskProject, StaffSets: "set_admins_may_change"}, "bool set_admins_may_change", "a field set_admins_may_change"},
		"what an admin sets":        {identity.Rule{Ask: identity.AskProject, AdminSets: "project"}, "bool project", "a field project"},
		"what a person sets":        {identity.Rule{Ask: identity.AskProject, HumanSets: []string{"note"}}, "string note", "a field note"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			with, without := readersOf(rulesShape(t, []string{c.field}, nil)), readersOf(rulesShape(t, []string{"string name"}, nil))
			assert.Empty(t, asksUnnamed(c.rule, with.readers))
			assert.Equal(t, []string{c.want}, asksUnnamed(c.rule, without.readers))
			c.rule.Ask = identity.AskNothing
			assert.Empty(t, asksUnnamed(c.rule, without.readers), "a call that asks nothing asks about nobody")
		})
	}

	renamed := identity.Rule{Ask: identity.AskOwnSpace, HumanSets: []string{"note", "username"}}
	readers := readersOf(rulesShape(t, []string{"string note", "string user_name"}, nil)).readers
	assert.Equal(t, []string{"a field username"}, asksUnnamed(renamed, readers))
	assert.Empty(t, asksUnnamed(identity.Rule{Ask: identity.AskProject, Staff: true, Held: true}, nil), "staff who only read say no why")
}

// rulesHeld is what a Named holds of a field of a request, by the field's name. It is written out here once more, so
// that a slot that puts a value in the wrong place does not prove itself.
var rulesHeld = map[string]func(identity.Named) []string{
	"project_id":            func(n identity.Named) []string { return []string{n.ProjectID} },
	"tenant_id":             func(n identity.Named) []string { return []string{n.TenantID} },
	"non_human_identity_id": func(n identity.Named) []string { return []string{n.NonHumanID} },
	"user_id":               func(n identity.Named) []string { return []string{n.UserID} },
	"address":               func(n identity.Named) []string { return []string{n.Address} },
	"owner_user_id":         func(n identity.Named) []string { return []string{n.OwnerUserID} },
	"child_user_id":         func(n identity.Named) []string { return []string{n.ChildUserID} },
	"managed_child_user_id": func(n identity.Named) []string { return []string{n.ChildUserID} },
	"domain_id":             func(n identity.Named) []string { return n.DomainIDs },
	"alias_of_domain_id":    func(n identity.Named) []string { return n.DomainIDs },
	"invitation_id":         func(n identity.Named) []string { return []string{n.InvitationID} },
	"connection_id":         func(n identity.Named) []string { return []string{n.ConnectionID} },
	"connection.id":         func(n identity.Named) []string { return []string{n.ConnectionID} },
	"role":                  func(n identity.Named) []string { return []string{n.GrantRole} },
	"enrolment_token":       func(n identity.Named) []string { return []string{n.Ticket} },
	"reason":                func(n identity.Named) []string { return []string{*n.Reason} },
}

// rulesFill puts into each text of a message its own name, turns each switch on, and gives each list of texts one. It
// goes into the messages inside but for those in lists and maps, and returns the names of what it filled. Of fields that
// exclude each other it fills the first.
func rulesFill(m protoreflect.Message, within string, depth int) []string {
	var filled []string
	for i := range m.Descriptor().Fields().Len() {
		field := m.Descriptor().Fields().Get(i)
		name := string(field.Name())
		if within == "connection" && (name == "id" || name == "domain_id") {
			name = within + "." + name
		}
		one := field.ContainingOneof()
		switch {
		case field.IsMap() || one != nil && m.WhichOneof(one) != nil:
			continue
		case field.Kind() == protoreflect.MessageKind:
			if !field.IsList() && depth > 0 {
				filled = append(filled, rulesFill(m.Mutable(field).Message(), name, depth-1)...)
			}
			continue
		case field.Kind() == protoreflect.StringKind && field.IsList():
			m.Mutable(field).List().Append(protoreflect.ValueOfString(name))
		case field.Kind() == protoreflect.StringKind:
			m.Set(field, protoreflect.ValueOfString(name))
		case field.Kind() == protoreflect.BoolKind && !field.IsList():
			m.Set(field, protoreflect.ValueOfBool(true))
		default:
			continue
		}
		filled = append(filled, name)
	}
	return filled
}

// rulesSent is an empty request of a call.
func rulesSent(tb testing.TB, names *Names, call string) proto.Message {
	tb.Helper()
	kind, err := protoregistry.GlobalTypes.FindMessageByName(names.calls[call].message.FullName())
	require.NoError(tb, err)
	return kind.New().Interface()
}

func TestNamed(t *testing.T) {
	t.Parallel()
	names := rulesNames(t)
	require.Len(t, names.calls, len(identity.Asks))

	for _, call := range slices.Sorted(maps.Keys(names.calls)) {
		sent := rulesSent(t, names, call)
		filled := rulesFill(sent.ProtoReflect(), "", 4)
		got, err := names.Named(call, sent)
		require.NoError(t, err, call)
		for _, field := range filled {
			slot, known := slots[field]
			switch {
			case !known:
			case slot.kept:
				assert.Contains(t, got.Sets, field, "%s.%s", call, field)
			default:
				require.Contains(t, rulesHeld, field, "a new slot is proved here too")
				assert.Contains(t, rulesHeld[field](got), field, "%s.%s", call, field)
			}
		}
		empty, err := names.Named(call, rulesSent(t, names, call))
		require.NoError(t, err, call)
		empty.Reason = nil
		assert.Equal(t, identity.Named{}, empty, "%s names nothing where nothing is sent", call)
	}

	same, err := names.Named("SetTenantRule", &identitypb.SetTenantRuleRequest{
		TenantId: rulesAcme, Rule: &identitypb.TenantRule{TenantId: rulesAcme}, SetBreakGlassUserIds: true,
	})
	require.NoError(t, err)
	assert.Equal(t, identity.Named{TenantID: rulesAcme, Reason: new(""), Sets: []string{"set_break_glass_user_ids"}}, same)

	inside, err := names.Named("SetTenantRule", &identitypb.SetTenantRuleRequest{Rule: &identitypb.TenantRule{TenantId: rulesAcme}, Reason: " why "})
	require.NoError(t, err)
	assert.Equal(t, identity.Named{TenantID: rulesAcme, Reason: new(" why ")}, inside, "a reason is read as it was sent")

	without, err := names.Named("SetTenantRule", &identitypb.SetTenantRuleRequest{TenantId: rulesAcme})
	require.NoError(t, err)
	assert.Equal(t, rulesAcme, without.TenantID, "a message that was not sent names nothing")

	two, err := names.Named("SetTenantRule", &identitypb.SetTenantRuleRequest{
		TenantId: rulesAcme, Rule: &identitypb.TenantRule{TenantId: rulesBeta},
	})
	assert.Empty(t, two)
	no := rulesAnswer(t, err, refusal.NamedTwo)
	assert.Equal(t, connect.CodeInvalidArgument, no.Code)
	assert.Equal(t, "the request names two different tenants", no.Say, "it says of what kind, and neither id")

	domains, err := names.Named("SetDomainAlias", &identitypb.SetDomainAliasRequest{
		TenantId: rulesAcme, DomainId: "domain-one", AliasOfDomainId: "domain-two",
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"domain-one", "domain-two"}, domains.DomainIDs)
	assert.Nil(t, domains.Reason, "a request without that field is told apart from one that leaves it empty")

	for name, fault := range map[string]struct {
		call string
		sent proto.Message
	}{
		"no call of the service":    {"OpenEverything", &identitypb.SetTenantRuleRequest{}},
		"the request of another":    {"SetTenantRule", &identitypb.SetDomainAliasRequest{}},
		"nothing where one is sent": {"SetTenantRule", nil},
	} {
		got, err := names.Named(fault.call, fault.sent)
		require.Error(t, err, name)
		assert.Empty(t, got, name)
		var no *identity.Refusal
		assert.NotErrorAs(t, err, &no, "%s is a fault and no refusal", name)
	}
}

func FuzzNamed(f *testing.F) {
	names := rulesNames(f)
	calls := slices.Sorted(maps.Keys(names.calls))
	for call, sent := range map[string]proto.Message{
		"SetTenantRule":  &identitypb.SetTenantRuleRequest{TenantId: rulesAcme, Rule: &identitypb.TenantRule{TenantId: rulesBeta}},
		"SetDomainAlias": &identitypb.SetDomainAliasRequest{DomainId: "domain-one", AliasOfDomainId: "domain-two"},
	} {
		wire, err := proto.Marshal(sent)
		require.NoError(f, err)
		f.Add(slices.Index(calls, call), wire)
	}
	f.Fuzz(func(t *testing.T, which int, wire []byte) {
		if which < 0 || which >= len(calls) {
			t.Skip("not a call")
		}
		call := calls[which]
		sent := rulesSent(t, names, call)
		if proto.Unmarshal(wire, sent) != nil {
			t.Skip("not a request of this call")
		}
		if _, err := names.Named(call, sent); err != nil {
			_ = rulesAnswer(t, err, refusal.NamedTwo)
		}
	})
}

func TestSlotPut(t *testing.T) {
	t.Parallel()
	text := protoreflect.ValueOfString
	var named identity.Named

	tenant := slots["tenant_id"]
	assert.True(t, tenant.put(&named, "tenant_id", text("")))
	assert.Empty(t, named, "an empty text names nothing")
	assert.True(t, tenant.put(&named, "tenant_id", text(rulesAcme)))
	assert.True(t, tenant.put(&named, "tenant_id", text(rulesAcme)), "the same one again")
	assert.True(t, tenant.put(&named, "tenant_id", text("")), "an empty one after it")
	assert.False(t, tenant.put(&named, "tenant_id", text(rulesBeta)), "another one")
	assert.Equal(t, identity.Named{TenantID: rulesAcme}, named, "the first one stays")

	domain := slots["domain_id"]
	for _, id := range []string{"domain-one", "", "domain-two", "domain-one"} {
		assert.True(t, domain.put(&named, "domain_id", text(id)))
	}
	assert.Equal(t, []string{"domain-one", "domain-two"}, named.DomainIDs)

	lists := (&identitypb.SetTenantRuleRequest{BreakGlassUserIds: []string{"domain-three", "domain-one"}}).ProtoReflect()
	field := lists.Descriptor().Fields().ByName("break_glass_user_ids")
	assert.True(t, domain.put(&named, "domain_id", lists.Get(field)))
	assert.Equal(t, []string{"domain-one", "domain-two", "domain-three"}, named.DomainIDs, "a list gives each of its texts")

	named = identity.Named{}
	noList := (&identitypb.SetTenantRuleRequest{}).ProtoReflect().Get(field)
	for name, v := range map[string]protoreflect.Value{
		"set_admins_may_change": protoreflect.ValueOfBool(false), "note": text(""), "duties": noList, "username": protoreflect.ValueOfInt64(1),
	} {
		assert.True(t, slots[name].put(&named, name, v))
	}
	assert.Empty(t, named.Sets, "a switch that is off, no text, no list and what nobody can send are not sent")
	assert.True(t, slots["set_admins_may_change"].put(&named, "set_admins_may_change", protoreflect.ValueOfBool(true)))
	assert.True(t, slots["note"].put(&named, "note", text("for the build")))
	assert.True(t, slots["duties"].put(&named, "duties", lists.Get(field)))
	assert.Equal(t, []string{"set_admins_may_change", "note", "duties"}, named.Sets)

	assert.Nil(t, named.Reason)
	assert.True(t, slots["reason"].put(&named, "reason", text("")))
	require.NotNil(t, named.Reason, "an empty reason was sent")
	assert.Empty(t, *named.Reason)
	assert.True(t, slots["reason"].put(&named, "reason", text(" why ")))
	assert.Equal(t, " why ", *named.Reason)
}
