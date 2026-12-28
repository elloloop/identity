package connect

import (
	"encoding/json"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/tenant"
)

// tenantCallsUnknown is a number that no list of the contract has.
const tenantCallsUnknown = 99

// tenantCallsRefused checks a refusal and returns it, for what else is in it.
func tenantCallsRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) identity.Refusal {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, reason, refused.Reason)
	assert.Equal(t, code, refused.Code)
	return *refused
}

// tenantCallsField is a field of a message, or of a message in it, by the names that lead there.
type tenantCallsField struct {
	path string
	what protoreflect.FieldDescriptor
}

// tenantCallsFields are the fields of a message that hold a value of their own: for a message in it, that one's. A list
// of messages is one value.
func tenantCallsFields(d protoreflect.MessageDescriptor, at string) []tenantCallsField {
	var found []tenantCallsField
	fields := d.Fields()
	for i := range fields.Len() {
		field := fields.Get(i)
		path := at + string(field.Name())
		if in := field.Message(); in != nil && !field.IsList() && in.FullName() != "google.protobuf.Timestamp" {
			found = append(found, tenantCallsFields(in, path+".")...)
			continue
		}
		found = append(found, tenantCallsField{path: path, what: field})
	}
	return found
}

// tenantCallsChanged is a copy of a message with one field of it changed.
func tenantCallsChanged[M proto.Message](whole M, path string, change func(in protoreflect.Message, field protoreflect.FieldDescriptor)) M {
	changed := proto.CloneOf(whole)
	in := changed.ProtoReflect()
	names := strings.Split(path, ".")
	last := len(names) - 1
	for _, name := range names[:last] {
		in = in.Mutable(in.Descriptor().Fields().ByName(protoreflect.Name(name))).Message()
	}
	change(in, in.Descriptor().Fields().ByName(protoreflect.Name(names[last])))
	return changed
}

// tenantCallsFill puts something into every field of a message. A text says where it stands, no two numbers are the
// same, a list has two, and a word is never the one that nothing said would mean.
func tenantCallsFill(m proto.Message) {
	var last int32
	for _, field := range tenantCallsFields(m.ProtoReflect().Descriptor(), "") {
		in := m.ProtoReflect()
		names := strings.Split(field.path, ".")
		for _, name := range names[:len(names)-1] {
			in = in.Mutable(in.Descriptor().Fields().ByName(protoreflect.Name(name))).Message()
		}
		last++
		if field.what.IsList() {
			list := in.Mutable(field.what).List()
			if field.what.Message() != nil {
				for range 2 {
					one := list.NewElement()
					tenantCallsFill(one.Message().Interface())
					list.Append(one)
				}
				continue
			}
			list.Append(tenantCallsValue(field, " one", 0, last))
			list.Append(tenantCallsValue(field, " two", 1, last))
			continue
		}
		in.Set(field.what, tenantCallsValue(field, "", 0, last))
	}
}

func tenantCallsValue(field tenantCallsField, ending string, fromLast int, number int32) protoreflect.Value {
	switch field.what.Kind() {
	case protoreflect.BoolKind:
		return protoreflect.ValueOfBool(true)
	case protoreflect.StringKind:
		return protoreflect.ValueOfString(field.path + ending)
	case protoreflect.Int32Kind:
		return protoreflect.ValueOfInt32(number)
	case protoreflect.Int64Kind:
		return protoreflect.ValueOfInt64(int64(number))
	case protoreflect.EnumKind:
		words := field.what.Enum().Values()
		return protoreflect.ValueOfEnum(words.Get(words.Len() - 1 - fromLast).Number())
	case protoreflect.MessageKind:
		return protoreflect.ValueOfMessage((&timestamppb.Timestamp{Seconds: int64(number)}).ProtoReflect())
	default:
		panic("nothing to fill " + field.path + " with")
	}
}

// tenantCallsAllRead checks that every field of a message changes what is read from it, but for those named, which
// change nothing.
func tenantCallsAllRead[M proto.Message](t *testing.T, whole M, read func(M) (any, error), leftOut ...string) {
	t.Helper()
	have, err := read(whole)
	require.NoError(t, err)
	for _, field := range tenantCallsFields(whole.ProtoReflect().Descriptor(), "") {
		without, err := read(tenantCallsChanged(whole, field.path, func(in protoreflect.Message, field protoreflect.FieldDescriptor) {
			in.Clear(field)
		}))
		same := err == nil && assert.ObjectsAreEqual(have, without)
		assert.Equal(t, slices.Contains(leftOut, field.path), same, field.path)
	}
}

// tenantCallsNoneEmpty checks that every field of a value is set, but for those named.
func tenantCallsNoneEmpty(t *testing.T, value any, empty ...string) {
	t.Helper()
	v := reflect.ValueOf(value)
	for _, field := range reflect.VisibleFields(v.Type()) {
		assert.Equal(t, slices.Contains(empty, field.Name), v.FieldByIndex(field.Index).IsZero(), field.Name)
	}
}

// tenantCallsAsk is a request to save a rule with something in every field.
func tenantCallsAsk() *identitypb.SetTenantRuleRequest {
	asked := &identitypb.SetTenantRuleRequest{}
	tenantCallsFill(asked)
	asked.TenantId, asked.Rule.TenantId = "acme", "acme"
	asked.Rule.Groups[0].GroupId, asked.Rule.Groups[1].GroupId = "legal", "sales"
	return asked
}

// tenantCallsRow is a rule as the table has it, with something in every field, and the message that says it.
func tenantCallsRow(t *testing.T) (identity.TenantRule, *identitypb.TenantRule) {
	t.Helper()
	asked := tenantCallsAsk()
	saving, err := ruleSavingOf(asked)
	require.NoError(t, err)
	row, m := saving.Rule, asked.GetRule()
	row.ProjectID, row.AdminsMayChange = "the project", []string{"guests.ways"}
	row.BreakGlassUserIDs, m.BreakGlassUserIds = []string{"alice", "bob"}, []string{"alice", "bob"}
	row.Version, m.Version = 7, 7
	row.UpdatedBy, m.UpdatedBy = "alice", "alice"
	row.UpdatedAtMs, m.UpdatedAt = 5001, msToTimestamp(5001)
	return row, m
}

func TestRuleSavingOf(t *testing.T) {
	t.Parallel()
	read := func(m *identitypb.SetTenantRuleRequest) (any, error) { return ruleSavingOf(m) }

	t.Run("every field arrives", func(t *testing.T) {
		t.Parallel()
		tenantCallsAllRead(t, tenantCallsAsk(), read,
			// The gate read the reason, and the server alone writes the others.
			"reason", "rule.version", "rule.updated_at", "rule.updated_by", "rule.break_glass_user_ids")
	})

	t.Run("each to its own place", func(t *testing.T) {
		t.Parallel()
		asked := tenantCallsAsk()
		saving, err := ruleSavingOf(asked)
		require.NoError(t, err)
		tenantCallsNoneEmpty(t, saving)
		tenantCallsNoneEmpty(t, saving.Rule,
			"ProjectID", "BreakGlassUserIDs", "AdminsMayChange", "Version", "UpdatedBy", "UpdatedAtMs")

		doors, err := tenant.ReadDoors(saving.Rule)
		require.NoError(t, err)
		sent := asked.GetRule()
		for name, door := range map[string]struct {
			sent *identitypb.DoorRule
			have identity.DoorRule
		}{
			"members":  {sent.GetMembers(), doors.Members},
			"guests":   {sent.GetGuests(), doors.Guests},
			"ours":     {sent.GetOurs(), *doors.Ours},
			"children": {sent.GetChildren(), *doors.Children},
		} {
			want, err := doorIn(name, door.sent)
			require.NoError(t, err)
			assert.Equal(t, want, door.have, name)
		}
		nonHuman, err := nonHumanIn(sent.GetNonHuman())
		require.NoError(t, err)
		assert.Equal(t, nonHuman, doors.NonHuman)
		programs, err := ruleProgramsIn(sent.GetPrograms())
		require.NoError(t, err)
		assert.Equal(t, programs, doors.Programs)
		groups, err := ruleGroupsIn(sent.GetGroups())
		require.NoError(t, err)
		assert.Equal(t, groups, doors.Groups)

		saving.Rule.Programs, saving.Rule.Groups = nil, nil
		saving.Rule.Members, saving.Rule.Guests, saving.Rule.Ours, saving.Rule.Children, saving.Rule.NonHuman = nil, nil, nil, nil, nil
		assert.Equal(t, tenant.Saving{
			TenantID: "acme",
			Rule: identity.TenantRule{
				TenantID:                 "acme",
				GuestsAllowed:            true,
				GuestsElsewhere:          identity.GuestsElsewhereNowhere,
				GuestsElsewhereTenantIDs: []string{"rule.guests_elsewhere_tenant_ids one", "rule.guests_elsewhere_tenant_ids two"},
				GuestsEndAfterDays:       sent.GetGuestsEndAfterDays(),
				AppPasswordsAllowed:      true,
				PasswordMinLength:        sent.GetPasswordMinLength(),
				AddressWays:              []string{identity.WayRecoveryCode, identity.WayAuthenticator},
				AddressProviders:         []string{"rule.address_providers one", "rule.address_providers two"},
				AttachedPhonesAllowed:    true,
				AttachedAddressesAllowed: true,
			},
			ExpectedVersion:    asked.GetExpectedVersion(),
			TryOnly:            true,
			UnlessShutOut:      true,
			BreakGlass:         []string{"break_glass_user_ids one", "break_glass_user_ids two"},
			SetBreakGlass:      true,
			AdminsMayChange:    []string{"admins_may_change one", "admins_may_change two"},
			SetAdminsMayChange: true,
		}, saving)
	})

	t.Run("ours and children left out are none, and empty they are doors", func(t *testing.T) {
		t.Parallel()
		asked := tenantCallsAsk()
		asked.Rule.Ours, asked.Rule.Children = nil, nil
		saving, err := ruleSavingOf(asked)
		require.NoError(t, err)
		doors, err := tenant.ReadDoors(saving.Rule)
		require.NoError(t, err)
		assert.Nil(t, doors.Ours)
		assert.Nil(t, doors.Children)

		asked.Rule.Ours, asked.Rule.Children = &identitypb.DoorRule{}, &identitypb.DoorRule{}
		saving, err = ruleSavingOf(asked)
		require.NoError(t, err)
		doors, err = tenant.ReadDoors(saving.Rule)
		require.NoError(t, err)
		assert.Equal(t, &identity.DoorRule{Address: identity.AddressAny}, doors.Ours)
		assert.Equal(t, &identity.DoorRule{Address: identity.AddressAny}, doors.Children)
	})

	t.Run("members and guests left out ask nothing", func(t *testing.T) {
		t.Parallel()
		asked := tenantCallsAsk()
		asked.Rule.Members, asked.Rule.Guests, asked.Rule.NonHuman = nil, nil, nil
		saving, err := ruleSavingOf(asked)
		require.NoError(t, err)
		doors, err := tenant.ReadDoors(saving.Rule)
		require.NoError(t, err)
		assert.Equal(t, identity.DoorRule{Address: identity.AddressAny}, doors.Members)
		assert.Equal(t, identity.DoorRule{Address: identity.AddressAny}, doors.Guests)
		assert.Equal(t, identity.NonHumanRule{MayAdd: identity.NonHumanAddOwnersAdmins}, doors.NonHuman)
	})

	t.Run("programs left out are what the project says", func(t *testing.T) {
		t.Parallel()
		asked := tenantCallsAsk()
		asked.Rule.Programs = nil
		saving, err := ruleSavingOf(asked)
		require.NoError(t, err)
		assert.JSONEq(t, `{}`, string(saving.Rule.Programs))
	})

	t.Run("groups left out are none", func(t *testing.T) {
		t.Parallel()
		asked := tenantCallsAsk()
		asked.Rule.Groups = nil
		saving, err := ruleSavingOf(asked)
		require.NoError(t, err)
		assert.JSONEq(t, `[]`, string(saving.Rule.Groups))
	})

	t.Run("the rule must be there and of the company that is named", func(t *testing.T) {
		t.Parallel()
		for name, asked := range map[string]*identitypb.SetTenantRuleRequest{
			"no rule":             {TenantId: "acme"},
			"another company's":   {TenantId: "acme", Rule: &identitypb.TenantRule{TenantId: "beta"}},
			"no company's":        {TenantId: "acme", Rule: &identitypb.TenantRule{}},
			"no company is asked": {Rule: &identitypb.TenantRule{TenantId: "acme"}},
		} {
			_, err := ruleSavingOf(asked)
			tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.TenantRequestInvalid)
			assert.NotContains(t, err.Error(), "beta", name)
		}
	})

	t.Run("a number nobody knows is refused by the name of its field", func(t *testing.T) {
		t.Parallel()
		found := 0
		for _, field := range tenantCallsFields((&identitypb.SetTenantRuleRequest{}).ProtoReflect().Descriptor(), "") {
			if field.what.Kind() != protoreflect.EnumKind {
				continue
			}
			found++
			name := strings.TrimPrefix(field.path, "rule.")
			_, err := ruleSavingOf(tenantCallsChanged(tenantCallsAsk(), field.path, tenantCallsNumber(tenantCallsUnknown)))
			assert.Contains(t, tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.RuleInvalid).Say, name+" ")

			_, err = ruleSavingOf(tenantCallsChanged(tenantCallsAsk(), field.path, tenantCallsNumber(0)))
			if !field.what.IsList() && name != "guests_elsewhere" && name != "programs.allowed" {
				assert.NoError(t, err, "%s may be left out", name)
				continue
			}
			assert.Contains(t, tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.RuleInvalid).Say, name+" ")
		}
		assert.Equal(t, 12, found, "the ways and the address of four doors, address_ways, guests_elsewhere, may_add and programs.allowed")
	})
}

// tenantCallsNumber writes a number into a field with words, or puts it at the end of a list of them.
func tenantCallsNumber(number protoreflect.EnumNumber) func(protoreflect.Message, protoreflect.FieldDescriptor) {
	return func(in protoreflect.Message, field protoreflect.FieldDescriptor) {
		if field.IsList() {
			in.Mutable(field).List().Append(protoreflect.ValueOfEnum(number))
			return
		}
		in.Set(field, protoreflect.ValueOfEnum(number))
	}
}

func TestRuleProto(t *testing.T) {
	t.Parallel()

	t.Run("every field of the row is in the message", func(t *testing.T) {
		t.Parallel()
		row, want := tenantCallsRow(t)
		got, err := ruleProto(row)
		require.NoError(t, err)
		callsSame(t, want, got)
		callsAllSet(t, got)
		callsAllArrive(t, row, func(rule identity.TenantRule) proto.Message {
			m, err := ruleProto(rule)
			if err != nil { // A row without guests_elsewhere cannot be read.
				return &identitypb.TenantRule{}
			}
			return m
		}, "ProjectID", "AdminsMayChange")
	})

	t.Run("no ours and an empty ours differ", func(t *testing.T) {
		t.Parallel()
		row, _ := tenantCallsRow(t)
		row.Ours, row.Children = nil, nil
		m, err := ruleProto(row)
		require.NoError(t, err)
		assert.Nil(t, m.GetOurs())
		assert.Nil(t, m.GetChildren())

		row.Ours, row.Children = json.RawMessage(`{}`), json.RawMessage(`{}`)
		m, err = ruleProto(row)
		require.NoError(t, err)
		callsSame(t, &identitypb.DoorRule{Address: identitypb.AddressRule_ADDRESS_RULE_ANY}, m.GetOurs())
		callsSame(t, &identitypb.DoorRule{Address: identitypb.AddressRule_ADDRESS_RULE_ANY}, m.GetChildren())
	})

	t.Run("a rule that says nothing of programs says so", func(t *testing.T) {
		t.Parallel()
		for _, raw := range []json.RawMessage{nil, json.RawMessage(`null`), json.RawMessage(`{}`), json.RawMessage(" {} ")} {
			row, _ := tenantCallsRow(t)
			row.Programs = raw
			m, err := ruleProto(row)
			require.NoError(t, err)
			assert.Nil(t, m.GetPrograms(), string(raw))
		}
	})

	t.Run("a rule with none for a group", func(t *testing.T) {
		t.Parallel()
		for _, raw := range []json.RawMessage{nil, json.RawMessage(`null`), json.RawMessage(`[]`)} {
			row, _ := tenantCallsRow(t)
			row.Groups = raw
			m, err := ruleProto(row)
			require.NoError(t, err)
			assert.Empty(t, m.GetGroups(), string(raw))
		}
	})

	t.Run("the project's default says nobody changed it", func(t *testing.T) {
		t.Parallel()
		row, _ := tenantCallsRow(t)
		row.Version, row.UpdatedAtMs, row.UpdatedBy = 0, 0, ""
		m, err := ruleProto(row)
		require.NoError(t, err)
		assert.Zero(t, m.GetVersion())
		assert.Nil(t, m.GetUpdatedAt())
		assert.Empty(t, m.GetUpdatedBy())
	})

	t.Run("a part that cannot be read is an error", func(t *testing.T) {
		t.Parallel()
		for name, spoil := range map[string]func(*identity.TenantRule){
			"members":             func(r *identity.TenantRule) { r.Members = json.RawMessage(`{"ways":`) },
			"guests":              func(r *identity.TenantRule) { r.Guests = json.RawMessage(`{"nobody_knows":1}`) },
			"ours":                func(r *identity.TenantRule) { r.Ours = json.RawMessage(`[]`) },
			"children":            func(r *identity.TenantRule) { r.Children = json.RawMessage(`{"address":"some"}`) },
			"non_human":           func(r *identity.TenantRule) { r.NonHuman = json.RawMessage(`{"nobody_knows":1}`) },
			"guests_elsewhere":    func(r *identity.TenantRule) { r.GuestsElsewhere = "somewhere" },
			"a field of programs": func(r *identity.TenantRule) { r.Programs = json.RawMessage(`{"nobody_knows":1}`) },
			"a word of programs":  func(r *identity.TenantRule) { r.Programs = json.RawMessage(`{"allowed":"some"}`) },
			"groups":              func(r *identity.TenantRule) { r.Groups = json.RawMessage(`{"group_id":"legal"}`) },
			"a field of a group":  func(r *identity.TenantRule) { r.Groups = json.RawMessage(`[{"group_id":"legal","nobody_knows":1}]`) },
			"a rule of a group": func(r *identity.TenantRule) {
				r.Groups = json.RawMessage(`[{"group_id":"legal","rule":{"address":"some"}}]`)
			},
		} {
			row, _ := tenantCallsRow(t)
			spoil(&row)
			m, err := ruleProto(row)
			assert.ErrorContains(t, err, "acme", name)
			assert.Nil(t, m, name)
		}
	})
}

func TestRuleThereAndBack(t *testing.T) {
	t.Parallel()
	for name, programs := range map[string]json.RawMessage{
		"with a word on programs":    nil,
		"with none, as it is stored": json.RawMessage(`{}`),
	} {
		row, _ := tenantCallsRow(t)
		if programs != nil {
			row.Programs = programs
		}
		m, err := ruleProto(row)
		require.NoError(t, err, name)
		saving, err := ruleSavingOf(&identitypb.SetTenantRuleRequest{TenantId: "acme", Rule: m})
		require.NoError(t, err, name)

		// What only the server knows of a rule does not come back with it.
		row.ProjectID, row.AdminsMayChange, row.BreakGlassUserIDs = "", nil, nil
		row.Version, row.UpdatedBy, row.UpdatedAtMs = 0, "", 0
		assert.Equal(t, row, saving.Rule, name)
	}
}

// tenantCallsDoor is a door with something in every field, and the message that says it.
func tenantCallsDoor() (identity.DoorRule, *identitypb.DoorRule) {
	m := &identitypb.DoorRule{}
	tenantCallsFill(m)
	return identity.DoorRule{
		Ways:                   []string{identity.WayRecoveryCode, identity.WayAuthenticator},
		Providers:              []string{"providers one", "providers two"},
		Address:                identity.AddressOnOurDomains,
		TwoSteps:               true,
		AgainAfterSeconds:      m.GetAgainAfterSeconds(),
		IdleSeconds:            m.GetIdleSeconds(),
		VerifiedPhone:          true,
		PhoneCallingCodes:      []string{"phone_calling_codes one", "phone_calling_codes two"},
		OwnWayToo:              true,
		TakesOtherTenantsSteps: true,
		TakesStepsOfTenantIDs:  []string{"takes_steps_of_tenant_ids one", "takes_steps_of_tenant_ids two"},
		Networks:               []string{"networks one", "networks two"},
	}, m
}

func TestDoorIn(t *testing.T) {
	t.Parallel()
	want, sent := tenantCallsDoor()
	door, err := doorIn("guests", sent)
	require.NoError(t, err)
	assert.Equal(t, want, door)
	tenantCallsNoneEmpty(t, door)
	tenantCallsAllRead(t, sent, func(m *identitypb.DoorRule) (any, error) { return doorIn("guests", m) })

	for name, c := range map[string]struct {
		sent *identitypb.DoorRule
		want identity.DoorRule
	}{
		"nothing sent":     {nil, identity.DoorRule{}},
		"no address rule":  {&identitypb.DoorRule{TwoSteps: true}, identity.DoorRule{TwoSteps: true, Address: identity.AddressAny}},
		"any address":      {&identitypb.DoorRule{Address: identitypb.AddressRule_ADDRESS_RULE_ANY}, identity.DoorRule{Address: identity.AddressAny}},
		"the one they use": {&identitypb.DoorRule{Address: identitypb.AddressRule_ADDRESS_RULE_THE_ONE_THEY_BELONG_BY}, identity.DoorRule{Address: identity.AddressTheOneTheyBelong}},
		// A door with an empty list of ways takes nothing, and none was asked for.
		"an empty list of ways": {&identitypb.DoorRule{Ways: []identitypb.Way{}}, identity.DoorRule{Address: identity.AddressAny}},
	} {
		door, err := doorIn("guests", c.sent)
		require.NoError(t, err, name)
		assert.Equal(t, c.want, door, name)
	}

	for name, c := range map[string]struct {
		sent *identitypb.DoorRule
		say  string
	}{
		"an unknown way":          {&identitypb.DoorRule{Ways: []identitypb.Way{identitypb.Way_WAY_PASSKEY, tenantCallsUnknown}}, "guests.ways "},
		"a way that is none":      {&identitypb.DoorRule{Ways: []identitypb.Way{identitypb.Way_WAY_UNSPECIFIED}}, "guests.ways "},
		"an unknown address rule": {&identitypb.DoorRule{Address: tenantCallsUnknown}, "guests.address "},
	} {
		door, err := doorIn("guests", c.sent)
		assert.Contains(t, tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.RuleInvalid).Say, c.say, name)
		assert.Zero(t, door, name)
	}
}

func TestDoorOut(t *testing.T) {
	t.Parallel()
	door, want := tenantCallsDoor()
	got := doorOut(door)
	callsSame(t, want, got)
	callsAllSet(t, got)
	callsAllArrive(t, door, func(d identity.DoorRule) proto.Message { return doorOut(d) })

	open := &identitypb.DoorRule{Address: identitypb.AddressRule_ADDRESS_RULE_ANY}
	callsSame(t, open, doorOut(identity.DoorRule{}))
	callsSame(t, open, doorOut(identity.DoorRule{Address: identity.AddressAny}))
	// A word that is none of them is not said to be any.
	callsSame(t, &identitypb.DoorRule{}, doorOut(identity.DoorRule{Address: "some"}))
}

func TestNonHumanIn(t *testing.T) {
	t.Parallel()
	sent := &identitypb.NonHumanRule{}
	tenantCallsFill(sent)
	rule, err := nonHumanIn(sent)
	require.NoError(t, err)
	assert.Equal(t, identity.NonHumanRule{
		MayAdd:             identity.NonHumanAddMembers,
		MaxKeyAgeSeconds:   sent.GetMaxKeyAgeSeconds(),
		Networks:           []string{"networks one", "networks two"},
		OwnerWithinSeconds: sent.GetOwnerWithinSeconds(),
	}, rule)
	tenantCallsNoneEmpty(t, rule)
	tenantCallsAllRead(t, sent, func(m *identitypb.NonHumanRule) (any, error) { return nonHumanIn(m) })

	for name, c := range map[string]struct {
		sent *identitypb.NonHumanRule
		want string
	}{
		"nothing sent":      {nil, identity.NonHumanAddOwnersAdmins},
		"not set":           {&identitypb.NonHumanRule{}, identity.NonHumanAddOwnersAdmins},
		"nobody":            {&identitypb.NonHumanRule{MayAdd: identitypb.NonHumanAdd_NON_HUMAN_ADD_NOBODY}, identity.NonHumanAddNobody},
		"owners and admins": {&identitypb.NonHumanRule{MayAdd: identitypb.NonHumanAdd_NON_HUMAN_ADD_OWNERS_AND_ADMINS}, identity.NonHumanAddOwnersAdmins},
		"members":           {&identitypb.NonHumanRule{MayAdd: identitypb.NonHumanAdd_NON_HUMAN_ADD_MEMBERS}, identity.NonHumanAddMembers},
	} {
		rule, err := nonHumanIn(c.sent)
		require.NoError(t, err, name)
		assert.Equal(t, identity.NonHumanRule{MayAdd: c.want}, rule, name)
	}

	_, err = nonHumanIn(&identitypb.NonHumanRule{MayAdd: tenantCallsUnknown})
	assert.Contains(t, tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.RuleInvalid).Say, "non_human.may_add ")
}

func TestNonHumanOut(t *testing.T) {
	t.Parallel()
	want := &identitypb.NonHumanRule{}
	tenantCallsFill(want)
	rule := identity.NonHumanRule{
		MayAdd:             identity.NonHumanAddMembers,
		MaxKeyAgeSeconds:   want.GetMaxKeyAgeSeconds(),
		Networks:           []string{"networks one", "networks two"},
		OwnerWithinSeconds: want.GetOwnerWithinSeconds(),
	}
	got := nonHumanOut(rule)
	callsSame(t, want, got)
	callsAllSet(t, got)
	callsAllArrive(t, rule, func(n identity.NonHumanRule) proto.Message { return nonHumanOut(n) })

	for word, number := range map[string]identitypb.NonHumanAdd{
		"":                               identitypb.NonHumanAdd_NON_HUMAN_ADD_OWNERS_AND_ADMINS,
		identity.NonHumanAddNobody:       identitypb.NonHumanAdd_NON_HUMAN_ADD_NOBODY,
		identity.NonHumanAddOwnersAdmins: identitypb.NonHumanAdd_NON_HUMAN_ADD_OWNERS_AND_ADMINS,
		identity.NonHumanAddMembers:      identitypb.NonHumanAdd_NON_HUMAN_ADD_MEMBERS,
		"everybody":                      identitypb.NonHumanAdd_NON_HUMAN_ADD_UNSPECIFIED,
	} {
		callsSame(t, &identitypb.NonHumanRule{MayAdd: number}, nonHumanOut(identity.NonHumanRule{MayAdd: word}))
	}
}

func TestRulePrograms(t *testing.T) {
	t.Parallel()
	sent := &identitypb.ProgramRule{}
	tenantCallsFill(sent)
	shown := func(t *testing.T, says *identity.ProgramRule) *identitypb.ProgramRule {
		t.Helper()
		rule, err := tenant.WithDoors(identity.TenantRule{TenantID: "acme"}, tenant.Doors{Programs: says})
		require.NoError(t, err)
		m, err := ruleProgramsOut(rule)
		require.NoError(t, err)
		return m
	}

	t.Run("every field arrives in its own place, and comes back", func(t *testing.T) {
		t.Parallel()
		says, err := ruleProgramsIn(sent)
		require.NoError(t, err)
		assert.Equal(t, &identity.ProgramRule{
			Allowed:             identity.ProgramsNobody,
			ChangesAllowed:      true,
			LongestSeconds:      sent.GetLongestSeconds(),
			TokensByHandAllowed: true,
			CodesAllowed:        true,
			AnyNetwork:          true,
			NonHumanAllowed:     true,
			GuestsAllowed:       true,
			GroupIDs:            []string{"group_ids one", "group_ids two"},
		}, says)
		tenantCallsNoneEmpty(t, *says)
		tenantCallsAllRead(t, sent, func(m *identitypb.ProgramRule) (any, error) { return ruleProgramsIn(m) })

		got := shown(t, says)
		callsSame(t, sent, got)
		callsAllSet(t, got)
	})

	t.Run("what is sent as off is kept as off, whatever is usual", func(t *testing.T) {
		t.Parallel()
		off := &identitypb.ProgramRule{Allowed: identitypb.ProgramsAllowed_PROGRAMS_ALLOWED_ANY}
		says, err := ruleProgramsIn(off)
		require.NoError(t, err)
		callsSame(t, off, shown(t, says))
	})

	t.Run("an empty one does not say which programs", func(t *testing.T) {
		t.Parallel()
		says, err := ruleProgramsIn(&identitypb.ProgramRule{})
		assert.Contains(t, tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.RuleInvalid).Say, "programs.allowed ")
		assert.Nil(t, says)
	})

	t.Run("a default that says a part of it is shown whole", func(t *testing.T) {
		t.Parallel()
		got, err := ruleProgramsOut(identity.TenantRule{TenantID: "acme", Programs: json.RawMessage(`{"allowed":"known"}`)})
		require.NoError(t, err)
		callsSame(t, &identitypb.ProgramRule{
			Allowed: identitypb.ProgramsAllowed_PROGRAMS_ALLOWED_KNOWN, ChangesAllowed: true, TokensByHandAllowed: true, NonHumanAllowed: true,
		}, got)
	})
}

func TestRuleGroups(t *testing.T) {
	t.Parallel()
	door, m := tenantCallsDoor()
	sent := []*identitypb.GroupRule{
		{GroupId: "sales", Rule: m},
		{GroupId: "legal", Rule: &identitypb.DoorRule{TwoSteps: true, Address: identitypb.AddressRule_ADDRESS_RULE_ANY}},
	}

	t.Run("each group has its rule, in the order sent, and they come back", func(t *testing.T) {
		t.Parallel()
		rules, err := ruleGroupsIn(sent)
		require.NoError(t, err)
		assert.Equal(t, []identity.GroupRule{
			{GroupID: "sales", Rule: door},
			{GroupID: "legal", Rule: identity.DoorRule{TwoSteps: true, Address: identity.AddressAny}},
		}, rules)

		got := ruleGroupsOut(rules)
		require.Len(t, got, len(sent))
		for i := range sent {
			callsSame(t, sent[i], got[i])
		}
	})

	t.Run("a group's rule is there, and asks nothing only where that is what it says", func(t *testing.T) {
		t.Parallel()
		rules, err := ruleGroupsIn([]*identitypb.GroupRule{sent[0], {GroupId: "legal"}})
		assert.Contains(t, tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.RuleInvalid).Say, "groups[1].rule ")
		assert.Nil(t, rules)

		rules, err = ruleGroupsIn([]*identitypb.GroupRule{{GroupId: "legal", Rule: &identitypb.DoorRule{}}})
		require.NoError(t, err)
		assert.Equal(t, []identity.GroupRule{{GroupID: "legal", Rule: identity.DoorRule{Address: identity.AddressAny}}}, rules)
	})

	t.Run("a number nobody knows is refused by the name of its field", func(t *testing.T) {
		t.Parallel()
		for field, rule := range map[string]*identitypb.DoorRule{
			"groups[1].rule.ways ":    {Ways: []identitypb.Way{tenantCallsUnknown}},
			"groups[1].rule.address ": {Address: tenantCallsUnknown},
		} {
			rules, err := ruleGroupsIn([]*identitypb.GroupRule{sent[0], {GroupId: "legal", Rule: rule}})
			assert.Contains(t, tenantCallsRefused(t, err, connect.CodeInvalidArgument, refusal.RuleInvalid).Say, field)
			assert.Nil(t, rules)
		}
	})
}

// tenantCallsWords checks that every number of a list in the contract but UNSPECIFIED has a word, and no other has it.
func tenantCallsWords[N interface {
	~int32
	protoreflect.Enum
}](t *testing.T, words map[N]string) {
	t.Helper()
	var none N
	numbers := none.Descriptor().Values()
	assert.Len(t, words, numbers.Len()-1)
	for i := range numbers.Len() {
		value := numbers.Get(i)
		word, known := words[N(value.Number())]
		if value.Number() == 0 {
			assert.False(t, known, string(value.Name()))
			continue
		}
		assert.True(t, known, string(value.Name()))
		assert.NotEmpty(t, word, string(value.Name()))
		assert.Equal(t, N(value.Number()), numberOf(words, word), string(value.Name()))
	}
	assert.Zero(t, numberOf(words, ""))
	assert.Zero(t, numberOf(words, "none of them"))
}

func TestRuleWords(t *testing.T) {
	t.Parallel()
	tenantCallsWords(t, ruleWays)
	tenantCallsWords(t, ruleAddresses)
	tenantCallsWords(t, ruleElsewhere)
	tenantCallsWords(t, ruleMayAdd)
	tenantCallsWords(t, rulePrograms)
}

func TestWayWords(t *testing.T) {
	t.Parallel()
	numbers := identitypb.Way(0).Descriptor().Values()
	for i := range numbers.Len() {
		way := identitypb.Way(numbers.Get(i).Number())
		word, known := wayWord(way)
		assert.Equal(t, way != identitypb.Way_WAY_UNSPECIFIED, known, way.String())
		if known {
			assert.Equal(t, way, wayNumber(word), way.String())
		}
	}
	for _, way := range []identitypb.Way{identitypb.Way_WAY_UNSPECIFIED, tenantCallsUnknown} {
		word, known := wayWord(way)
		assert.False(t, known)
		assert.Empty(t, word)
	}
}

func TestWayNumber(t *testing.T) {
	t.Parallel()
	for word, way := range map[string]identitypb.Way{
		identity.WayEmailCode:     identitypb.Way_WAY_EMAIL_CODE,
		identity.WayPhoneCode:     identitypb.Way_WAY_PHONE_CODE,
		identity.WayPassword:      identitypb.Way_WAY_PASSWORD,
		identity.WayPasskey:       identitypb.Way_WAY_PASSKEY,
		identity.WayProvider:      identitypb.Way_WAY_PROVIDER,
		identity.WayCompany:       identitypb.Way_WAY_COMPANY,
		identity.WayAuthenticator: identitypb.Way_WAY_AUTHENTICATOR,
		identity.WayRecoveryCode:  identitypb.Way_WAY_RECOVERY_CODE,
		// These are proofs somebody has, and no rule can ask for them.
		identity.WayAnonymous: identitypb.Way_WAY_UNSPECIFIED,
		identity.WayEarlier:   identitypb.Way_WAY_UNSPECIFIED,
		"":                    identitypb.Way_WAY_UNSPECIFIED,
	} {
		assert.Equal(t, way, wayNumber(word), word)
	}
}

func TestShutOutProto(t *testing.T) {
	t.Parallel()
	row, rule := tenantCallsRow(t)
	saved := tenant.Saved{
		Rule: row, Saved: true,
		ShutOut: tenant.ShutOut{Members: 1, Guests: 2, Others: 3, Tenants: 4, Used: 5, Attached: 6, NonHumans: 7},
	}
	want := &identitypb.SetTenantRuleResponse{
		Rule: rule, Saved: true,
		MembersWithoutAWay: 1, GuestsWithoutAWay: 2, OthersWithoutAWay: 3, OtherTenants: 4, AddressesUsedElsewhere: 5,
		AttachedRemoved: 6, NonHumanWithoutAWay: 7,
	}

	t.Run("every count is in its own field", func(t *testing.T) {
		t.Parallel()
		got, err := shutOutProto(saved)
		require.NoError(t, err)
		callsSame(t, want, got)
		callsAllSet(t, got)
		tenantCallsNoneEmpty(t, saved.ShutOut)
	})

	t.Run("a try", func(t *testing.T) {
		t.Parallel()
		tried := saved
		tried.Saved = false
		got, err := shutOutProto(tried)
		require.NoError(t, err)
		assert.False(t, got.GetSaved())
		assert.EqualValues(t, 1, got.GetMembersWithoutAWay())
	})

	t.Run("beside the rule there are counts and no names", func(t *testing.T) {
		t.Parallel()
		fields := want.ProtoReflect().Descriptor().Fields()
		for i := range fields.Len() {
			if field := fields.Get(i); field.Name() != "rule" {
				assert.Contains(t, []protoreflect.Kind{protoreflect.Int32Kind, protoreflect.BoolKind}, field.Kind(), string(field.Name()))
			}
		}
	})

	t.Run("a count too large for the message is the largest it takes", func(t *testing.T) {
		t.Parallel()
		many := saved
		many.ShutOut.Members = math.MaxInt32 + 1
		got, err := shutOutProto(many)
		require.NoError(t, err)
		assert.EqualValues(t, math.MaxInt32, got.GetMembersWithoutAWay())
	})

	t.Run("a rule that cannot be read is an error", func(t *testing.T) {
		t.Parallel()
		broken := saved
		broken.Rule.Guests = json.RawMessage(`{`)
		got, err := shutOutProto(broken)
		assert.Error(t, err)
		assert.Nil(t, got)
	})
}

func TestTenantProto(t *testing.T) {
	t.Parallel()
	filled := callsFilled[identity.Tenant]()
	got := tenantProto(filled)
	callsAllSet(t, got)
	callsAllArrive(t, filled, func(company identity.Tenant) proto.Message { return tenantProto(company) },
		"ProjectID", "CreatorOperatorKind")

	for _, status := range []string{"latent", "claimed", "suspended"} {
		callsSame(t, &identitypb.Tenant{
			Id: "acme", Name: "Acme", PrimaryDomain: "acme.example", Status: status, CreatedBy: "alice",
			CreatedAt: &timestamppb.Timestamp{Seconds: 1}, UpdatedAt: &timestamppb.Timestamp{Seconds: 2},
		}, tenantProto(identity.Tenant{
			ID: "acme", ProjectID: "the project", Name: "Acme", PrimaryDomain: "acme.example", Status: status, CreatedBy: "alice",
			CreatedAtMs: 1000, UpdatedAtMs: 2000,
		}))
	}
	nobodys := tenantProto(identity.Tenant{ID: "beta", CreatorOperatorKind: "tenant_operator", CreatedAtMs: 1000})
	assert.Empty(t, nobodys.GetCreatedBy())
	assert.NotContains(t, prototext.Format(nobodys), "tenant_operator")
}

func TestTenantDomainProto(t *testing.T) {
	t.Parallel()
	filled := callsFilled[identity.Domain]()
	got := tenantDomainProto(filled)
	callsAllSet(t, got)
	callsAllArrive(t, filled, func(domain identity.Domain) proto.Message { return tenantDomainProto(domain) },
		"ProjectID", "LegacyTxtChallenge")

	for _, status := range []string{"pending", "failed", "waiting"} {
		callsSame(t, &identitypb.Domain{
			Id: "d1", TenantId: "acme", Domain: "acme.example", VerificationMethod: "dns_txt", Status: status,
			CreatedAt: &timestamppb.Timestamp{Seconds: 1}, UpdatedAt: &timestamppb.Timestamp{Seconds: 2},
		}, tenantDomainProto(identity.Domain{
			ID: "d1", ProjectID: "the project", TenantID: "acme", Domain: "acme.example", VerificationMethod: "dns_txt", Status: status,
			CreatedAtMs: 1000, UpdatedAtMs: 2000,
		}))
	}
	for _, by := range []string{"product", "tenant"} {
		assert.True(t, tenantDomainProto(identity.Domain{MailboxesHere: true, MailboxesSaidBy: by}).GetMailboxesHere())
		assert.Equal(t, by, tenantDomainProto(identity.Domain{MailboxesHere: true, MailboxesSaidBy: by}).GetMailboxesSaidBy())
	}
	alias := tenantDomainProto(identity.Domain{
		ID: "d2", TenantID: "acme", Domain: "acme.test", VerificationMethod: "staff", Status: "verified", VerifiedAtMs: 3000,
		AllowJoin: true, AliasOfDomainID: "d1", CreatedAtMs: 1000, UpdatedAtMs: 3000,
	})
	callsSame(t, &identitypb.Domain{
		Id: "d2", TenantId: "acme", Domain: "acme.test", VerificationMethod: "staff", Status: "verified",
		VerifiedAt: &timestamppb.Timestamp{Seconds: 3}, AllowJoin: true, AliasOfDomainId: "d1",
		CreatedAt: &timestamppb.Timestamp{Seconds: 1}, UpdatedAt: &timestamppb.Timestamp{Seconds: 3},
	}, alias)
}

func TestTenantAddressProto(t *testing.T) {
	t.Parallel()
	row := func(change func(*tenant.Address)) tenant.Address {
		a := tenant.Address{TenantAddressRow: store.TenantAddressRow{Identifier: identity.Identifier{
			ID: "i1", ProjectID: "the project", UserID: "alice", Kind: identity.KindEmail, Address: "alice@acme.example",
			Value: "alice@acme.example", Domain: "acme.example", Use: identity.ForSignIn, State: identity.IdentifierActive,
			AddedAtMs: 1000, ProvedAtMs: 2000,
		}, AccountKind: "personal"}}
		change(&a)
		return a
	}

	for name, c := range map[string]struct {
		have tenant.Address
		want *identitypb.TenantAddress
	}{
		"a member": {
			row(func(a *tenant.Address) { a.Member, a.Also = true, []string{"alice@acme.test"} }),
			&identitypb.TenantAddress{
				Address: "alice@acme.example", IsMember: true, AccountKind: identitypb.AccountKind_ACCOUNT_KIND_PERSONAL,
				Since: &timestamppb.Timestamp{Seconds: 1}, Also: []string{"alice@acme.test"}, UserId: "alice",
			},
		},
		"a stranger, from before, with no id": {
			row(func(a *tenant.Address) { a.FromBefore = true }),
			&identitypb.TenantAddress{
				Address: "alice@acme.example", AccountKind: identitypb.AccountKind_ACCOUNT_KIND_PERSONAL,
				Since: &timestamppb.Timestamp{Seconds: 1}, FromBefore: true,
			},
		},
		"offered and not taken yet": {
			row(func(a *tenant.Address) { a.Member, a.State, a.ProvedAtMs = true, identity.IdentifierOffered, 0 }),
			&identitypb.TenantAddress{
				Address: "alice@acme.example", IsMember: true, AccountKind: identitypb.AccountKind_ACCOUNT_KIND_PERSONAL,
				Since: &timestamppb.Timestamp{Seconds: 1}, Offered: true, Unproved: true, UserId: "alice",
			},
		},
		"given and never proved": {
			row(func(a *tenant.Address) { a.MadeByTenant, a.AccountKind, a.ProvedAtMs = true, "managed", 0 }),
			&identitypb.TenantAddress{
				Address: "alice@acme.example", AccountKind: identitypb.AccountKind_ACCOUNT_KIND_MANAGED,
				Since: &timestamppb.Timestamp{Seconds: 1}, Unproved: true, UserId: "alice",
			},
		},
		"somebody who left, and asked to be let go": {
			row(func(a *tenant.Address) {
				a.Asks = []store.TenantReleaseAsk{{UserID: "alice", IdentifierID: "i7", Address: "alice@example.com", AskedAtMs: 4000}}
			}),
			&identitypb.TenantAddress{
				Address: "alice@acme.example", AccountKind: identitypb.AccountKind_ACCOUNT_KIND_PERSONAL,
				Since: &timestamppb.Timestamp{Seconds: 1}, UserId: "alice",
				ReleaseAsks: []*identitypb.ReleaseAsk{{IdentifierId: "i7", Address: "alice@example.com", AskedAt: &timestamppb.Timestamp{Seconds: 4}}},
			},
		},
		"an account this company made, with two asks": {
			row(func(a *tenant.Address) {
				a.MadeByTenant, a.AccountKind = true, "managed"
				a.Asks = []store.TenantReleaseAsk{
					{UserID: "alice", IdentifierID: "i7", Address: "alice@example.com", AskedAtMs: 4000},
					{UserID: "alice", IdentifierID: "i8", Address: "alice@example.org", AskedAtMs: 5000},
				}
			}),
			&identitypb.TenantAddress{
				Address: "alice@acme.example", AccountKind: identitypb.AccountKind_ACCOUNT_KIND_MANAGED,
				Since: &timestamppb.Timestamp{Seconds: 1}, UserId: "alice",
				ReleaseAsks: []*identitypb.ReleaseAsk{
					{IdentifierId: "i7", Address: "alice@example.com", AskedAt: &timestamppb.Timestamp{Seconds: 4}},
					{IdentifierId: "i8", Address: "alice@example.org", AskedAt: &timestamppb.Timestamp{Seconds: 5}},
				},
			},
		},
		"an account another company made looks like a person's own": {
			row(func(a *tenant.Address) { a.AccountKind = "managed" }),
			&identitypb.TenantAddress{
				Address: "alice@acme.example", AccountKind: identitypb.AccountKind_ACCOUNT_KIND_PERSONAL,
				Since: &timestamppb.Timestamp{Seconds: 1},
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			callsSame(t, c.want, tenantAddressProto(c.have))
		})
	}

	t.Run("attached logins show their ends only", func(t *testing.T) {
		t.Parallel()
		logins := []identity.AttachedLogin{
			{ID: "a1", TenantID: "acme", UserID: "alice", Kind: identity.KindPhone, Value: "+15550100123", AddedAtMs: 6000},
			{ID: "a2", TenantID: "acme", UserID: "alice", Kind: identity.KindEmail, Value: "alice.at.home@example.com", AddedAtMs: 7000},
		}
		m := tenantAddressProto(row(func(a *tenant.Address) { a.MadeByTenant, a.Attached = true, logins }))
		require.Len(t, m.GetAttached(), 2)
		for i, login := range logins {
			callsSame(t, attachedLoginProto(login), m.GetAttached()[i])
			assert.NotContains(t, prototext.Format(m), login.Value)
		}
	})
}

func TestTenantAuditProto(t *testing.T) {
	t.Parallel()
	filled := tenant.AuditLine{
		AuditEvent: identity.AuditEvent{
			ID: "e1", ProjectID: "the project", TenantID: "acme", EventType: "address_given", Actor: "bob", ActorAddress: "bob@acme.example",
			Target: "alice", IPAddress: "192.0.2.7", UserAgent: "a browser", Success: true,
			Details: json.RawMessage(`{"at_once":true}`), OccurredAtMs: 1000,
		},
		Reason: "a refusal", GivenReason: "a new name", AppName: "Wiki", AppRole: "editor",
		Changes: []identity.AuditChange{{Field: "members.two_steps", Was: json.RawMessage(`false`), Now: json.RawMessage(`true`)}},
	}
	got := tenantAuditProto(filled)
	callsAllSet(t, got, "app_client_id") // TestTenantAuditProtoNamesTheAppOfAnAppsLine has that one.
	callsAllArrive(t, filled, func(line tenant.AuditLine) proto.Message { return tenantAuditProto(line) },
		"ProjectID", "TenantID", "UserAgent", "Details")

	at := &timestamppb.Timestamp{Seconds: 1}
	for name, c := range map[string]struct {
		have tenant.AuditLine
		want *identitypb.TenantAuditEvent
	}{
		"an entry": {
			tenant.AuditLine{AuditEvent: identity.AuditEvent{
				ID: "e1", EventType: "entered", Actor: "alice", ActorAddress: "alice@acme.example", Target: "alice", IPAddress: "192.0.2.7",
				Success: true, OccurredAtMs: 1000,
			}},
			&identitypb.TenantAuditEvent{
				Id: "e1", Type: "entered", ActorUserId: "alice", ActorAddress: "alice@acme.example", TargetUserId: "alice",
				Success: true, IpAddress: "192.0.2.7", At: at,
			},
		},
		"a refusal with its reason": {
			tenant.AuditLine{AuditEvent: identity.AuditEvent{
				ID: "e2", EventType: "refused", Actor: "alice", Target: "alice", OccurredAtMs: 1000,
			}, Reason: "network"},
			&identitypb.TenantAuditEvent{Id: "e2", Type: "refused", ActorUserId: "alice", TargetUserId: "alice", Reason: "network", At: at},
		},
		"the staff's, with the reason they gave": {
			tenant.AuditLine{AuditEvent: identity.AuditEvent{
				ID: "e3", EventType: "owner_appointed", ActorAddress: "staff", Target: "alice", Success: true, OccurredAtMs: 1000,
			}, GivenReason: "nobody was left"},
			&identitypb.TenantAuditEvent{
				Id: "e3", Type: "owner_appointed", ActorAddress: "staff", TargetUserId: "alice", Success: true, At: at,
				GivenReason: "nobody was left",
			},
		},
		"a setting that was changed, and one that began": {
			tenant.AuditLine{
				AuditEvent: identity.AuditEvent{ID: "e5", EventType: "rule_changed", Actor: "alice", Target: "acme", Success: true, OccurredAtMs: 1000},
				Changes: []identity.AuditChange{
					{Field: "members.ways", Was: json.RawMessage(`[]`), Now: json.RawMessage(`["passkey"]`)},
					{Field: "ours.two_steps", Now: json.RawMessage(`true`)},
				},
			},
			&identitypb.TenantAuditEvent{
				Id: "e5", Type: "rule_changed", ActorUserId: "alice", Success: true, At: at,
				Changes: []*identitypb.AuditChange{
					{Field: "members.ways", Was: `[]`, Now: `["passkey"]`}, {Field: "ours.two_steps", Now: `true`},
				},
			},
		},
		"a domain's id is not said to be a user": {
			tenant.AuditLine{AuditEvent: identity.AuditEvent{
				ID: "e4", EventType: "domain_changed", Actor: "alice", Target: "d1", Success: true, OccurredAtMs: 1000,
			}},
			&identitypb.TenantAuditEvent{Id: "e4", Type: "domain_changed", ActorUserId: "alice", Success: true, At: at},
		},
	} {
		callsSame(t, c.want, tenantAuditProto(c.have))
		assert.NotContains(t, prototext.Format(tenantAuditProto(c.have)), "d1", name)
	}
}

func TestTenantAuditProtoKnowsWhatEveryTypeIsAbout(t *testing.T) {
	t.Parallel()
	ofAccounts := []string{
		"entered", "refused", "member_changed", "address_taken_back", "address_given", "release_asked", "account_released",
		"break_glass", "owner_appointed", "login_attached", "attached_removed", "session_ended", "sign_up", "account_merged",
		"app_password_made", "app_password_ended", "user_invited", "directory_phone_match", "tenant_ownership_transferred",
		"program_connected", "program_ended", "program_refused", "program_token_made", "program_renewal_reused",
		"guardian_changed", // The child's.
	}
	for _, kind := range identity.AuditEventTypes {
		target := tenantAuditProto(tenant.AuditLine{AuditEvent: identity.AuditEvent{EventType: kind, Target: "somebody"}}).GetTargetUserId()
		if slices.Contains(ofAccounts, kind) {
			assert.Equal(t, "somebody", target, kind)
			continue
		}
		assert.Empty(t, target, "%s: is its target an account?", kind)
	}
	for kind := range noAccountIn {
		assert.Contains(t, identity.AuditEventTypes, kind)
	}
}

func TestTenantAuditProtoNamesTheAppOfAnAppsLine(t *testing.T) {
	t.Parallel()
	for _, kind := range identity.AuditEventTypes {
		line := tenantAuditProto(tenant.AuditLine{AuditEvent: identity.AuditEvent{EventType: kind, Target: "wiki"}})
		if strings.HasPrefix(kind, "app_") && !strings.HasPrefix(kind, "app_password_") {
			assert.Equal(t, "wiki", line.GetAppClientId(), kind)
			assert.Empty(t, line.GetTargetUserId(), kind)
			continue
		}
		assert.Empty(t, line.GetAppClientId(), kind)
	}
	for kind := range ofAnApp {
		assert.True(t, noAccountIn[kind], "%s: an app is no account", kind)
	}
}

func TestStoredGroupProto(t *testing.T) {
	t.Parallel()
	filled := callsFilled[store.Group]()
	got := storedGroupProto(filled)
	callsAllSet(t, got)
	callsAllArrive(t, filled, func(group store.Group) proto.Message { return storedGroupProto(group) },
		// It is one of the project's own, and a company's is shown as a TenantGroup.
		"ProjectID", "TenantID", "ByDirectory", "ExternalID", "CreatedBy")
	callsSame(t, &identitypb.Group{
		Id: "g1", Name: "Editors", CreatedAt: &timestamppb.Timestamp{Seconds: 1}, UpdatedAt: &timestamppb.Timestamp{Seconds: 2},
	}, storedGroupProto(store.Group{ID: "g1", ProjectID: "the project", Name: "Editors", CreatedBy: "alice", CreatedAtMs: 1000, UpdatedAtMs: 2000}))
}
