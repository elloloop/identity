package gate

import (
	"maps"
	"slices"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/reflect/protoreflect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// What a session that came in past a tenant's rule may do with a field of that rule. Of some it is asked in vain, as
// nobody sends them.
const (
	rulesRepair = "may change"
	rulesNever  = "may not change"
	rulesOurs   = "is not sent"
)

// rulesOfDoor is every field of what one door asks.
var rulesOfDoor = map[string]string{
	"ways":                rulesRepair,
	"providers":           rulesRepair,
	"address":             rulesRepair,
	"two_steps":           rulesRepair,
	"again_after_seconds": rulesRepair,
	"idle_seconds":        rulesRepair,
	"verified_phone":      rulesRepair,
	"own_way_too":         rulesRepair,
	"networks":            rulesRepair,
	// From which countries people are, and whose word for a step counts here.
	"phone_calling_codes":       rulesNever,
	"takes_other_tenants_steps": rulesNever,
	"takes_steps_of_tenant_ids": rulesNever,
}

// rulesOfRule is every field of a rule. A part of it is there by its bare name, which stands for a part that begins,
// ends, or is for others than before.
var rulesOfRule = map[string]string{
	"tenant_id":  rulesOurs,
	"version":    rulesOurs,
	"updated_at": rulesOurs,
	"updated_by": rulesOurs,

	"address_ways":      rulesRepair,
	"address_providers": rulesRepair,

	"members":  rulesNever,
	"guests":   rulesNever,
	"ours":     rulesNever,
	"children": rulesNever,
	"groups":   rulesNever,

	"guests_allowed":              rulesNever,
	"guests_elsewhere":            rulesNever,
	"guests_elsewhere_tenant_ids": rulesNever,
	"guests_end_after_days":       rulesNever,
	"app_passwords_allowed":       rulesNever,
	"password_min_length":         rulesNever,
	"attached_phones_allowed":     rulesNever,
	"attached_addresses_allowed":  rulesNever,
	"break_glass_user_ids":        rulesNever,

	"non_human":                      rulesNever,
	"non_human.may_add":              rulesNever,
	"non_human.max_key_age_seconds":  rulesNever,
	"non_human.networks":             rulesNever,
	"non_human.owner_within_seconds": rulesNever,

	"programs":                        rulesNever,
	"programs.allowed":                rulesNever,
	"programs.changes_allowed":        rulesNever,
	"programs.longest_seconds":        rulesNever,
	"programs.tokens_by_hand_allowed": rulesNever,
	"programs.codes_allowed":          rulesNever,
	"programs.any_network":            rulesNever,
	"programs.non_human_allowed":      rulesNever,
	"programs.guests_allowed":         rulesNever,
	"programs.group_ids":              rulesNever,
}

// rulesPastRule says for each field what the two tables say of it, every door's own among them.
func rulesPastRule() map[string]string {
	fields := maps.Clone(rulesOfRule)
	for _, door := range []string{"members", "guests", "ours", "children", "groups"} {
		for field, may := range rulesOfDoor {
			fields[door+"."+field] = may
		}
	}
	return fields
}

// A field that the contract gets is in no table until somebody says whether such a session may change it.
func TestRepairsOnlyKnowsEveryFieldOfARule(t *testing.T) {
	t.Parallel()
	door, group := (&identitypb.DoorRule{}).ProtoReflect().Descriptor(), (&identitypb.GroupRule{}).ProtoReflect().Descriptor()
	var fields []string
	add := func(part string, of protoreflect.MessageDescriptor) {
		for i := range of.Fields().Len() {
			fields = append(fields, part+"."+string(of.Fields().Get(i).Name()))
		}
	}
	rule := (&identitypb.TenantRule{}).ProtoReflect().Descriptor().Fields()
	for i := range rule.Len() {
		name := string(rule.Get(i).Name())
		fields = append(fields, name)
		switch of := rule.Get(i).Message(); {
		case of == nil || of.ParentFile().Package() != door.ParentFile().Package():
		case of == group:
			add(name, door)
		default:
			add(name, of)
		}
	}
	slices.Sort(fields)
	assert.Equal(t, fields, slices.Sorted(maps.Keys(rulesPastRule())))
	assert.Equal(t, 2, group.Fields().Len(), "a group and its door, and nothing beside them")
}

func TestRepairsOnly(t *testing.T) {
	t.Parallel()
	byGlass := rulesHuman(identity.RoleOwner)
	byGlass.Claims.BreakGlass = true
	refused := func(field string, fields ...string) {
		t.Helper()
		no := rulesAnswer(t, RepairsOnly(byGlass, fields), refusal.CallerByGlass)
		assert.Equal(t, connect.CodePermissionDenied, no.Code)
		assert.Contains(t, no.Say, field, "the answer names the field")
	}

	var repairs []string
	for field, may := range rulesPastRule() {
		if may == rulesRepair {
			repairs = append(repairs, field)
			require.NoError(t, RepairsOnly(byGlass, []string{field}), field)
			continue
		}
		refused(field, field)
		refused(field, "members.ways", field)
	}
	require.NoError(t, RepairsOnly(byGlass, repairs), "all of them in one change")
	require.NoError(t, RepairsOnly(byGlass, nil), "a rule in which nothing changes")

	// Who may change the rule, and a name that the contract has not, or has in another part.
	for _, field := range []string{
		"admins_may_change", "", "ways", "members.", "members.ways.", "programs.ways", "non_human.ways", "members.address_ways",
	} {
		refused(field, field)
	}

	// Of anybody else it asks nothing: what they may change is said elsewhere.
	for _, caller := range []identity.Caller{rulesHuman(identity.RoleOwner), rulesOfProject(identity.RoleAdmin), {Credential: rulesCredName}} {
		require.NoError(t, RepairsOnly(caller, []string{"break_glass_user_ids", "admins_may_change"}))
	}
}
