package settings

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
)

// waysFieldsOf are the names of the fields of a message of the contract, with those of the rules inside it behind a dot.
func waysFieldsOf(message proto.Message, leftOut ...string) []string {
	rules := map[protoreflect.FullName]proto.Message{}
	for _, rule := range []proto.Message{&identitypb.DoorRule{}, &identitypb.NonHumanRule{}, &identitypb.ProgramRule{}} {
		rules[rule.ProtoReflect().Descriptor().FullName()] = rule
	}
	var names []string
	fields := message.ProtoReflect().Descriptor().Fields()
	for i := range fields.Len() {
		field := fields.Get(i)
		name := string(field.Name())
		if slices.Contains(leftOut, name) {
			continue
		}
		if field.Kind() == protoreflect.MessageKind {
			if rule, is := rules[field.Message().FullName()]; is {
				for _, part := range waysFieldsOf(rule) {
					names = append(names, name+"."+part)
				}
				continue
			}
		}
		names = append(names, name)
	}
	return names
}

func TestRuleNames(t *testing.T) {
	t.Parallel()
	// Which company it is, and what the server says of the last change, are nothing anybody sets. The owners who may
	// come in past the rule are named by owners alone.
	leftOut := []string{"tenant_id", "version", "updated_at", "updated_by", "break_glass_user_ids"}

	names := RuleNames()
	assert.ElementsMatch(t, waysFieldsOf(&identitypb.TenantRule{}, leftOut...), names, "the names are the contract's")
	assert.IsIncreasing(t, names, "sorted, and none twice")
	assert.Contains(t, names, "members.two_steps")
	assert.Contains(t, names, "groups", "the rules for groups are one name")
	for _, name := range names {
		assert.NotContains(t, name, "break_glass_user_ids")
		assert.NotContains(t, name, "admins_may_change")
	}

	want := slices.Clone(names)
	names[0] = "changed"
	assert.Equal(t, want, RuleNames(), "whoever changes the answer changes no later one")
}

func TestDefaultsAreNobodysToChange(t *testing.T) {
	t.Parallel()
	first := Defaults()
	first.Ways.Allowed[0] = "changed"
	first.Ways.AdminsMayChange[0] = "changed"
	first.Ways.DefaultRule[0] = '['
	first.Look.Stopped = append(first.Look.Stopped, "changed")

	second := Defaults()
	assert.NotContains(t, second.Ways.Allowed, "changed")
	assert.NotContains(t, second.Ways.AdminsMayChange, "changed")
	assert.Equal(t, byte('{'), second.Ways.DefaultRule[0])
	assert.Empty(t, second.Look.Stopped)
}
