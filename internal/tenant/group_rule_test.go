package tenant

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
)

// groupRuleAsks are doors for groups in their order: an id, what its door asks, and so on.
func groupRuleAsks(t *testing.T, pairs ...any) []identity.GroupRule {
	t.Helper()
	require.Zero(t, len(pairs)%2, "each group has a door")
	var groups []identity.GroupRule
	for pair := range slices.Chunk(pairs, 2) {
		groupID, isID := pair[0].(string)
		asks, isDoor := pair[1].(identity.DoorRule)
		require.True(t, isID && isDoor)
		groups = append(groups, identity.GroupRule{GroupID: groupID, Rule: asks})
	}
	return groups
}

// groupRuleKept is a rule whose part for groups is this text.
func groupRuleKept(text string) func(*identity.TenantRule) {
	return func(rule *identity.TenantRule) { rule.Groups = ruleRaw(text) }
}

func TestReadDoorsOfGroups(t *testing.T) {
	t.Parallel()

	t.Run("each in its place, and what a door leaves out as a door has it", func(t *testing.T) {
		t.Parallel()
		doors, err := ReadDoors(ruleOf(groupRuleKept(`[{"group_id":"nurses","rule":{"two_steps":true}},{"group_id":"doctors","rule":{}}]`)))
		require.NoError(t, err)
		twoSteps := ruleAny()
		twoSteps.TwoSteps = true
		assert.Equal(t, groupRuleAsks(t, "nurses", twoSteps, "doctors", ruleAny()), doors.Groups)
	})

	for name, none := range map[string]string{"nothing": ``, "a null": `null`, "an empty list": `[]`} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			doors, err := ReadDoors(ruleOf(groupRuleKept(none)))
			require.NoError(t, err)
			assert.Nil(t, doors.Groups)
		})
	}

	for name, unread := range map[string]string{
		"no list":                    `{}`,
		"a group without a rule":     `[{"group_id":"nurses"}]`,
		"a door with a field unread": `[{"group_id":"nurses","rule":{"later":true}}]`,
		"a group with one":           `[{"group_id":"nurses","rule":{},"later":true}]`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := ReadDoors(ruleOf(groupRuleKept(unread)))
			assert.ErrorContains(t, err, "reading groups of the rule of company acme")
		})
	}
}

func TestWithDoorsOfGroups(t *testing.T) {
	t.Parallel()
	groups := groupRuleAsks(t, "nurses", identity.DoorRule{Address: identity.AddressAny, TwoSteps: true}, "doctors", ruleAny())
	rule, err := WithDoors(ruleOf(), Doors{Members: ruleAny(), Guests: ruleAny(), Groups: groups})
	require.NoError(t, err)
	doors, err := ReadDoors(rule)
	require.NoError(t, err)
	assert.Equal(t, groups, doors.Groups)

	rule, err = WithDoors(rule, Doors{})
	require.NoError(t, err)
	assert.JSONEq(t, `[]`, string(rule.Groups), "the column has no NULL")
	rule.Groups[0] = ' '
	rule, err = WithDoors(rule, Doors{})
	require.NoError(t, err)
	assert.Equal(t, `[]`, string(rule.Groups), "each rule has a list of its own")
}

func TestTidiedGroups(t *testing.T) {
	t.Parallel()
	sent := groupRuleAsks(t,
		" nurses ", identity.DoorRule{Ways: []string{"passkey", "email_code", "passkey"}, Networks: []string{"192.0.2.1/24"}},
		"doctors", identity.DoorRule{Providers: []string{"Google"}},
	)
	_, doors := tidied(ruleOf(), Doors{Groups: sent})
	assert.Equal(t, groupRuleAsks(t,
		"nurses", identity.DoorRule{Address: identity.AddressAny, Ways: []string{"email_code", "passkey"}, Networks: []string{"192.0.2.0/24"}},
		"doctors", identity.DoorRule{Address: identity.AddressAny, Providers: []string{"google"}},
	), doors.Groups, "the order says which of two holds")
	assert.Equal(t, " nurses ", sent[0].GroupID, "what was given is as it was")
}

func TestChangedGroups(t *testing.T) {
	t.Parallel()
	twoSteps := identity.DoorRule{Address: identity.AddressAny, TwoSteps: true}
	quick := identity.DoorRule{Address: identity.AddressAny, AgainAfterSeconds: 3600, IdleSeconds: 600}
	for name, test := range map[string]struct {
		was, next []identity.GroupRule
		want      []groupRuleChange
		fields    []string // As the change of the whole rule names them.
		refused   []string // As a refusal names them.
	}{
		"none": {},
		"the same": {
			was: groupRuleAsks(t, "nurses", twoSteps, "doctors", quick), next: groupRuleAsks(t, "nurses", twoSteps, "doctors", quick),
		},
		"the first one": {
			next: groupRuleAsks(t, "nurses", twoSteps), want: []groupRuleChange{{GroupID: "nurses", What: groupRuleAdded}},
			fields: []string{"groups"}, refused: []string{"groups[0].rule"},
		},
		"one that asks nothing": {
			next: groupRuleAsks(t, "nurses", ruleAny()), want: []groupRuleChange{{GroupID: "nurses", What: groupRuleAdded}},
			fields: []string{"groups"}, refused: []string{"groups[0].rule"},
		},
		"one between two": {
			was: groupRuleAsks(t, "nurses", twoSteps, "doctors", quick), next: groupRuleAsks(t, "nurses", twoSteps, "sales", quick, "doctors", quick),
			want: []groupRuleChange{{GroupID: "sales", What: groupRuleAdded}}, fields: []string{"groups"}, refused: []string{"groups[1].rule"},
		},
		"the first of two goes": {
			was: groupRuleAsks(t, "nurses", twoSteps, "doctors", quick), next: groupRuleAsks(t, "doctors", quick),
			want: []groupRuleChange{{GroupID: "nurses", What: groupRuleRemoved}}, fields: []string{"groups"},
		},
		"two of them ask something else": {
			was: groupRuleAsks(t, "nurses", twoSteps, "doctors", ruleAny()), next: groupRuleAsks(t, "nurses", quick, "doctors", quick),
			want: []groupRuleChange{
				{GroupID: "nurses", What: groupRuleChanged, Fields: []string{"again_after_seconds", "idle_seconds", "two_steps"}},
				{GroupID: "doctors", What: groupRuleChanged, Fields: []string{"again_after_seconds", "idle_seconds"}},
			},
			fields: []string{"groups.again_after_seconds", "groups.idle_seconds", "groups.two_steps"},
			refused: []string{
				"groups[0].rule.again_after_seconds", "groups[0].rule.idle_seconds", "groups[0].rule.two_steps",
				"groups[1].rule.again_after_seconds", "groups[1].rule.idle_seconds",
			},
		},
		"another order": {
			was: groupRuleAsks(t, "nurses", twoSteps, "doctors", quick), next: groupRuleAsks(t, "doctors", quick, "nurses", twoSteps),
			want: []groupRuleChange{{GroupID: "doctors", What: groupRuleMoved}, {GroupID: "nurses", What: groupRuleMoved}}, fields: []string{"groups"},
		},
		"one that moves and asks something else": {
			was:  groupRuleAsks(t, "nurses", twoSteps, "doctors", ruleAny(), "sales", ruleAny()),
			next: groupRuleAsks(t, "doctors", twoSteps, "nurses", twoSteps, "sales", ruleAny()),
			want: []groupRuleChange{
				{GroupID: "doctors", What: groupRuleChanged, Fields: []string{"two_steps"}},
				{GroupID: "doctors", What: groupRuleMoved},
				{GroupID: "nurses", What: groupRuleMoved},
			},
			fields: []string{"groups"}, refused: []string{"groups[0].rule.two_steps"},
		},
		"another group in its place": {
			was: groupRuleAsks(t, "nurses", twoSteps), next: groupRuleAsks(t, "doctors", twoSteps),
			want:   []groupRuleChange{{GroupID: "nurses", What: groupRuleRemoved}, {GroupID: "doctors", What: groupRuleAdded}},
			fields: []string{"groups"}, refused: []string{"groups[0].rule"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			changes := changedGroups(test.was, test.next)
			assert.Equal(t, test.want, changes)
			assert.Equal(t, test.refused, groupFields(changes, test.next))
			assert.Equal(t, test.fields, changedFields(ruleOf(), ruleOf(), Doors{Groups: test.was}, Doors{Groups: test.next}))
		})
	}
}

func TestFixedAmongGroups(t *testing.T) {
	t.Parallel()
	assert.Empty(t, fixedAmong([]string{"groups.ways"}, []string{"groups"}), "an admin who may change the rules for groups may change each field")
	assert.Equal(t, []string{"groups.ways"}, fixedAmong([]string{"groups.ways"}, []string{"members.ways"}))
	assert.Equal(t, []string{"groups"}, fixedAmong([]string{"groups"}, []string{"members"}))
}

// groupRuleFixed is what admins may change where these fields are the staff's alone.
func groupRuleFixed(fields ...string) []string {
	return slices.DeleteFunc(ruleFields(), func(name string) bool { return slices.Contains(fields, name) })
}

func TestFixedInGroups(t *testing.T) {
	t.Parallel()
	strict := identity.DoorRule{Address: identity.AddressAny, TwoSteps: true}
	quick := identity.DoorRule{Address: identity.AddressAny, AgainAfterSeconds: 3600, IdleSeconds: 600}
	group := func(pairs ...any) []identity.GroupRule { return groupRuleAsks(t, pairs...) }
	for name, test := range map[string]struct {
		doors Doors // As they are to be.
		was   []identity.GroupRule
		fixed []string
		want  []string
	}{
		"weaker than what members are asked": {
			doors: Doors{Members: strict, Groups: group("nurses", ruleAny())},
			fixed: []string{"members.two_steps"}, want: []string{"groups[0].rule.two_steps"},
		},
		"than guests": {
			doors: Doors{Guests: strict, Groups: group("nurses", ruleAny())},
			fixed: []string{"guests.two_steps"}, want: []string{"groups[0].rule.two_steps"},
		},
		"than the company's own accounts": {
			doors: Doors{Ours: &strict, Groups: group("nurses", ruleAny())},
			fixed: []string{"ours.two_steps"}, want: []string{"groups[0].rule.two_steps"},
		},
		"where the company has no rule for its own accounts": {
			doors: Doors{Groups: group("nurses", strict)}, fixed: []string{"ours.two_steps"},
		},
		"stricter is another value too": {
			doors: Doors{Groups: group("nurses", strict)},
			fixed: []string{"members.two_steps"}, want: []string{"groups[0].rule.two_steps"},
		},
		"the same": {
			doors: Doors{Members: strict, Groups: group("nurses", strict)}, fixed: []string{"members.two_steps"},
		},
		"another field than the one that is fixed": {
			doors: Doors{Members: strict, Groups: group("nurses", identity.DoorRule{Address: identity.AddressAny, TwoSteps: true, IdleSeconds: 600})},
			fixed: []string{"members.two_steps"},
		},
		"where nothing is fixed": {doors: Doors{Members: strict, Groups: group("nurses", ruleAny())}},
		"one that stays beside one that is added": {
			was:   group("nurses", ruleAny()),
			doors: Doors{Members: strict, Groups: group("nurses", ruleAny(), "doctors", ruleAny())},
			fixed: []string{"members.two_steps"}, want: []string{"groups[1].rule.two_steps"},
		},
		"two that only move": {
			was:   group("nurses", ruleAny(), "doctors", quick),
			doors: Doors{Members: strict, Groups: group("doctors", quick, "nurses", ruleAny())},
			fixed: []string{"members.two_steps"},
		},
		"one that moves and asks less": {
			was:   group("nurses", strict, "doctors", strict),
			doors: Doors{Members: strict, Groups: group("doctors", ruleAny(), "nurses", strict)},
			fixed: []string{"members.two_steps"}, want: []string{"groups[0].rule.two_steps"},
		},
		"two parts that say different things": {
			doors: Doors{Members: strict, Guests: ruleAny(), Groups: group("nurses", quick)},
			fixed: []string{"members.idle_seconds", "guests.again_after_seconds", "guests.idle_seconds"},
			want:  []string{"groups[0].rule.again_after_seconds", "groups[0].rule.idle_seconds"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, test.want, fixedInGroups(change{
				was:    ruleOf(func(rule *identity.TenantRule) { rule.AdminsMayChange = groupRuleFixed(test.fixed...) }),
				doors:  test.doors,
				groups: changedGroups(test.was, test.doors.Groups),
			}))
		})
	}
}

func TestInGroup(t *testing.T) {
	t.Parallel()
	for field, want := range map[string]struct {
		place int
		name  string
		is    bool
	}{
		"groups[0].rule":          {is: true},
		"groups[12].rule.ways":    {place: 12, name: "ways", is: true},
		"groups[3].group_id":      {},
		"groups":                  {},
		"groups.ways":             {},
		"members.ways":            {},
		"groups[later].rule.ways": {},
		"groups[-1].rule":         {},
		"groups[0].ruled":         {},
		"groups[0].ruled.ways":    {},
		"":                        {},
	} {
		t.Run(field, func(t *testing.T) {
			t.Parallel()
			place, name, is := inGroup(field)
			assert.Equal(t, want.is, is)
			assert.Equal(t, want.place, place)
			assert.Equal(t, want.name, name)
		})
	}
}

func TestCutField(t *testing.T) {
	t.Parallel()
	for field, want := range map[string][]string{
		"members.ways":        {"members", "ways"},
		"groups[1].rule.ways": {"groups[1].rule", "ways"},
		"groups[1].rule":      {"groups[1].rule", ""},
		"guests_allowed":      {"guests_allowed", ""},
	} {
		t.Run(field, func(t *testing.T) {
			t.Parallel()
			part, name, inPart := cutField(field)
			assert.Equal(t, want, []string{part, name})
			assert.Equal(t, want[1] != "", inPart)
		})
	}
}

func TestFaultByGroup(t *testing.T) {
	t.Parallel()
	groups := groupRuleAsks(t, "nurses", ruleAny(), "doctors", ruleAny(), "", ruleAny())
	for name, test := range map[string]struct{ was, want fault }{
		"a field": {
			fault{"groups[1].rule.ways", "groups[1].rule.ways has a way that is none"},
			fault{"groups.doctors.ways", "groups.doctors.ways has a way that is none"},
		},
		"a door":            {fault{"groups[0].rule", "groups[0].rule cannot be met"}, fault{"groups.nurses", "groups.nurses cannot be met"}},
		"one without an id": {fault{"groups[2].rule", "groups[2].rule cannot be met"}, fault{"groups.none", "groups.none cannot be met"}},
		"another part":      {fault{"members.ways", "members.ways has a way"}, fault{"members.ways", "members.ways has a way"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, test.want, test.was.byGroup(groups))
		})
	}
}

func TestChangeTouchesAGroup(t *testing.T) {
	t.Parallel()
	twoSteps := identity.DoorRule{Address: identity.AddressAny, TwoSteps: true}
	c := ruleChangeFrom(t,
		ruleOf(groupRuleKept(`[{"group_id":"nurses","rule":{}},{"group_id":"doctors","rule":{}}]`)), ruleOf(),
		Doors{Members: ruleAny(), Guests: ruleAny(), Groups: groupRuleAsks(t, "nurses", ruleAny(), "doctors", twoSteps, "sales", ruleAny())})
	for field, want := range map[string]bool{
		"groups[0].rule":           false,
		"groups[0].rule.two_steps": false,
		"groups[1].rule":           true,
		"groups[1].rule.two_steps": true,
		"groups[1].rule.ways":      false,
		"groups[2].rule":           true,
		"groups[2].rule.ways":      true,
		"groups":                   true,
		"members.two_steps":        false,
	} {
		assert.Equal(t, want, c.touches(field), field)
	}
}

func TestFaultsOfGroups(t *testing.T) {
	t.Parallel()
	rule, err := WithDoors(ruleOf(), Doors{Groups: groupRuleAsks(t,
		"nurses", identity.DoorRule{IdleSeconds: 1, Networks: []string{"here"}},
		"doctors", identity.DoorRule{Ways: []string{"authenticator"}},
		"sales", ruleAny(),
	)})
	require.NoError(t, err)
	found, err := faultsOf(rule, ruleWays())
	require.NoError(t, err)
	fields := make([]string, len(found))
	for i, wrong := range found {
		fields[i] = wrong.field
		assert.Contains(t, wrong.says, wrong.field+" ")
	}
	assert.ElementsMatch(t, []string{"groups[0].rule.idle_seconds", "groups[0].rule.networks", "groups[1].rule"}, fields)
}

func TestFaultsOfTheListOfGroups(t *testing.T) {
	t.Parallel()
	for name, groups := range map[string][]identity.GroupRule{
		"one group twice":        groupRuleAsks(t, "nurses", ruleAny(), "nurses", identity.DoorRule{IdleSeconds: 1}),
		"a rule for no group":    groupRuleAsks(t, "", ruleAny()),
		"more than there may be": make([]identity.GroupRule, 21),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for n := range groups {
				if name == "more than there may be" {
					groups[n].GroupID = string(rune('a' + n))
				}
			}
			ruleSaid(t, ruleChecked(t, ruleOf(), Doors{Groups: groups}), "groups m")
		})
	}
}

func TestWithoutInAGroup(t *testing.T) {
	t.Parallel()
	full := ruleOf(groupRuleKept(`[{"group_id":"nurses","rule":{"two_steps":true}},{"group_id":"doctors","rule":{"two_steps":true,"idle_seconds":600}}]`))
	for field, want := range map[string]string{
		"groups[1].rule.two_steps": `[{"group_id":"nurses","rule":{"two_steps":true}},{"group_id":"doctors","rule":{"idle_seconds":600}}]`,
		"groups[0].rule":           `[{"group_id":"nurses","rule":{}},{"group_id":"doctors","rule":{"two_steps":true,"idle_seconds":600}}]`,
		"groups":                   `[]`,
	} {
		rule, err := without(full, field)
		require.NoError(t, err, field)
		assert.JSONEq(t, want, string(rule.Groups), field)
	}
	assert.Contains(t, string(full.Groups), `"idle_seconds":600`, "the rule given is as it was")

	_, err := without(full, "groups[2].rule.ways")
	require.ErrorContains(t, err, "reading groups[2].rule of the rule of company acme: there are not as many groups")
	_, err = without(ruleOf(groupRuleKept(`{}`)), "groups[0].rule.ways")
	assert.ErrorContains(t, err, "reading groups[0].rule of the rule of company acme")
}

// TestCheckRuleOfGroups holds that what a group's rule says is checked as the others are, and named by its place.
func TestCheckRuleOfGroups(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		asks identity.DoorRule
		says string
	}{
		"one that is right":      {asks: identity.DoorRule{Ways: []string{"email_code", "passkey"}, TwoSteps: true, IdleSeconds: 600}},
		"too short a time":       {asks: identity.DoorRule{IdleSeconds: 1}, says: "groups[1].rule.idle_seconds"},
		"a word that is none":    {asks: identity.DoorRule{Address: "later"}, says: "groups[1].rule.address"},
		"nobody can meet it":     {asks: identity.DoorRule{Ways: []string{"authenticator"}}, says: "groups[1].rule cannot be met"},
		"a network that is none": {asks: identity.DoorRule{Networks: []string{"here"}}, says: "groups[1].rule.networks"},
		"a number below none":    {asks: identity.DoorRule{AgainAfterSeconds: -1}, says: "groups[1].rule.again_after_seconds"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ruleSaid(t, ruleChecked(t, ruleOf(), Doors{Groups: groupRuleAsks(t, "nurses", ruleAny(), "doctors", test.asks)}), test.says)
		})
	}
}

// TestCheckRuleOfGroupsOvertaken holds that a rule for a group the project would take no more keeps nothing else from
// changing, wherever the group stands by then.
func TestCheckRuleOfGroupsOvertaken(t *testing.T) {
	t.Parallel()
	byPhone := identity.DoorRule{Ways: []string{"email_code", "phone_code"}, Address: identity.AddressAny}
	was, err := WithDoors(ruleOf(), Doors{
		Members: ruleAny(), Guests: ruleAny(), Groups: groupRuleAsks(t, "nurses", ruleAny(), "doctors", byPhone),
	})
	require.NoError(t, err)
	for name, test := range map[string]struct {
		change func(d *Doors)
		says   string
	}{
		"another part":              {change: func(d *Doors) { d.Members.TwoSteps = true }},
		"another group":             {change: func(d *Doors) { d.Groups[0].Rule.TwoSteps = true }},
		"the group before it goes":  {change: func(d *Doors) { d.Groups = d.Groups[1:] }},
		"it stands before the rest": {change: func(d *Doors) { d.Groups[0], d.Groups[1] = d.Groups[1], d.Groups[0] }},
		"another field of it":       {change: func(d *Doors) { d.Groups[1].Rule.IdleSeconds = 600 }},
		"its ways":                  {change: func(d *Doors) { d.Groups[1].Rule.Ways = []string{"phone_code", "passkey"} }, says: "groups[1].rule.ways has a way"},
		"the same for another group": {change: func(d *Doors) {
			d.Groups = append(d.Groups, identity.GroupRule{GroupID: "sales", Rule: byPhone})
		}, says: "groups[2].rule.ways has a way"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			doors, err := ReadDoors(was)
			require.NoError(t, err)
			test.change(&doors)
			ruleSaid(t, checkRule(ruleChangeFrom(t, was, was, doors), ruleWays(ruleWithout("phone_code")), ruleFloor), test.says)
		})
	}
}

func TestCheckProvidersOfGroups(t *testing.T) {
	t.Parallel()
	apple, offered := identity.DoorRule{Providers: []string{"apple", "google"}}, []string{"google"}
	c := ruleChangeFrom(t, ruleOf(), ruleOf(), Doors{Groups: groupRuleAsks(t, "nurses", ruleAny(), "doctors", apple)})
	ruleSaid(t, checkProviders(c, offered), "groups[1].rule.providers has a provider")

	was := c.next
	c = ruleChangeFrom(t, was, was, Doors{Members: identity.DoorRule{TwoSteps: true}, Groups: groupRuleAsks(t, "doctors", apple)})
	require.NoError(t, checkProviders(c, offered), "nobody touched it, though it stands elsewhere")
}

func TestTakesOnlyItsOwnSignInForAGroup(t *testing.T) {
	t.Parallel()
	own := identity.DoorRule{Ways: []string{"company"}, Address: identity.AddressAny}
	assert.True(t, takesOnlyItsOwnSignIn(identity.TenantRule{}, Doors{Members: ruleAny(), Groups: groupRuleAsks(t, "nurses", ruleAny(), "doctors", own)}))
	assert.False(t, takesOnlyItsOwnSignIn(identity.TenantRule{}, Doors{Members: ruleAny(), Groups: groupRuleAsks(t, "nurses", ruleAny())}))
}

func TestRuleLineOfGroups(t *testing.T) {
	t.Parallel()
	c, err := withoutGroup(ruleOf(groupRuleKept(`[{"group_id":"nurses","rule":{"two_steps":true}}]`)), "nurses")
	require.NoError(t, err)
	c.groups = append(c.groups, groupRuleChange{GroupID: "doctors", What: groupRuleChanged, Fields: []string{"ways"}})
	line, err := ruleLine(identity.Caller{UserID: "alice"}, ruleChanged, c, 2)
	require.NoError(t, err)
	var said struct {
		Fields  []string               `json:"fields"`
		Groups  json.RawMessage        `json:"groups"`
		Changes []identity.AuditChange `json:"changes"`
	}
	require.NoError(t, json.Unmarshal(line.Details, &said))
	assert.Equal(t, []string{"groups"}, said.Fields)
	assert.JSONEq(t, `[
		{"group_id":"nurses","what":"removed"},
		{"group_id":"doctors","what":"changed","fields":["ways"]}
	]`, string(said.Groups))
	assert.Contains(t, said.Changes, identity.AuditChange{Field: "groups", Was: ruleRaw(`["nurses"]`), Now: ruleRaw(`[]`)})
	assert.Contains(t, said.Changes, identity.AuditChange{Field: "groups[nurses].rule.two_steps", Was: ruleRaw(`true`)}, "what its rule was")
}

// TestInsideByGroup holds that each person is counted by the rule that would hold for them.
func TestInsideByGroup(t *testing.T) {
	t.Parallel()
	in := func(groupIDs ...string) func(v *identity.Visitor) {
		return func(v *identity.Visitor) { v.GroupIDs = append([]string{}, groupIDs...) }
	}
	twoSteps := `{"two_steps":true}`
	people := []identity.Visitor{
		ruleSomebody("alice", in()),
		ruleSomebody("bob", in("nurses")),
		ruleSomebody("carol", in("doctors", "nurses")),
		ruleSomebody("dave", in("nurses"), ruleHas(door.HeldPassword, door.HeldAuthenticator)),
		ruleSomebody("erin", in("nurses"), ruleIs(identity.RoleGuest), ruleByPersonal),
		ruleSomebody("fay", in("sales")),
	}
	for name, test := range map[string]struct {
		was, next       func(*identity.TenantRule)
		members, guests int
		newly           []string
	}{
		"a strict rule for one group": {
			next: groupRuleKept(`[{"group_id":"nurses","rule":` + twoSteps + `}]`), members: 2, guests: 1, newly: []string{"bob", "carol", "erin"},
		},
		"after a weaker one for another": {
			next:    groupRuleKept(`[{"group_id":"doctors","rule":{}},{"group_id":"nurses","rule":` + twoSteps + `}]`),
			members: 1, guests: 1, newly: []string{"bob", "erin"},
		},
		"the order the other way round": {
			was:     groupRuleKept(`[{"group_id":"doctors","rule":{}},{"group_id":"nurses","rule":` + twoSteps + `}]`),
			next:    groupRuleKept(`[{"group_id":"nurses","rule":` + twoSteps + `},{"group_id":"doctors","rule":{}}]`),
			members: 2, guests: 1, newly: []string{"carol"},
		},
		"a strict rule for everybody but one group": {
			next: func(rule *identity.TenantRule) {
				rule.Members, rule.Groups = ruleRaw(twoSteps), ruleRaw(`[{"group_id":"nurses","rule":{}}]`)
			},
			members: 2, newly: []string{"alice", "fay"},
		},
		"the group's rule goes, and a strict one is left": {
			was: func(rule *identity.TenantRule) {
				rule.Members, rule.Groups = ruleRaw(twoSteps), ruleRaw(`[{"group_id":"nurses","rule":{}}]`)
			},
			next: ruleMembers(twoSteps), members: 4, newly: []string{"bob", "carol"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			was := ruleOf()
			if test.was != nil {
				was = ruleOf(test.was)
			}
			members, guests, newly := inside(people, was, ruleOf(test.next))
			assert.Equal(t, test.members, members, "members")
			assert.Equal(t, test.guests, guests, "guests")
			assert.Equal(t, test.newly, newly)
		})
	}
}

func TestWithoutGroup(t *testing.T) {
	t.Parallel()
	was := ruleOf(ruleMembers(`{"two_steps":true}`), groupRuleKept(
		`[{"group_id":"nurses","rule":{"ways":["passkey"]}},{"group_id":"doctors","rule":{"idle_seconds":600}},{"group_id":"sales","rule":{}}]`))
	c, err := withoutGroup(was, "doctors")
	require.NoError(t, err)
	assert.JSONEq(t, `[{"group_id":"nurses","rule":{"ways":["passkey"]}},{"group_id":"sales","rule":{}}]`, string(c.next.Groups))
	assert.Contains(t, string(was.Groups), "doctors", "the rule given is as it was")
	assert.Equal(t, was, c.was)
	assert.Equal(t, []string{"groups"}, c.fields)
	assert.Equal(t, []groupRuleChange{{GroupID: "doctors", What: groupRuleRemoved}}, c.groups)
	assert.Equal(t, []string{"nurses", "sales"}, ruledGroups(c.doors.Groups))
	assert.Equal(t, []string{"nurses", "doctors", "sales"}, ruledGroups(c.wasDoors.Groups))
	c.next.Groups = was.Groups
	assert.Equal(t, was, c.next, "nothing else changes")

	c, err = withoutGroup(ruleOf(groupRuleKept(`[{"group_id":"nurses","rule":{}}]`)), "nurses")
	require.NoError(t, err)
	assert.JSONEq(t, `[]`, string(c.next.Groups), "the last one leaves an empty list")

	for name, rule := range map[string]identity.TenantRule{
		"has none for the group":           ruleOf(),
		"reading groups":                   ruleOf(groupRuleKept(`{}`)),
		"reading members":                  ruleOf(ruleMembers(`[]`), groupRuleKept(`[{"group_id":"nurses","rule":{}}]`)),
		"reading groups of the rule of co": ruleOf(groupRuleKept(`[{"group_id":"nurses","rule":{}},{"group_id":"sales","rule":{"later":1}}]`)),
	} {
		_, err := withoutGroup(rule, "nurses")
		assert.ErrorContains(t, err, name)
	}
}
