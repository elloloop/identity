package door

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// groupRuledList writes the rules for groups as the column has them: a group and what its rule asks, one after the
// other, and in this order. What a rule asks is written as it is given, also where it is no JSON.
func groupRuledList(groups ...string) json.RawMessage {
	var rules []string
	for pair := range slices.Chunk(groups, 2) {
		rules = append(rules, `{"group_id":"`+pair[0]+`","rule":`+pair[1]+`}`)
	}
	return json.RawMessage(`[` + strings.Join(rules, ",") + `]`)
}

// groupRuled gives the company rules for its groups.
func groupRuled(groups ...string) stepsWith {
	return func(v *identity.Visitor) { v.Rule.Groups = groupRuledList(groups...) }
}

// groupRuledIn puts the visitor into these groups and no others.
func groupRuledIn(groupIDs ...string) stepsWith {
	return func(v *identity.Visitor) { v.GroupIDs = append([]string{}, groupIDs...) }
}

func TestWhichRuleOfAGroup(t *testing.T) {
	t.Parallel()

	const members, guests, ours, children = `{"ways":["password"]}`, `{"ways":["email_code"]}`,
		`{"ways":["company"]}`, `{"ways":["passkey"]}`
	const nurses, doctors = `{"two_steps":true}`, `{"idle_seconds":300}`
	base := func(v *identity.Visitor) {
		v.Rule.Members, v.Rule.Guests = json.RawMessage(members), json.RawMessage(guests)
		groupRuled("nurses", nurses, "doctors", doctors)(v)
	}
	as := func(role string) stepsWith {
		return func(v *identity.Visitor) { v.Membership.Role = role }
	}
	withOurs := func(v *identity.Visitor) { v.Rule.Ours = json.RawMessage(ours) }
	withChildren := func(v *identity.Visitor) { v.Rule.Children = json.RawMessage(children) }
	child := func(v *identity.Visitor) { v.ManagedChild = true }
	for _, c := range []struct {
		name string
		v    identity.Visitor
		want string
	}{
		{"a member in a group", stepsPersonal(base, groupRuledIn("nurses")), nurses},
		{"an admin in a group", stepsPersonal(base, as(identity.RoleAdmin), groupRuledIn("nurses")), nurses},
		{"an owner in a group", stepsPersonal(base, as(identity.RoleOwner), groupRuledIn("doctors")), doctors},
		{"a guest in a group", stepsPersonal(base, stepsGuest, groupRuledIn("doctors")), doctors},
		{"a member in no group", stepsPersonal(base, groupRuledIn()), members},
		{"a guest in no group", stepsPersonal(base, stepsGuest, groupRuledIn()), guests},
		{"somebody in a group without a rule", stepsPersonal(base, groupRuledIn("porters")), members},
		{"somebody in two gets the first of the company's order", stepsPersonal(base, groupRuledIn("doctors", "nurses")), nurses},
		{
			"the same, once the company has them the other way round",
			stepsPersonal(base, groupRuled("doctors", doctors, "nurses", nurses), groupRuledIn("nurses", "doctors")), doctors,
		},
		{"a group goes before our own domains", stepsAlice(base, withOurs, groupRuledIn("nurses")), nurses},
		{"a guest on our own domains and in a group", stepsAlice(base, withOurs, stepsGuest, groupRuledIn("nurses")), nurses},
		{"on our own domains and in no group", stepsAlice(base, withOurs, groupRuledIn()), ours},
		{"the children's goes before a group", stepsAlice(base, withOurs, withChildren, child, groupRuledIn("nurses")), children},
		{"a child in a group where children have no rule", stepsPersonal(base, child, groupRuledIn("nurses")), nurses},
		{"a child in no group where children have no rule", stepsPersonal(base, child, groupRuledIn()), members},
		{"a group whose rule asks nothing", stepsPersonal(base, groupRuled("nurses", `{}`), groupRuledIn("nurses")), `{}`},
		{"no rules for groups and nobody read them", stepsPersonal(base, groupRuled()), members},
		{
			"none at all and nobody read them",
			stepsPersonal(base, func(v *identity.Visitor) { v.Rule.Groups = nil }), members,
		},
		{
			"null and nobody read them",
			stepsPersonal(base, func(v *identity.Visitor) { v.Rule.Groups = json.RawMessage(`null`) }), members,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got, err := whichRule(c.v)
			require.NoError(t, err)
			assert.Equal(t, c.want, string(got))
			asks, err := Read(json.RawMessage(c.want))
			require.NoError(t, err)
			held, err := asked(c.v)
			require.NoError(t, err)
			assert.Equal(t, asks, held)
			require.NoError(t, Check(c.v))
		})
	}
}

func TestAGroupRuleThatCannotBeRead(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name string
		v    identity.Visitor
		says string
	}{
		{
			"nobody read which groups the visitor is in",
			stepsAlice(groupRuled("nurses", `{"two_steps":true}`)), "nobody read which groups",
		},
		{"the list is broken off", stepsAlice(groupRuledIn("nurses"), func(v *identity.Visitor) {
			v.Rule.Groups = json.RawMessage(`[{"group_id":"nurses"`)
		}), "reading groups"},
		{"the list is none", stepsAlice(groupRuledIn("nurses"), func(v *identity.Visitor) {
			v.Rule.Groups = json.RawMessage(`{"nurses":{}}`)
		}), "reading groups"},
		{"a group with a field nobody knows", stepsAlice(groupRuledIn(), func(v *identity.Visitor) {
			v.Rule.Groups = json.RawMessage(`[{"group_id":"nurses","rule":{},"until":1}]`)
		}), "reading groups"},
		{"a group without a rule", stepsAlice(groupRuledIn(), func(v *identity.Visitor) {
			v.Rule.Groups = json.RawMessage(`[{"group_id":"nurses"}]`)
		}), "one of them has no rule"},
		{"a group whose rule is null", stepsAlice(groupRuledIn(), groupRuled("doctors", `{}`, "nurses", `null`)), "one of them has no rule"},
		{"the rule of their group does not read", stepsAlice(groupRuledIn("nurses"), groupRuled("nurses", `{"way":"passkey"}`)), "way"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			require.ErrorContains(t, Check(c.v), "acme")
			rule, err := RuleFor(c.v)
			require.ErrorContains(t, err, c.says)
			assert.Equal(t, identity.DoorRule{}, rule, "half a rule came with the error")
			assert.True(t, IsNever(New().Company(c.v)), "a door that cannot be read opens for nobody")
		})
	}

	t.Run("the rule of another group does not matter", func(t *testing.T) {
		t.Parallel()
		v := stepsAlice(groupRuledIn("nurses"), groupRuled("doctors", `{"way":"passkey"}`, "nurses", `{}`))
		require.NoError(t, Check(v))
	})
}

// Moving somebody between groups writes nothing in their session, so what they proved counts under the rule that holds
// then, and what it did not ask for is asked at the next call.
func TestTheDoorOfAGroup(t *testing.T) {
	t.Parallel()

	in := func(changes ...stepsWith) identity.Visitor {
		return stepsAlice(append([]stepsWith{
			stepsRule(`{"ways":["password","passkey"]}`), groupRuled("nurses", `{"ways":["passkey"],"networks":["192.0.2.0/24"]}`),
			stepsHas(HeldPassword, ""), stepsHas(HeldPasskey, "key"), stepsProved(identity.WayPassword, "", stepsMinute),
			func(v *identity.Visitor) { v.Network = "192.0.2.7" },
		}, changes...)...)
	}
	assert.Empty(t, stepsMissing(New().Company(in(groupRuledIn()))), "a password does for the members")
	assert.Equal(t, []string{"passkey"}, stepsMissing(New().Company(in(groupRuledIn("nurses")))))
	assert.Equal(t, []string{"passkey"}, stepsMissing(New().Company(in(stepsGuest, groupRuledIn("nurses")))))
	proved := stepsProved(identity.WayPasskey, "key", stepsMinute)
	assert.Empty(t, stepsMissing(New().Company(in(groupRuledIn("nurses"), proved))))
	assert.Empty(t, stepsMissing(New().Company(in(groupRuledIn(), proved))), "nobody taken out of a group is asked again")

	away := func(v *identity.Visitor) { v.Network = "198.51.100.7" }
	assert.Equal(t, OtherNetwork, Closed(in(groupRuledIn("nurses"), proved, away)))
	assert.Empty(t, Closed(in(groupRuledIn(), proved, away)))
	assert.Empty(t, Closed(Anywhere(in(groupRuledIn("nurses"), proved, away))))
}

func TestGroupsRuled(t *testing.T) {
	t.Parallel()

	for _, none := range []json.RawMessage{nil, json.RawMessage(`null`), json.RawMessage(`[]`)} {
		got, err := GroupsRuled(identity.TenantRule{Groups: none})
		require.NoError(t, err)
		assert.Empty(t, got)
	}
	got, err := GroupsRuled(identity.TenantRule{Groups: groupRuledList("nurses", `{}`, "doctors", `{}`)})
	require.NoError(t, err)
	assert.Equal(t, []string{"nurses", "doctors"}, got, "in the company's order")

	got, err = GroupsRuled(identity.TenantRule{TenantID: "acme", Groups: json.RawMessage(`[{"group_id":"nurses"}]`)})
	require.ErrorContains(t, err, "acme")
	assert.Nil(t, got)
}

func TestEachGroup(t *testing.T) {
	t.Parallel()

	strict := func(json.RawMessage) json.RawMessage { return json.RawMessage(`{"two_steps":true}`) }
	for _, asIs := range []json.RawMessage{
		nil, json.RawMessage(`null`), json.RawMessage(` [] `), json.RawMessage(`[{"group_id":"nurses"}]`), json.RawMessage(`[{`),
	} {
		assert.Equal(t, asIs, EachGroup(asIs, strict), "%s", asIs)
	}
	given := groupRuledList("nurses", `{"ways":["passkey"]}`, "doctors", `{}`)
	written := string(given)
	assert.JSONEq(t, string(groupRuledList("nurses", `{"two_steps":true}`, "doctors", `{"two_steps":true}`)), string(EachGroup(given, strict)))
	assert.Equal(t, written, string(given), "what was given is not changed")

	broken := EachGroup(given, func(json.RawMessage) json.RawMessage { return json.RawMessage(`{`) })
	_, err := GroupRules(broken)
	require.Error(t, err, "a change that cannot be written opens for nobody")
}

func TestUnfitGroups(t *testing.T) {
	t.Parallel()

	many := func(count int) json.RawMessage {
		var groups []string
		for n := range count {
			groups = append(groups, "group-"+strconv.Itoa(n), `{}`)
		}
		return groupRuledList(groups...)
	}
	const once = "groups must name each group once, and none that is empty"
	for _, c := range []struct {
		name   string
		groups json.RawMessage
		want   string // empty where it fits
	}{
		{"none", nil, ""},
		{"an empty list", json.RawMessage(`[]`), ""},
		{"as many as there may be", many(20), ""},
		{"one more", many(21), "groups may have at most 20 rules"},
		{"one twice", groupRuledList("nurses", `{}`, "doctors", `{}`, "nurses", `{"two_steps":true}`), once},
		{"one without a name", groupRuledList("nurses", `{}`, "", `{}`), once},
		{
			"the second is named by its place", groupRuledList("nurses", `{}`, "doctors", `{"idle_seconds":1}`),
			"groups[1].rule.idle_seconds must be 0, or from 300 to a year",
		},
		{
			"one nobody can meet", groupRuledList("nurses", `{"ways":["authenticator"]}`),
			"groups[0].rule cannot be met: nobody could come in with the ways this product allows",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got, err := Unfit(unfitRule(func(rule *identity.TenantRule) { rule.Groups = c.groups }), unfitProject())
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	t.Run("one that does not read", func(t *testing.T) {
		t.Parallel()
		for says, groups := range map[string]json.RawMessage{
			"reading groups":         json.RawMessage(`[{"group_id":"nurses"}]`),
			"reading groups[1].rule": groupRuledList("nurses", `{}`, "doctors", `{"later":1}`),
		} {
			got, err := Unfit(unfitRule(func(rule *identity.TenantRule) { rule.Groups = groups }), unfitProject())
			require.ErrorContains(t, err, says)
			assert.Empty(t, got)
		}
	})
}

// A project that takes a way away has to hear of the companies whose rule for one group nobody could meet then.
func TestOpensWithGroups(t *testing.T) {
	t.Parallel()

	ruled := func(groups ...string) identity.TenantRule {
		return unfitRule(func(rule *identity.TenantRule) { rule.Groups = groupRuledList(groups...) })
	}
	for _, c := range []struct {
		name     string
		rule     identity.TenantRule
		project  identity.ProjectWays
		signInOn bool
		want     bool
	}{
		{"each can be met", ruled("nurses", `{"ways":["passkey"]}`, "doctors", `{}`), unfitProject(), false, true},
		{"one cannot", ruled("doctors", `{}`, "nurses", `{"ways":["passkey"]}`), unfitProject(identity.WayPasskey), false, false},
		{"by the company's sign-in, which is on", ruled("nurses", `{"ways":["company"]}`), unfitProject(), true, true},
		{"by the company's sign-in, which is off", ruled("nurses", `{"ways":["company"]}`), unfitProject(), false, false},
		{
			"an address of the company's that nothing proves", ruled("nurses", `{"address":"on_our_domains"}`),
			unfitProject(identity.WayEmailCode), false, false,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got, err := Opens(c.rule, c.project, c.signInOn)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
}
