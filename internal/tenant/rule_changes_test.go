package tenant

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// changeLine is one setting as an audit line has it. An empty text is a value that was not there.
func changeLine(field, was, now string) identity.AuditChange {
	line := identity.AuditChange{Field: field}
	if was != "" {
		line.Was = json.RawMessage(was)
	}
	if now != "" {
		line.Now = json.RawMessage(now)
	}
	return line
}

// changedRule is a change from one rule to another, with the doors both have.
func changedRule(t *testing.T, was, next identity.TenantRule) change {
	t.Helper()
	wasDoors, err := ReadDoors(was)
	require.NoError(t, err)
	doors, err := ReadDoors(next)
	require.NoError(t, err)
	return change{was: was, next: next, wasDoors: wasDoors, doors: doors}
}

func TestChangesOf(t *testing.T) {
	t.Parallel()
	const twoSteps, nothing = `[{"group_id":"nurses","rule":{"two_steps":true}}]`, `[{"group_id":"nurses","rule":{}}]`
	lists := func(breakGlass, mayChange []string) func(*identity.TenantRule) {
		return func(rule *identity.TenantRule) { rule.BreakGlassUserIDs, rule.AdminsMayChange = breakGlass, mayChange }
	}
	for name, test := range map[string]struct {
		was, next func(*identity.TenantRule)
		want      []identity.AuditChange
	}{
		"nothing": {was: ruleMembers(`{"two_steps":true}`), next: ruleMembers(`{"two_steps":true}`)},
		"the same lists in another order": {
			was: lists([]string{"bob", "alice"}, []string{"members", "guests"}), next: lists([]string{"alice", "bob"}, []string{"guests", "members"}),
		},
		"a number, a yes and a list, by the names in their order": {
			was: ruleMembers(`{"two_steps":true,"ways":["passkey"]}`),
			next: func(rule *identity.TenantRule) {
				rule.Members, rule.GuestsEndAfterDays = ruleRaw(`{}`), 30
			},
			want: []identity.AuditChange{
				changeLine("guests_end_after_days", `0`, `30`), changeLine("members.two_steps", `true`, `false`),
				changeLine("members.ways", `["passkey"]`, `[]`),
			},
		},
		"the lists beside the rule": {
			was: lists([]string{"alice"}, nil), next: lists(nil, []string{"members"}),
			want: []identity.AuditChange{
				changeLine("admins_may_change", `[]`, `["members"]`), changeLine("break_glass_user_ids", `["alice"]`, `[]`),
			},
		},
		"a rule for a group asks more": {
			was: groupRuleKept(nothing), next: groupRuleKept(twoSteps),
			want: []identity.AuditChange{changeLine("groups[nurses].rule.two_steps", `false`, `true`)},
		},
		"the order of the groups alone": {
			was:  groupRuleKept(`[{"group_id":"nurses","rule":{"two_steps":true}},{"group_id":"doctors","rule":{}}]`),
			next: groupRuleKept(`[{"group_id":"doctors","rule":{}},{"group_id":"nurses","rule":{"two_steps":true}}]`),
			want: []identity.AuditChange{changeLine("groups", `["nurses","doctors"]`, `["doctors","nurses"]`)},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := changesOf(changedRule(t, ruleOf(test.was), ruleOf(test.next)))
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

// TestChangesOfAPart holds that a part that begins or ends is written with every setting it has, also those that ask
// nothing: what held for these people before was another part's.
func TestChangesOfAPart(t *testing.T) {
	t.Parallel()
	ours := func(rule *identity.TenantRule) { rule.Ours = ruleRaw(`{"two_steps":true}`) }
	children := func(rule *identity.TenantRule) { rule.Children = ruleRaw(`{"two_steps":true}`) }
	programs := func(rule *identity.TenantRule) { rule.Programs = ruleRaw(`{"allowed":"listed"}`) }
	nurses := groupRuleKept(`[{"group_id":"nurses","rule":{"two_steps":true}}]`)
	doors := len(doorValues(ruleAny()))
	for name, test := range map[string]struct {
		with     func(*identity.TenantRule)
		one, has string
		many     int
	}{
		"the company's own accounts": {ours, "ours.two_steps", `true`, doors},
		"children":                   {children, "children.two_steps", `true`, doors},
		"programs":                   {programs, "programs.allowed", `"listed"`, 9},
		"a group":                    {nurses, "groups[nurses].rule.two_steps", `true`, doors + 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			begins, err := changesOf(changedRule(t, ruleOf(), ruleOf(test.with)))
			require.NoError(t, err)
			assert.Len(t, begins, test.many)
			assert.Contains(t, begins, changeLine(test.one, "", test.has))

			ends, err := changesOf(changedRule(t, ruleOf(test.with), ruleOf()))
			require.NoError(t, err)
			require.Len(t, ends, test.many)
			assert.Contains(t, ends, changeLine(test.one, test.has, ""))
			for n, line := range ends {
				if line.Field == "groups" {
					assert.Equal(t, changeLine("groups", `["nurses"]`, `[]`), line)
					continue
				}
				assert.Equal(t, identity.AuditChange{Field: line.Field, Now: line.Was}, begins[n], "the same settings both times")
				assert.Empty(t, line.Now)
				assert.NotEmpty(t, line.Was)
			}
		})
	}
}

func TestChangesIn(t *testing.T) {
	t.Parallel()
	read := func(t *testing.T, text string) ([]identity.AuditChange, error) {
		t.Helper()
		var details map[string]json.RawMessage
		require.NoError(t, json.Unmarshal([]byte(text), &details))
		return changesIn(details)
	}
	for name, test := range map[string]struct {
		text string
		want []identity.AuditChange
	}{
		"none":         {`{"reason":"they asked"}`, nil},
		"an empty one": {`{"changes":[]}`, []identity.AuditChange{}},
		"with the blanks of the database": {
			`{"changes": [{"now": ["passkey", "password"], "was": [], "field": "members.ways"}, {"field": "client_secret"}]}`,
			[]identity.AuditChange{changeLine("members.ways", `[]`, `["passkey","password"]`), changeLine("client_secret", "", "")},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := read(t, test.text)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
	for name, text := range map[string]string{
		"nothing in its place":      `{"changes":null}`,
		"a text":                    `{"changes":"beta"}`,
		"one that is no setting":    `{"changes":["beta"]}`,
		"one without a name":        `{"changes":[{"field":"members.ways"},{"was":"beta"}]}`,
		"one with a number as name": `{"changes":[{"field":5,"was":"beta"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := read(t, text)
			require.ErrorIs(t, err, errNoChanges)
			assert.Nil(t, got)
			assert.NotContains(t, err.Error(), "beta", "an error does not quote what the line holds")
		})
	}
}
