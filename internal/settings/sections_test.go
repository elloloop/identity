package settings

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// waysChanged are the default sections with what change does to them.
func waysChanged(change func(s *Sections)) Sections {
	s := Defaults()
	change(&s)
	return s
}

// waysSections are the sections of a configuration as they are written.
func waysSections(t *testing.T, config string) map[string]json.RawMessage {
	t.Helper()
	sections, err := sectionsOf(config)
	require.NoError(t, err)
	return sections
}

func TestRead(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, config string
		want         Sections
	}{
		{"nothing", ``, Defaults()},
		{"an empty object", `{}`, Defaults()},
		{"another section", `{"email":{"provider":"smtp"}}`, Defaults()},
		{"one key of ways", `{"ways":{"max_emails":2}}`, waysChanged(func(s *Sections) { s.Ways.MaxEmails = 2 })},
		{"one key of look", `{"look":{"name":"Acme"}}`, waysChanged(func(s *Sections) { s.Look.Name = "Acme" })},
		{
			"false and 0 stay", `{"ways":{"address_in_tokens":false,"max_phones":0},"look":{"code_in_subject":false,"reports_per_hundred":0}}`,
			waysChanged(func(s *Sections) {
				s.Ways.AddressInTokens, s.Ways.MaxPhones, s.Look.CodeInSubject, s.Look.ReportsPerHundred = false, 0, false, 0
			}),
		},
		{"an empty list stays", `{"ways":{"admins_may_change":[]}}`, waysChanged(func(s *Sections) { s.Ways.AdminsMayChange = []string{} })},
		{"a list that is null is an empty one", `{"ways":{"admins_may_change":null}}`, waysChanged(func(s *Sections) { s.Ways.AdminsMayChange = []string{} })},
		{"ways is null", `{"ways":null,"look":null}`, Defaults()},
		{"the default rule is null", `{"ways":{"default_rule":null}}`, Defaults()},
		{"times with one key", `{"ways":{"times":{"proof_seconds":300}}}`, waysChanged(func(s *Sections) { s.Ways.Times.ProofSeconds = 300 })},
		{"a key nobody knows", `{"ways":{"later":{"a":1},"max_emails":2}}`, waysChanged(func(s *Sections) { s.Ways.MaxEmails = 2 })},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := Read(tc.config)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
	for _, config := range []string{`{`, `ways`, `[]`, `null`, `3`, `{"ways":{"max_emails":"a word"}}`} {
		got, err := Read(config)
		require.Error(t, err, config)
		assert.Zero(t, got)
	}
	t.Run("what Write wrote", func(t *testing.T) {
		t.Parallel()
		want := waysChanged(func(s *Sections) {
			s.Ways.TwoSteps, s.Ways.MaxPhones, s.Ways.AddressesListed, s.Ways.Times.ReplaySeconds = true, 0, false, 0
			s.Ways.DefaultRule = json.RawMessage(`{"members":{"two_steps":true}}`)
			s.Look.Name, s.Look.LogoHosts, s.Look.CodeInSubject = "Acme", []string{"example.com"}, false
		})
		config, err := Write(`{"email":{"provider":"smtp"}}`, want)
		require.NoError(t, err)
		got, err := Read(config)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	})
}

func TestParse(t *testing.T) {
	t.Parallel()
	whole, err := Write(``, waysChanged(func(s *Sections) { s.Ways.MaxEmails = 2 }))
	require.NoError(t, err)
	for _, tc := range []struct {
		name, config string
		want         Sections
	}{
		{"whole sections", whole, waysChanged(func(s *Sections) { s.Ways.MaxEmails = 2 })},
		{"one key", `{"ways":{"max_emails":3}}`, waysChanged(func(s *Sections) { s.Ways.MaxEmails = 3 })},
		{"one key in capitals", `{"Ways":{"Max_Emails":3}}`, waysChanged(func(s *Sections) { s.Ways.MaxEmails = 3 })},
		{"an unknown section passes", `{"later":{"a":1},"look":{"name":"Acme"}}`, waysChanged(func(s *Sections) { s.Look.Name = "Acme" })},
		{"null is the default", `{"ways":{"max_emails":null},"look":null}`, Defaults()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := Parse(tc.config)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
	for _, tc := range []struct {
		name, config, names string
		reason              refusal.Reason
	}{
		{"an unknown key", `{"ways":{"max_emials":4711}}`, "ways.max_emials", refusal.SettingUnknown},
		{"an unknown key of look", `{"look":{"colour":"4711"}}`, "look.colour", refusal.SettingUnknown},
		{"an unknown key inside times", `{"ways":{"times":{"prof_seconds":4711}}}`, "ways.times.prof_seconds", refusal.SettingUnknown},
		{"a word where a number goes", `{"ways":{"max_emails":"4711"}}`, "ways.max_emails must be a whole number", refusal.SettingInvalid},
		{"a word where a number inside times goes", `{"ways":{"times":{"proof_seconds":"4711"}}}`, "ways.times.proof_seconds must be a whole number", refusal.SettingInvalid},
		{"half a number", `{"ways":{"max_emails":4711.5}}`, "ways.max_emails must be a whole number", refusal.SettingInvalid},
		{"a number that is too large", `{"ways":{"times":{"proof_seconds":99999999999999994711}}}`, "ways.times.proof_seconds must be a whole number", refusal.SettingInvalid},
		{"a word where a switch goes", `{"ways":{"two_steps":"4711"}}`, "ways.two_steps must be true or false", refusal.SettingInvalid},
		{"a number where a text goes", `{"look":{"name":4711}}`, "look.name must be a text", refusal.SettingInvalid},
		{"a word where a list goes", `{"ways":{"allowed":"4711"}}`, "ways.allowed must be a list", refusal.SettingInvalid},
		{"a word where the times go", `{"ways":{"times":"4711"}}`, "ways.times must be an object", refusal.SettingInvalid},
		{"a word where a section goes", `{"ways":"4711"}`, "ways must be an object", refusal.SettingInvalid},
		{"one key in two spellings", `{"ways":{"max_emails":4711,"Max_Emails":4711}}`, "ways.max_emails", refusal.SettingInvalid},
		{"one section in two spellings", `{"ways":{},"WAYS":{}}`, "ways", refusal.SettingInvalid},
		{"no JSON", `ways=4711`, "one JSON object", refusal.SettingInvalid},
		{"a list", `[4711]`, "one JSON object", refusal.SettingInvalid},
		{"null", `null`, "one JSON object", refusal.SettingInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := Parse(tc.config)
			requireWaysRefusal(t, err, tc.reason, tc.names)
			assert.NotContains(t, err.Error(), "4711", "a value may be a secret in the wrong place")
			assert.Zero(t, got)
		})
	}
}

func TestRefuseNew(t *testing.T) {
	t.Parallel()
	const stored = `{"ways":{"later":{"b":[1,2],"a":7},"times":{"soon_seconds":60}},"look":{"max_emails":1}}`
	for _, tc := range []struct{ name, sent, names string }{
		{"nothing of the kind", `{"ways":{"max_emails":2}}`, ""},
		{"what is stored", `{"ways":{"later":{ "a":7, "b":[1,2] },"times":{"soon_seconds":60}}}`, ""},
		{"a part of it", `{"look":{"max_emails":1}}`, ""},
		{"another value", `{"ways":{"later":{"a":4711,"b":[1,2]}}}`, "ways.later is no setting"},
		{"a value less", `{"ways":{"later":null}}`, "ways.later is no setting"},
		{"in another place", `{"ways":{"soon_seconds":60}}`, "ways.soon_seconds is no setting"},
		{"a new one beside it", `{"ways":{"later":{"b":[1,2],"a":7},"max_emials":4711}}`, "ways.max_emials is no setting"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, strays, err := parse(tc.sent)
			require.NoError(t, err)
			err = refuseNew(strays, stored)
			if tc.names == "" {
				require.NoError(t, err)
				return
			}
			requireWaysRefusal(t, err, refusal.SettingUnknown, tc.names)
			assert.NotContains(t, err.Error(), "4711")
		})
	}
	_, strays, err := parse(`{"ways":{"later":1}}`)
	require.NoError(t, err)
	require.Error(t, refuseNew(strays, `{"ways":{"later":1},"WAYS":{}}`), "what is stored has two readings")
}

func TestReadShape(t *testing.T) {
	t.Parallel()
	start := RuleShape{GuestsAllowed: true, GuestsElsewhere: identity.GuestsElsewhereAnywhere, Programs: identity.ProgramRule{
		Allowed: identity.ProgramsAny, ChangesAllowed: true, TokensByHandAllowed: true, NonHumanAllowed: true,
	}}
	for _, rule := range []string{``, `{}`, `null`, `{"guests_allowed":null}`} {
		shape, err := readShape(json.RawMessage(rule))
		require.NoError(t, err, rule)
		assert.Equal(t, start, shape, rule)
	}
	shape, err := readShape(json.RawMessage(`{"guests_allowed":false,"members":{"two_steps":true}}`))
	require.NoError(t, err)
	want := start
	want.GuestsAllowed, want.Members.TwoSteps = false, true
	assert.Equal(t, want, shape)
	shape, err = readShape(json.RawMessage(`{"programs":{"changes_allowed":false}}`))
	require.NoError(t, err)
	want = start
	want.Programs.ChangesAllowed = false
	assert.Equal(t, want, shape, "what is left out stays as it starts")

	for rule, names := range map[string]string{
		`{"break_glass_user_ids":["alice"]}`:      "ways.default_rule.break_glass_user_ids",
		`{"members":{"two_step":true}}`:           "ways.default_rule.members.two_step",
		`{"members":{"two_steps":"yes"}}`:         "ways.default_rule.members.two_steps must be true or false",
		`{"guests_end_after_days":3000000000}`:    "ways.default_rule.guests_end_after_days must be a whole number",
		`{"members":{},"Members":{}}`:             "ways.default_rule.members",
		`["alice"]`:                               "ways.default_rule must be an object",
		`{"non_human":{"networks":"alice"}}`:      "ways.default_rule.non_human.networks must be a list",
		`{"members":{"ways":[{"name":"alice"}]}}`: "ways.default_rule.members.ways",
	} {
		shape, err := readShape(json.RawMessage(rule))
		requireWaysRefusal(t, err, refusal.SettingInvalid, names)
		assert.NotContains(t, err.Error(), "alice")
		assert.Zero(t, shape)
	}
}

func TestWrite(t *testing.T) {
	t.Parallel()
	t.Run("an empty configuration has every setting written out", func(t *testing.T) {
		t.Parallel()
		config, err := Write(``, Defaults())
		require.NoError(t, err)
		tree := map[string]any{}
		require.NoError(t, json.Unmarshal([]byte(config), &tree))
		for _, row := range Rows() {
			if strings.HasPrefix(row.Path, rulePath+".") {
				continue // The default rule is written as its owner wrote it.
			}
			_, there := valueAt(tree, row.Path)
			assert.True(t, there, "%s is left out", row.Path)
		}
		_, there := valueAt(tree, rulePath+".guests_allowed")
		assert.True(t, there)
	})
	t.Run("everything else stays", func(t *testing.T) {
		t.Parallel()
		const config = `{"email": {"b":1, "a":1.0}, "later": [ 3 ], "ways": {"later": {"b":1,"a":2}, "max_emails":1, "times":{"later":9}}, "x": null}`
		text, err := Write(config, waysChanged(func(s *Sections) { s.Ways.MaxEmails = 2 }))
		require.NoError(t, err)
		sections := waysSections(t, text)
		assert.Equal(t, `{"b":1, "a":1.0}`, string(sections["email"]), "to the byte")
		assert.Equal(t, `[ 3 ]`, string(sections["later"]))
		assert.Equal(t, `null`, string(sections["x"]))

		var ways map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(sections[sectionWays], &ways))
		assert.JSONEq(t, `{"b":1,"a":2}`, string(ways["later"]), "a newer server reads its own setting again")
		assert.Equal(t, `2`, string(ways["max_emails"]))
		var times map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(ways["times"], &times))
		assert.Equal(t, `9`, string(times["later"]))
		assert.Equal(t, `600`, string(times["proof_seconds"]))
	})
	t.Run("an old spelling goes", func(t *testing.T) {
		t.Parallel()
		text, err := Write(`{"Ways":{"Max_Emails":9,"later":1},"ways":{"TIMES":{"Proof_Seconds":9}},"LOOK":{"Name":"Beta"}}`, Defaults())
		require.NoError(t, err)
		sections := waysSections(t, text)
		assert.Len(t, sections, 2)
		got, err := Parse(text)
		require.NoError(t, err)
		assert.Equal(t, Defaults(), got)
	})
	t.Run("twice gives the same text", func(t *testing.T) {
		t.Parallel()
		s := waysChanged(func(s *Sections) { s.Look.Name = "Acme <b>" })
		first, err := Write(`{"z":1,"a":{"c":1,"b":2}}`, s)
		require.NoError(t, err)
		second, err := Write(first, s)
		require.NoError(t, err)
		assert.Equal(t, first, second)
	})
	t.Run("a list that is nil is written as an empty one", func(t *testing.T) {
		t.Parallel()
		text, err := Write(``, waysChanged(func(s *Sections) { s.Ways.AdminsMayChange, s.Look.Stopped, s.Ways.DefaultRule = nil, nil, nil }))
		require.NoError(t, err)
		got, err := Read(text)
		require.NoError(t, err)
		assert.Equal(t, waysChanged(func(s *Sections) { s.Ways.AdminsMayChange = []string{} }), got)
	})
	t.Run("no object", func(t *testing.T) {
		t.Parallel()
		text, err := Write(`[]`, Defaults())
		require.Error(t, err)
		assert.Empty(t, text)
	})
}

func TestReadKeys(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, config string
		want         AddressKeys
	}{
		{"nothing", ``, AddressKeys{}},
		{"none", `{"ways":{}}`, AddressKeys{}},
		{"one key", `{"address_keys":{"version":1,"key_enc":"one","made_at_ms":5}}`, AddressKeys{Version: 1, KeyEnc: "one", MadeAtMs: 5}},
		{
			"two", `{"address_keys":{"version":2,"key_enc":"two","made_at_ms":6,"before_key_enc":"one"}}`,
			AddressKeys{Version: 2, KeyEnc: "two", MadeAtMs: 6, BeforeKeyEnc: "one"},
		},
		{"null", `{"address_keys":null}`, AddressKeys{}},
		{"an empty object", `{"address_keys":{}}`, AddressKeys{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := readKeys(tc.config)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
	for name, config := range map[string]string{
		"a version without a key": `{"address_keys":{"version":3,"made_at_ms":5}}`,
		"a key without a version": `{"address_keys":{"key_enc":"sealed"}}`,
		"a version below 0":       `{"address_keys":{"version":-1,"key_enc":"sealed"}}`,
		"a key that is no text":   `{"address_keys":{"version":1,"key_enc":["sealed"]}}`,
		"a text":                  `{"address_keys":"sealed"}`,
		"no JSON":                 `sealed`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := readKeys(config)
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "sealed")
			assert.Zero(t, got)
		})
	}
}

func TestWriteKeys(t *testing.T) {
	t.Parallel()
	one := AddressKeys{Version: 1, KeyEnc: "one", MadeAtMs: 5}
	two := AddressKeys{Version: 2, KeyEnc: "two", MadeAtMs: 6, BeforeKeyEnc: "one"}
	const others = `{"email":{"b":1, "a":2},"ways":{"max_emails":2}}`
	put, err := writeKeys(others, one)
	require.NoError(t, err)
	replaced, err := writeKeys(put, two)
	require.NoError(t, err)
	spelt, err := writeKeys(`{"Address_Keys":{"version":9},"email":{"b":1, "a":2},"ways":{"max_emails":2}}`, two)
	require.NoError(t, err)
	takenOut, err := writeKeys(replaced, AddressKeys{})
	require.NoError(t, err)

	for _, tc := range []struct {
		name, config string
		want         AddressKeys
	}{{"put in", put, one}, {"replaced", replaced, two}, {"in place of an old spelling", spelt, two}, {"taken out", takenOut, AddressKeys{}}} {
		got, err := readKeys(tc.config)
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.want, got, tc.name)
		sections := waysSections(t, tc.config)
		assert.Equal(t, `{"b":1, "a":2}`, string(sections["email"]), tc.name)
		assert.Equal(t, `{"max_emails":2}`, string(sections["ways"]), tc.name)
		_, there := sections[sectionKeys]
		assert.Equal(t, tc.want != AddressKeys{}, there, tc.name)
	}
	assert.Equal(t, others, takenOut)

	text, err := writeKeys(`[]`, one)
	require.Error(t, err)
	assert.Empty(t, text)
}

func TestChangedPaths(t *testing.T) {
	t.Parallel()
	rule := func(text string) func(*Sections) {
		return func(s *Sections) { s.Ways.DefaultRule = json.RawMessage(text) }
	}
	for _, tc := range []struct {
		name          string
		before, after func(*Sections)
		want          []string
	}{
		{"the same", nil, nil, []string{}},
		{"a number", nil, func(s *Sections) { s.Ways.MaxEmails = 2 }, []string{"ways.max_emails"}},
		{"a switch", nil, func(s *Sections) { s.Ways.MergeAccounts = true }, []string{"ways.merge_accounts"}},
		{"a word", nil, func(s *Sections) { s.Ways.Companies = companiesPeople }, []string{"ways.companies"}},
		{"a text", nil, func(s *Sections) { s.Look.Name = "Acme" }, []string{"look.name"}},
		{"a list", nil, func(s *Sections) { s.Look.LogoHosts = []string{"example.com"} }, []string{"look.logo_hosts"}},
		{"a time", nil, func(s *Sections) { s.Ways.Times.ProofSeconds = 300 }, []string{"ways.times.proof_seconds"}},
		{
			"three, in the order of the rows", nil,
			func(s *Sections) { s.Look.Name, s.Ways.Times.ProofSeconds, s.Ways.MaxEmails = "Acme", 300, 2 },
			[]string{"ways.max_emails", "ways.times.proof_seconds", "look.name"},
		},
		{"a list of words in another order", nil, func(s *Sections) { slices.Reverse(s.Ways.Allowed) }, []string{}},
		{"a word fewer", nil, func(s *Sections) { s.Ways.Allowed = s.Ways.Allowed[1:] }, []string{"ways.allowed"}},
		{
			"another list in another order", func(s *Sections) { s.Look.LogoHosts = []string{"a.example", "b.example"} },
			func(s *Sections) { s.Look.LogoHosts = []string{"b.example", "a.example"} },
			[]string{"look.logo_hosts"},
		},
		{"nil and an empty list", func(s *Sections) { s.Look.Stopped = nil }, nil, []string{}},
		{
			"a part of the default rule", rule(`{"members":{"two_steps":false}}`), rule(`{"members":{"two_steps":true}}`),
			[]string{"ways.default_rule.members.two_steps"},
		},
		{
			"a default rule written otherwise but saying the same", rule(`{"guests_allowed":true,"members":{"idle_seconds":0}}`),
			rule(`{ "members": {"two_steps":false, "ways":[]}, "Guests_Elsewhere": "anywhere" }`),
			[]string{},
		},
		{"a rule for the company's own people that asks nothing", rule(`{}`), rule(`{"ours":{}}`), []string{"ways.default_rule.ours"}},
		{"a rule for children that is gone", rule(`{"children":{"two_steps":false}}`), rule(`{"children":null}`), []string{"ways.default_rule.children"}},
		{
			"a rule for children that asks something", rule(`{}`), rule(`{"children":{"two_steps":true}}`),
			[]string{"ways.default_rule.children.two_steps", "ways.default_rule.children"},
		},
		{"a default rule that cannot be read", rule(`{}`), rule(`{"members":{"later":1}}`), []string{"ways.default_rule"}},
		{"one that could not be read before either", rule(`{"members":{"later":1}}`), rule(`{ "members": {"later": 1} }`), []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			before, after := Defaults(), Defaults()
			if tc.before != nil {
				tc.before(&before)
			}
			if tc.after != nil {
				tc.after(&after)
			}
			got, err := changedPaths(before, after)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
	t.Run("what it is given stays as it is", func(t *testing.T) {
		t.Parallel()
		before, after := Defaults(), Defaults()
		slices.Reverse(after.Ways.Allowed)
		want := slices.Clone(after.Ways.Allowed)
		_, err := changedPaths(before, after)
		require.NoError(t, err)
		assert.Equal(t, want, after.Ways.Allowed)
	})
}

// A server reads what an older one stored, and what a newer one did, and takes nothing away from either.
func TestAConfigurationFromBeforeAndFromLater(t *testing.T) {
	t.Parallel()
	const others = `{"email":{"provider":"smtp", "from":"alice@acme.example"},"oauth":{"providers":[ ]}}`
	before, err := Read(others)
	require.NoError(t, err)
	assert.Equal(t, DefaultWays(), before.Ways)
	assert.Equal(t, DefaultLook(), before.Look)

	stored, err := Write(others, before)
	require.NoError(t, err)
	sections, was := waysSections(t, stored), waysSections(t, others)
	for name, section := range was {
		assert.Equal(t, string(section), string(sections[name]), "the section %s stays to the byte", name)
	}
	assert.Len(t, sections, len(was)+2)
	again, err := Read(stored)
	require.NoError(t, err)
	assert.Equal(t, before, again)

	const later = `{"ways":{"max_emails":3,"max_faces":4,"address_in_tokens":false,"max_phones":0},"look":{"code_in_subject":false,"mood":"calm"}}`
	read, err := Read(later)
	require.NoError(t, err, "a setting of a newer server is passed over")
	assert.Equal(t, 3, read.Ways.MaxEmails)
	assert.False(t, read.Ways.AddressInTokens, "a chosen false is no missing one")
	assert.Zero(t, read.Ways.MaxPhones, "nor is a chosen 0")
	assert.False(t, read.Look.CodeInSubject)

	read.Ways.MaxEmails = 2
	stored, err = Write(later, read)
	require.NoError(t, err)
	var kept struct {
		Ways struct {
			MaxFaces int `json:"max_faces"`
		} `json:"ways"`
		Look struct {
			Mood string `json:"mood"`
		} `json:"look"`
	}
	require.NoError(t, json.Unmarshal([]byte(stored), &kept))
	assert.Equal(t, 4, kept.Ways.MaxFaces, "a change beside it keeps it")
	assert.Equal(t, "calm", kept.Look.Mood)
	again, err = Read(stored)
	require.NoError(t, err)
	assert.Equal(t, read, again)
}

func TestTake(t *testing.T) {
	t.Parallel()
	sections := map[string]json.RawMessage{"WAYS": json.RawMessage(`1`), "ways": json.RawMessage(`2`), "look": json.RawMessage(`3`)}
	assert.Equal(t, `2`, string(take(sections, sectionWays)))
	assert.Nil(t, take(sections, sectionWays))
	assert.Equal(t, map[string]json.RawMessage{"look": json.RawMessage(`3`)}, sections)
}

func TestWrongKind(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		field, under string
		kind         reflect.Type
		say          string
	}{
		{"ways.two_steps", "", reflect.TypeFor[bool](), "ways.two_steps must be true or false."},
		{"members", "ways.default_rule", reflect.TypeFor[identity.DoorRule](), "ways.default_rule.members must be an object."},
		{"", "ways.default_rule", reflect.TypeFor[RuleShape](), "ways.default_rule must be an object."},
		{"ways.max_emails", "", reflect.TypeFor[int](), "ways.max_emails must be a whole number that is not too large."},
		{"ways.allowed", "", reflect.TypeFor[[]string](), "ways.allowed must be a list."},
		{"look.name", "", reflect.TypeFor[string](), "look.name must be a text."},
	} {
		err := wrongKind(&json.UnmarshalTypeError{Field: tc.field, Type: tc.kind, Value: "4711"}, tc.under)
		requireWaysRefusal(t, err, refusal.SettingInvalid, tc.say)
	}
}
