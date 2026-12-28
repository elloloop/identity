package settings

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestEachKey(t *testing.T) {
	t.Parallel()
	errSeen := errors.New("no more")
	for _, tc := range []struct {
		name, raw string
		want      []string
	}{
		{"none", ``, nil},
		{"empty", `{}`, nil},
		{"in the order they are written, also one twice", `{"b":1, "a":{"c":2}, "b":[3]}`, []string{`b=1`, `a={"c":2}`, `b=[3]`}},
		{"null", `null`, nil},
		{"a list", `[{"a":1}]`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var seen []string
			require.NoError(t, eachKey(json.RawMessage(tc.raw), func(key string, value json.RawMessage) error {
				seen = append(seen, key+"="+string(value))
				return nil
			}))
			assert.Equal(t, tc.want, seen)
		})
	}
	t.Run("what see refuses ends it", func(t *testing.T) {
		t.Parallel()
		seen := 0
		err := eachKey(json.RawMessage(`{"a":1,"b":2}`), func(string, json.RawMessage) error {
			seen++
			return errSeen
		})
		require.ErrorIs(t, err, errSeen)
		assert.Equal(t, 1, seen)
	})
	t.Run("an object that ends too early", func(t *testing.T) {
		t.Parallel()
		for _, raw := range []string{`{"a":`, `{"a":1,`} {
			require.Error(t, eachKey(json.RawMessage(raw), func(string, json.RawMessage) error { return nil }), raw)
		}
	})
}

func TestStraysOf(t *testing.T) {
	t.Parallel()
	ways := reflect.TypeFor[identity.ProjectWays]()
	for _, raw := range []string{
		``, `{}`, `null`, `{"max_emails":1}`, `{"Max_Emails":1}`, `{"times":{"proof_seconds":1}}`, `{"times":null}`,
		`{"default_rule":{"anything":1}}`, // It is kept as JSON, and read by whoever knows its shape.
	} {
		strays, err := straysOf(json.RawMessage(raw), "ways", ways)
		require.NoError(t, err, raw)
		assert.Empty(t, strays, raw)
	}
	strays, err := straysOf(json.RawMessage(`{"max_emials":4711,"two_steps":true,"times":{"prof_seconds":{"a":1}},"later":null}`), "ways", ways)
	require.NoError(t, err)
	assert.Equal(t, []stray{
		{"ways.max_emials", json.RawMessage(`4711`)},
		{"ways.times.prof_seconds", json.RawMessage(`{"a":1}`)},
		{"ways.later", json.RawMessage(`null`)},
	}, strays)
	err = strays[0].refused(refusal.SettingUnknown)
	requireWaysRefusal(t, err, refusal.SettingUnknown, "ways.max_emials is no setting")
	assert.NotContains(t, err.Error(), "4711")

	for raw, names := range map[string]string{
		`{"max_emails":4711,"MAX_emails":4711}`:                 "ways.max_emails",
		`{"times":{"proof_seconds":4711,"proof_seconds":4711}}`: "ways.times.proof_seconds",
		`{"times":{},"Times":{}}`:                               "ways.times",
	} {
		_, err := straysOf(json.RawMessage(raw), "ways", ways)
		requireWaysRefusal(t, err, refusal.SettingInvalid, names)
		assert.NotContains(t, err.Error(), "4711")
	}
}

func TestWritten(t *testing.T) {
	t.Parallel()
	tree, err := written(json.RawMessage(`{"Max_Emails":7,"unknown":1,"allowed":["passkey"],"times":{"PROOF_seconds":60,"other":2},"two_steps":false}`),
		reflect.TypeFor[identity.ProjectWays]())
	require.NoError(t, err)
	assert.Equal(t, map[string]any{
		"max_emails": json.Number("7"),
		"allowed":    []any{"passkey"},
		"times":      map[string]any{"proof_seconds": json.Number("60")},
		"two_steps":  false,
	}, tree)
}

func TestEveryField(t *testing.T) {
	t.Parallel()
	type group struct {
		Left int `json:"left,omitempty"`
	}
	type section struct {
		Text  string   `json:"text,omitempty"`
		None  []string `json:"none,omitempty"`
		List  []string `json:"list"`
		Group group    `json:"group"`
	}
	assert.Equal(t, map[string]any{
		"text": "", "none": []string{}, "list": []string{"a"}, "group": map[string]any{"left": 0},
	}, everyField(reflect.ValueOf(section{List: []string{"a"}})))
}

func TestSettingsTree(t *testing.T) {
	t.Parallel()
	s := Defaults()
	tree, ruleRead := settingsTree(s)
	assert.True(t, ruleRead)
	value, there := valueAt(tree, "ways.default_rule.guests_elsewhere")
	assert.True(t, there)
	assert.Equal(t, identity.GuestsElsewhereAnywhere, value)

	s.Ways.DefaultRule = json.RawMessage(`{"members":3}`)
	tree, ruleRead = settingsTree(s)
	assert.False(t, ruleRead)
	_, there = valueAt(tree, "ways.default_rule.guests_elsewhere")
	assert.False(t, there)
	_, there = valueAt(tree, "ways.max_emails")
	assert.True(t, there, "the rest is there")
}

func TestValueAt(t *testing.T) {
	t.Parallel()
	tree := map[string]any{"a": map[string]any{"b": 1, "none": nil}, "c": "text"}
	for path, want := range map[string]any{"a.b": 1, "a.none": nil, "c": "text"} {
		value, there := valueAt(tree, path)
		assert.True(t, there, path)
		assert.Equal(t, want, value, path)
	}
	for _, path := range []string{"a", "", "b", "a.c", "c.b", "a.b.c", "a."} {
		_, there := valueAt(tree, path)
		assert.False(t, there, path)
	}
}
