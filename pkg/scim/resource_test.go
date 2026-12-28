package scim

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// userOf reads body the way POST and PUT do.
func userOf(t *testing.T, body string) User {
	t.Helper()
	var r Resource
	require.NoError(t, json.Unmarshal([]byte(body), &r))
	return fromResource(r)
}

func TestFromResourceActive(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, body   string
		active, said bool
	}{
		{"true", `{"active":true}`, true, true},
		{"false", `{"active":false}`, false, true},
		{"the word True", `{"active":"True"}`, true, true},
		{"the word False", `{"active":"False"}`, false, true},
		{"the name in capitals", `{"Active":false}`, false, true},
		{"not there", `{"userName":"alice@acme.example"}`, true, false},
		{"null", `{"active":null}`, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			u := userOf(t, tc.body)
			assert.Equal(t, tc.active, u.Active)
			assert.Equal(t, tc.said, u.ActiveSaid)
		})
	}

	for name, body := range map[string]string{
		"a number is refused":        `{"active":1}`,
		"another word is refused":    `{"active":"yes"}`,
		"an empty word is refused":   `{"active":""}`,
		"a list is refused":          `{"active":[true]}`,
		"an object is refused":       `{"active":{"value":true}}`,
		"refused beside other names": `{"userName":"alice@acme.example","active":0,"title":"Clerk"}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var r Resource
			require.ErrorIs(t, json.Unmarshal([]byte(body), &r), errActiveValue)
		})
	}

	t.Run("nothing stays of what was read before", func(t *testing.T) {
		t.Parallel()
		var r Resource
		require.NoError(t, json.Unmarshal([]byte(`{"active":false}`), &r))
		require.NoError(t, json.Unmarshal([]byte(`{}`), &r))
		u := fromResource(r)
		assert.True(t, u.Active)
		assert.False(t, u.ActiveSaid)
	})
}

func TestFromResourceNames(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, body, given, family string }{
		{"given and family", `{"name":{"givenName":"Alice","familyName":"Jones","formatted":"Dr A. Jones"}}`, "Alice", "Jones"},
		{"family alone", `{"name":{"familyName":"Jones","formatted":"Alice Jones"}}`, "", "Jones"},
		{"formatted alone", `{"name":{"formatted":"Alice Jones"}}`, "Alice", "Jones"},
		{"displayName alone", `{"displayName":"Alice Jones"}`, "Alice", "Jones"},
		{"displayName beside an empty name", `{"displayName":"Alice Jones","name":{}}`, "Alice", "Jones"},
		{"displayName beside a name that is null", `{"displayName":"Alice Jones","name":null}`, "Alice", "Jones"},
		{"displayName beside given", `{"displayName":"Ally J","name":{"givenName":"Alice"}}`, "Alice", ""},
		{"displayName beside formatted", `{"displayName":"Ally J","name":{"formatted":"Alice Jones"}}`, "Alice", "Jones"},
		{"none", `{"userName":"alice@acme.example"}`, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			u := userOf(t, tc.body)
			assert.Equal(t, tc.given, u.GivenName)
			assert.Equal(t, tc.family, u.FamilyName)
		})
	}
}

func TestFromResourceEmailSaid(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, body, email string
		said              bool
	}{
		{"an address", `{"userName":"alice","emails":[{"value":"alice@acme.example","primary":true}]}`, "alice@acme.example", true},
		{"none", `{"userName":"alice@acme.example"}`, "alice@acme.example", false},
		{"an empty list", `{"userName":"alice@acme.example","emails":[]}`, "alice@acme.example", false},
		{"a list of one without a value", `{"userName":"alice@acme.example","emails":[{"value":"","primary":true}]}`, "alice@acme.example", false},
		{
			"one that is the user name",
			`{"userName":"alice@acme.example","emails":[{"value":"alice@acme.example"}]}`, "alice@acme.example", true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			u := userOf(t, tc.body)
			assert.Equal(t, tc.email, u.Email)
			assert.Equal(t, tc.said, u.EmailSaid)
		})
	}
}

func TestToResourceActive(t *testing.T) {
	t.Parallel()
	written := func(t *testing.T, u User) map[string]any {
		t.Helper()
		raw, err := json.Marshal(toResource(u, "/scim/v2/Users"))
		require.NoError(t, err)
		var fields map[string]any
		require.NoError(t, json.Unmarshal(raw, &fields))
		return fields
	}

	t.Run("true is in the JSON", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, true, written(t, User{ID: "u-1", Active: true})["active"])
	})
	t.Run("false is in the JSON", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, false, written(t, User{ID: "u-1"})["active"])
	})
	t.Run("no address leaves the list out", func(t *testing.T) {
		t.Parallel()
		assert.NotContains(t, written(t, User{ID: "u-1", UserName: "alice"}), "emails")
	})
	t.Run("no name leaves the name out", func(t *testing.T) {
		t.Parallel()
		assert.NotContains(t, written(t, User{ID: "u-1", UserName: "alice"}), "name")
	})
	t.Run("displayName is never written", func(t *testing.T) {
		t.Parallel()
		assert.NotContains(t, written(t, User{ID: "u-1", GivenName: "Alice", FamilyName: "Jones"}), "displayName")
	})
	t.Run("what is written reads back as the same person", func(t *testing.T) {
		t.Parallel()
		u := User{
			ID: "u-1", ExternalID: "e-1", UserName: "alice", Email: "alice@acme.example",
			GivenName: "Alice", FamilyName: "Jones",
		}
		raw, err := json.Marshal(toResource(u, "/scim/v2/Users"))
		require.NoError(t, err)

		back := userOf(t, string(raw))

		u.ID, u.EmailSaid, u.ActiveSaid = "", true, true
		assert.Equal(t, u, back)
	})
}

func TestPrimaryEmail(t *testing.T) {
	t.Parallel()
	const home, work, other = "alice@example.com", "alice@acme.example", "a.jones@acme.example"
	for _, tc := range []struct {
		name   string
		emails []Email
		want   string
	}{
		{"marked primary", []Email{{Value: home, Type: "home"}, {Value: work, Primary: true}}, work},
		{"marked primary beats work", []Email{{Value: work, Type: "work"}, {Value: other, Primary: true}}, other},
		{"two marked", []Email{{Value: work, Primary: true}, {Value: other, Primary: true}}, work},
		{"the marked one is empty", []Email{{Primary: true}, {Value: work, Type: "work"}}, work},
		{"work second", []Email{{Value: home, Type: "home"}, {Value: work, Type: "work"}}, work},
		{"work in capitals", []Email{{Value: home, Type: "home"}, {Value: work, Type: "Work"}}, work},
		{"two of work", []Email{{Value: work, Type: "work"}, {Value: other, Type: "work"}}, work},
		{"the first of work is empty", []Email{{Value: home}, {Type: "work"}, {Value: other, Type: "work"}}, other},
		{"no type", []Email{{Value: work}, {Value: other}}, work},
		{"the first is empty", []Email{{}, {Value: work}}, work},
		{"all are empty", []Email{{Primary: true}, {Type: "work"}}, ""},
		{"none", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, primaryEmail(tc.emails))
		})
	}
}
