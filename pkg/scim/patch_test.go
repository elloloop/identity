package scim

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const enterpriseUser = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"

// patchOf reads the operations of a PATCH body.
func patchOf(t *testing.T, operations string) (UserPatch, error) {
	t.Helper()
	var p PatchRequest
	require.NoError(t, json.Unmarshal([]byte(`{"Operations":`+operations+`}`), &p))
	return p.toUserPatch()
}

func TestToUserPatchLeavesOut(t *testing.T) {
	t.Parallel()
	off := false
	for _, tc := range []struct {
		name, operations string
		want             UserPatch
	}{
		{
			"a department beside active",
			`[{"op":"Add","path":"` + enterpriseUser + `:department","value":"Sales"},
			  {"op":"Replace","path":"active","value":"False"}]`,
			UserPatch{Active: &off},
		},
		{
			"a department beside active in one operation",
			`[{"op":"replace","value":{"` + enterpriseUser + `:department":"Sales","active":false,"title":"Clerk"}}]`,
			UserPatch{Active: &off},
		},
		{"only a department", `[{"op":"replace","path":"department","value":"Sales"}]`, UserPatch{}},
		{
			"an attribute of the enterprise schema with the name of a core one",
			`[{"op":"replace","path":"` + enterpriseUser + `:userName","value":"mallory@acme.example"}]`,
			UserPatch{},
		},
		{
			"the enterprise schema as an object",
			`[{"op":"add","value":{"` + enterpriseUser + `":{"manager":{"value":"u-2"},"active":false}}}]`,
			UserPatch{},
		},
		{"a password", `[{"op":"replace","path":"password","value":"not a real one"}]`, UserPatch{}},
		{"an empty object", `[{"op":"replace","value":{}}]`, UserPatch{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := patchOf(t, tc.operations)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	for name, operations := range map[string]string{
		"no operations":                      `[]`,
		"an unknown operation":               `[{"op":"move","path":"active","value":false}]`,
		"an unknown one on what is left out": `[{"op":"move","path":"title","value":"Clerk"}]`,
		"no path and no value":               `[{"op":"replace"}]`,
		"no path and null":                   `[{"op":"replace","value":null}]`,
		"no path and a text":                 `[{"op":"replace","value":"active"}]`,
		"a removal without a path":           `[{"op":"remove","value":{"externalId":"e-1"}}]`,
		"active that is null":                `[{"op":"replace","path":"active","value":null}]`,
		"a bad value beside what is left out": `[{"op":"replace","path":"title","value":"Clerk"},
			{"op":"replace","path":"active","value":"no"}]`,
	} {
		t.Run(name+" is refused", func(t *testing.T) {
			t.Parallel()
			got, err := patchOf(t, operations)
			require.Error(t, err)
			assert.Equal(t, UserPatch{}, got)
		})
	}
}

func TestToUserPatchNamesInAnyOrder(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, operations, given, family string }{
		{
			"displayName after the given name",
			`[{"op":"replace","path":"name.givenName","value":"Alice"},
			  {"op":"replace","path":"displayName","value":"Ally Jones"}]`, "Alice", "Jones",
		},
		{
			"displayName before the given name",
			`[{"op":"replace","path":"displayName","value":"Ally Jones"},
			  {"op":"replace","path":"name.givenName","value":"Alice"}]`, "Alice", "Jones",
		},
		{
			"both in one operation",
			`[{"op":"replace","value":{"name.givenName":"Alice","displayName":"Ally Jones"}}]`, "Alice", "Jones",
		},
		{
			"a formatted name beside a family name",
			`[{"op":"replace","value":{"name":{"formatted":"Alice Smith","familyName":"Jones"}}}]`, "Alice", "Jones",
		},
		{
			"a name object beside a display name",
			`[{"op":"replace","value":{"name":{"familyName":"Jones"},"displayName":"Alice Smith"}}]`, "Alice", "Jones",
		},
		{
			"a name object after one of its halves",
			`[{"op":"replace","path":"name.familyName","value":"Jones"},
			  {"op":"replace","path":"name","value":{"givenName":"Alice","familyName":"Smith"}}]`, "Alice", "Jones",
		},
		{
			"the same said twice keeps the later one",
			`[{"op":"replace","path":"displayName","value":"Bob Smith"},
			  {"op":"replace","path":"displayName","value":"Alice Jones"}]`, "Alice", "Jones",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := patchOf(t, tc.operations)
			require.NoError(t, err)
			require.NotNil(t, got.GivenName)
			require.NotNil(t, got.FamilyName)
			assert.Equal(t, tc.given, *got.GivenName)
			assert.Equal(t, tc.family, *got.FamilyName)
		})
	}

	t.Run("a half the name object does not have stays as it is", func(t *testing.T) {
		t.Parallel()
		got, err := patchOf(t, `[{"op":"replace","path":"name","value":{"familyName":"Jones"}}]`)
		require.NoError(t, err)
		assert.Nil(t, got.GivenName)
		require.NotNil(t, got.FamilyName)
		assert.Equal(t, "Jones", *got.FamilyName)
	})
	t.Run("a half that is there and empty is taken off", func(t *testing.T) {
		t.Parallel()
		got, err := patchOf(t, `[{"op":"replace","path":"name","value":{"givenName":"Alice","familyName":""}}]`)
		require.NoError(t, err)
		require.NotNil(t, got.FamilyName)
		assert.Empty(t, *got.FamilyName)
	})
	t.Run("the whole name removed", func(t *testing.T) {
		t.Parallel()
		got, err := patchOf(t, `[{"op":"remove","path":"name"}]`)
		require.NoError(t, err)
		require.NotNil(t, got.GivenName)
		require.NotNil(t, got.FamilyName)
		assert.Empty(t, *got.GivenName+*got.FamilyName)
	})
	t.Run("a name that is no object is refused", func(t *testing.T) {
		t.Parallel()
		for _, value := range []string{`"Alice Jones"`, `null`, `[]`} {
			_, err := patchOf(t, `[{"op":"replace","path":"name","value":`+value+`}]`)
			require.Error(t, err, value)
		}
	})
	t.Run("the same a hundred times gives the same", func(t *testing.T) {
		t.Parallel()
		const operations = `[{"op":"replace","value":{
			"displayName":"Ally Smith","name.formatted":"Al Smith","name":{"givenName":"Alicia"},
			"name.givenName":"Alice","name.familyName":"Jones","userName":"alice","UserName":"alice@acme.example"}}]`
		first, err := patchOf(t, operations)
		require.NoError(t, err)
		assert.Equal(t, "Alice", *first.GivenName)
		assert.Equal(t, "Jones", *first.FamilyName)
		for range 100 {
			again, err := patchOf(t, operations)
			require.NoError(t, err)
			require.Equal(t, first, again)
		}
	})
}

func TestApplyPatchAttrUnmodelled(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, attr, raw string
		remove          bool
	}{
		{"title", "title", `"Clerk"`, false},
		{"roles", `roles[primary eq "True"].value`, `"admin"`, false},
		{"a password", "password", `"not a real one"`, false},
		{"a home address set", `emails[type eq "home"].value`, `"alice@example.com"`, false},
		{"a home address removed", `emails[type eq "home"]`, ``, true},
		{"the type of the work address", `emails[type eq "work"].type`, `"home"`, false},
		{"a user name of another schema", enterpriseUser + ":userName", `"mallory@acme.example"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var patch UserPatch
			modelled, err := applyPatchAttr(&patch, tc.attr, json.RawMessage(tc.raw), tc.remove)
			require.NoError(t, err)
			assert.False(t, modelled)
			assert.Equal(t, UserPatch{}, patch)
		})
	}

	for _, attr := range []string{`emails[type eq "work"]`, `emails[type eq "work"].value`, `emails[primary eq true]`, "emails", "userName"} {
		t.Run(attr+" removed is refused", func(t *testing.T) {
			t.Parallel()
			var patch UserPatch
			modelled, err := applyPatchAttr(&patch, attr, nil, true)
			var fixed *mutabilityError
			require.ErrorAs(t, err, &fixed)
			assert.True(t, modelled)
			assert.Equal(t, UserPatch{}, patch)
		})
	}

	for _, value := range []string{`"no"`, `""`, `0`, `null`, `[]`, ``} {
		t.Run("active that is neither true nor false is refused: "+value, func(t *testing.T) {
			t.Parallel()
			var patch UserPatch
			modelled, err := applyPatchAttr(&patch, "active", json.RawMessage(value), false)
			require.ErrorIs(t, err, errActiveValue)
			assert.True(t, modelled)
			assert.Nil(t, patch.Active)
		})
	}

	t.Run("a modelled one says so", func(t *testing.T) {
		t.Parallel()
		var patch UserPatch
		modelled, err := applyPatchAttr(&patch, `emails[type eq "work"].value`, json.RawMessage(`"alice@acme.example"`), false)
		require.NoError(t, err)
		assert.True(t, modelled)
		require.NotNil(t, patch.Email)
		assert.Equal(t, "alice@acme.example", *patch.Email)
	})
}

func TestNormalizeAttrPath(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, path, want string }{
		{"bare", "userName", "username"},
		{"the core schema before a path", SchemaUser + ":userName", "username"},
		{"the core schema in other capitals", "URN:IETF:params:scim:schemas:Core:2.0:user:name.givenName", "name.givenname"},
		{"the core schema before a selector", SchemaUser + `:emails[type eq "work"].value`, "emails.value"},
		{"the core schema and nothing after it", SchemaUser + ":", "urn:ietf:params:scim:schemas:core:2.0:user:"},
		{
			"the enterprise schema before one of the same name", enterpriseUser + ":userName",
			"urn:ietf:params:scim:schemas:extension:enterprise:2.0:user:username",
		},
		{"work", `emails[type eq "work"].value`, "emails.value"},
		{"work alone", `emails[type eq "work"]`, "emails"},
		{"primary", `emails[primary eq true].value`, "emails.value"},
		{"primary as a word", `emails[primary eq "True"].value`, "emails.value"},
		{"not primary", `emails[primary eq false].value`, "emails[primary eq false].value"},
		{"home", `emails[type eq "home"].value`, `emails[type eq "home"].value`},
		{"work and something more", `emails[type eq "work" and value co "x"].value`, `emails[type eq "work" and value co "x"].value`},
		{"a selector with a colon in it", `emails[value eq "x:userName"]`, `emails[value eq "x:username"]`},
		{"capitals", `Emails[Type EQ "Work"].Value`, "emails.value"},
		{"spaces", `  emails[ type  eq  "work" ].value  `, "emails.value"},
		{"a bracket that is never closed", `emails[type eq "work"`, `emails[type eq "work"`},
		{"empty", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, normalizeAttrPath(tc.path))
		})
	}
}
