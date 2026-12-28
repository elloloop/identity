package scim

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mustEncode(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return string(raw)
}

// groupMembers is a list of members with the ids u-0, u-1 and so on, as JSON.
func groupMembers(n int) string {
	members := make([]string, n)
	for i := range members {
		members[i] = `{"value":"u-` + strconv.Itoa(i) + `"}`
	}
	return "[" + strings.Join(members, ",") + "]"
}

func TestToGroupPatch(t *testing.T) {
	t.Parallel()
	const core = "urn:ietf:params:scim:schemas:core:2.0:Group:"
	for name, tc := range map[string]struct {
		operations string
		want       GroupPatch
	}{
		"a name without a path":           {`{"op":"replace","value":{"displayName":"Crew"}}`, GroupPatch{DisplayName: new("Crew")}},
		"a name under its whole path":     {`{"op":"replace","path":"` + core + `displayName","value":"Crew"}`, GroupPatch{DisplayName: new("Crew")}},
		"a name that is added":            {`{"op":"add","path":"displayname","value":"Crew"}`, GroupPatch{DisplayName: new("Crew")}},
		"an id of the directory's":        {`{"op":"replace","path":"externalId","value":"ext-1"}`, GroupPatch{ExternalID: new("ext-1")}},
		"no id of the directory's":        {`{"op":"remove","path":"externalId"}`, GroupPatch{ExternalID: new("")}},
		"members without a path":          {`{"op":"add","value":{"members":[{"value":"a"}]}}`, GroupPatch{Add: []string{"a"}}},
		"a member who stands alone":       {`{"op":"add","path":"members","value":{"value":"a"}}`, GroupPatch{Add: []string{"a"}}},
		"a member twice":                  {`{"op":"add","path":"members","value":[{"value":"a"},{"value":"a"}]}`, GroupPatch{Add: []string{"a"}}},
		"a user by type":                  {`{"op":"add","path":"members","value":[{"value":"a","type":"User"}]}`, GroupPatch{Add: []string{"a"}}},
		"nobody is added":                 {`{"op":"add","path":"members","value":[]}`, GroupPatch{}},
		"members replaced without a path": {`{"op":"replace","value":{"members":[{"value":"a"}]}}`, GroupPatch{Replace: true, Add: []string{"a"}}},
		"members replaced by nobody":      {`{"op":"replace","path":"members","value":[]}`, GroupPatch{Replace: true}},
		"members replaced by null":        {`{"op":"replace","path":"members","value":null}`, GroupPatch{Replace: true}},
		"all members removed":             {`{"op":"remove","path":"members"}`, GroupPatch{Replace: true}},
		"a filter in any case":            {`{"op":"REMOVE","path":"Members[ Value EQ \"a\" ]"}`, GroupPatch{Remove: []string{"a"}}},
		"a filter under its whole path":   {`{"op":"remove","path":"` + core + `members[value eq \"a\"]"}`, GroupPatch{Remove: []string{"a"}}},
		"a value keeps its case":          {`{"op":"remove","path":"MEMBERS[VALUE EQ \"AbC]\"]"}`, GroupPatch{Remove: []string{"AbC]"}}},
		"in and out again": {
			`{"op":"add","path":"members","value":[{"value":"a"},{"value":"b"}]},{"op":"remove","path":"members[value eq \"a\"]"}`,
			GroupPatch{Add: []string{"b"}, Remove: []string{"a"}},
		},
		"out and in again": {
			`{"op":"remove","path":"members","value":[{"value":"a"}]},{"op":"add","path":"members","value":[{"value":"a"}]}`,
			GroupPatch{Add: []string{"a"}},
		},
		"all anew, and then one more and one less": {
			`{"op":"add","path":"members","value":[{"value":"x"}]},` +
				`{"op":"replace","path":"members","value":[{"value":"a"},{"value":"b"}]},` +
				`{"op":"remove","path":"members","value":[{"value":"a"}]},{"op":"add","path":"members","value":[{"value":"c"}]}`,
			GroupPatch{Replace: true, Add: []string{"b", "c"}},
		},
		"what is not modelled is left out": {
			`{"op":"replace","path":"description","value":"x"},{"op":"replace","value":{"id":"g-9","displayName":"Crew"}}`,
			GroupPatch{DisplayName: new("Crew")},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var p PatchRequest
			require.NoError(t, json.Unmarshal([]byte(`{"Operations":[`+tc.operations+`]}`), &p))
			got, bad := p.toGroupPatch()
			require.Nil(t, bad)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestToGroupPatchRefuses(t *testing.T) {
	t.Parallel()
	const one = http.StatusBadRequest
	for name, tc := range map[string]struct {
		operations string
		status     int
		scimType   string
	}{
		"no operation":                 {``, one, "invalidValue"},
		"an op nobody knows":           {`{"op":"move","path":"members","value":[{"value":"a"}]}`, one, "invalidValue"},
		"a remove of nothing said":     {`{"op":"remove"}`, one, "invalidValue"},
		"no name":                      {`{"op":"remove","path":"displayName"}`, one, "mutability"},
		"an empty name":                {`{"op":"replace","path":"displayName","value":" "}`, one, "invalidValue"},
		"a name that is a number":      {`{"op":"replace","path":"displayName","value":7}`, one, "invalidValue"},
		"a name that is null":          {`{"op":"replace","value":{"displayName":null}}`, one, "invalidValue"},
		"members without a value":      {`{"op":"replace","path":"members"}`, one, "invalidValue"},
		"members that are a string":    {`{"op":"add","path":"members","value":"a"}`, one, "invalidValue"},
		"a member without an id":       {`{"op":"add","path":"members","value":[{"display":"Alice"}]}`, one, "invalidValue"},
		"a group as a member":          {`{"op":"add","path":"members","value":[{"value":"g-2","type":"Group"}]}`, one, "invalidValue"},
		"a remove that names nobody":   {`{"op":"remove","path":"members","value":[]}`, one, "invalidValue"},
		"a remove of null":             {`{"op":"remove","path":"members","value":null}`, one, "invalidValue"},
		"a filter that adds":           {`{"op":"add","path":"members[value eq \"a\"]","value":[{"value":"b"}]}`, one, "invalidPath"},
		"a filter that replaces":       {`{"op":"replace","path":"members[value eq \"a\"]","value":[{"value":"b"}]}`, one, "invalidPath"},
		"a filter by another word":     {`{"op":"remove","path":"members[display eq \"Alice\"]"}`, one, "invalidPath"},
		"a filter of two":              {`{"op":"remove","path":"members[value eq \"a\" or value eq \"b\"]"}`, one, "invalidPath"},
		"a filter for nothing":         {`{"op":"remove","path":"members[value eq \"\"]"}`, one, "invalidPath"},
		"what follows a filter":        {`{"op":"remove","path":"members[value eq \"a\"].display"}`, one, "invalidPath"},
		"a part of the members":        {`{"op":"remove","path":"members.value"}`, one, "invalidPath"},
		"more members than one takes":  {`{"op":"add","path":"members","value":` + groupMembers(maxPatchChanges+1) + `}`, http.StatusRequestEntityTooLarge, ""},
		"more operations than it does": {strings.Repeat(`{"op":"remove","path":"members[value eq \"a\"]"},`, maxPatchChanges) + `{"op":"replace","path":"displayName","value":"Crew"}`, http.StatusRequestEntityTooLarge, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st := newGroupsAsked()
			h := NewProvider(newMemStore()).WithGroups(st).Handler(DefaultBasePath)
			rec := do(t, h, http.MethodPatch, DefaultBasePath+"/Groups/g-1", `{"Operations":[`+tc.operations+`]}`)

			require.Equal(t, tc.status, rec.Code, rec.Body.String())
			var answer ErrorResponse
			mustJSON(t, rec, &answer)
			assert.Equal(t, tc.scimType, answer.SCIMType)
			assert.NotEmpty(t, answer.Detail)
			assert.Empty(t, st.asked, "the store is asked nothing")
		})
	}
}

// A patch of as many changes as one may hold is taken.
func TestToGroupPatchAtTheMost(t *testing.T) {
	t.Parallel()
	var p PatchRequest
	require.NoError(t, json.Unmarshal([]byte(`{"Operations":[{"op":"add","path":"members","value":`+groupMembers(maxPatchChanges)+`}]}`), &p))
	got, bad := p.toGroupPatch()
	require.Nil(t, bad)
	assert.Len(t, got.Add, maxPatchChanges)
}

func TestParseGroupFilter(t *testing.T) {
	t.Parallel()
	const core = "urn:ietf:params:scim:schemas:core:2.0:Group:"
	all := GroupFilter{StartIndex: 1, Count: defaultPageSize, Members: true}
	of := func(change func(*GroupFilter)) GroupFilter {
		f := all
		change(&f)
		return f
	}
	for name, tc := range map[string]struct {
		query url.Values
		want  GroupFilter
	}{
		"nothing":     {url.Values{}, all},
		"a page":      {url.Values{"startIndex": {"21"}, "count": {"20"}}, of(func(f *GroupFilter) { f.StartIndex, f.Count = 21, 20 })},
		"a long page": {url.Values{"count": {"100000"}}, of(func(f *GroupFilter) { f.Count = maxPageSize })},
		"an id":       {url.Values{"filter": {`id eq "g-1"`}}, of(func(f *GroupFilter) { f.ID, f.Filtered = "g-1", true })},
		"a name":      {url.Values{"filter": {`DisplayName EQ "Night \"A\""`}}, of(func(f *GroupFilter) { f.DisplayName, f.Filtered = `Night "A"`, true })},
		"a whole name of the attribute": {
			url.Values{"filter": {core + `displayName eq "Crew"`}}, of(func(f *GroupFilter) { f.DisplayName, f.Filtered = "Crew", true }),
		},
		"the directory's id":   {url.Values{"filter": {`externalId eq "Ext-1"`}}, of(func(f *GroupFilter) { f.ExternalID, f.Filtered = "Ext-1", true })},
		"an empty name":        {url.Values{"filter": {`displayName eq ""`}}, of(func(f *GroupFilter) { f.Filtered = true })},
		"without members":      {url.Values{"excludedAttributes": {"members"}}, of(func(f *GroupFilter) { f.Members = false })},
		"without two":          {url.Values{"excludedAttributes": {"meta, " + core + "Members"}}, of(func(f *GroupFilter) { f.Members = false })},
		"without another only": {url.Values{"excludedAttributes": {"meta"}}, all},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := parseGroupFilter(tc.query)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
	for _, query := range []string{
		"startIndex=0", "count=-1", "count=many", "filter=" + url.QueryEscape(`members eq "u-1"`),
		"filter=" + url.QueryEscape(`displayName co "Crew"`), "filter=" + url.QueryEscape(`id eq "g-1" and displayName eq "Crew"`),
	} {
		t.Run(query, func(t *testing.T) {
			t.Parallel()
			st := newGroupsAsked()
			rec := do(t, NewProvider(newMemStore()).WithGroups(st).Handler(DefaultBasePath), http.MethodGet, DefaultBasePath+"/Groups?"+query, "")
			require.Equal(t, http.StatusBadRequest, rec.Code)
			var answer ErrorResponse
			mustJSON(t, rec, &answer)
			assert.Equal(t, "invalidFilter", answer.SCIMType)
			assert.Empty(t, st.asked)
		})
	}
}

func TestReadGroup(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		body   string
		status int
	}{
		"no JSON":             {`{`, http.StatusBadRequest},
		"no name":             {`{"externalId":"ext-1"}`, http.StatusBadRequest},
		"a blank name":        {`{"displayName":"  "}`, http.StatusBadRequest},
		"a group in it":       {`{"displayName":"Crew","members":[{"value":"g-2","type":"group"}]}`, http.StatusBadRequest},
		"a member without id": {`{"displayName":"Crew","members":[{"$ref":"/scim/v2/Users/u-1"}]}`, http.StatusBadRequest},
		"too many":            {`{"displayName":"Crew","members":` + groupMembers(MaxGroupMembers+1) + `}`, http.StatusRequestEntityTooLarge},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for method, path := range map[string]string{http.MethodPost: "/Groups", http.MethodPut: "/Groups/g-1"} {
				st := newGroupsAsked()
				rec := do(t, NewProvider(newMemStore()).WithGroups(st).Handler(DefaultBasePath), method, DefaultBasePath+path, tc.body)
				assert.Equal(t, tc.status, rec.Code, method)
				assert.Empty(t, st.asked, method)
			}
		})
	}
	t.Run("as many as there may be", func(t *testing.T) {
		t.Parallel()
		st := newGroupsAsked()
		body := `{"displayName":"Crew","members":` + groupMembers(MaxGroupMembers) + `}`
		rec := do(t, NewProvider(newMemStore()).WithGroups(st).Handler(DefaultBasePath), http.MethodPost, DefaultBasePath+"/Groups?excludedAttributes=members", body)
		require.Equal(t, http.StatusCreated, rec.Code)
		assert.Len(t, st.rows["g-1"].Members, MaxGroupMembers)
		assert.NotContains(t, rec.Body.String(), "members", "they are left out of the answer where the request says so")
	})
}

// What was made is named in the header as in the body (RFC 7644 section 3.3).
func TestLocationOfWhatWasMade(t *testing.T) {
	t.Parallel()
	h := NewProvider(newMemStore()).WithGroups(newGroupsAsked()).Handler("/directory")
	for path, body := range map[string]string{
		"/directory/Users":  `{"userName":"alice@acme.example"}`,
		"/directory/Groups": `{"displayName":"Crew"}`,
	} {
		rec := do(t, h, http.MethodPost, path, body)
		require.Equal(t, http.StatusCreated, rec.Code, path)
		var made struct {
			ID   string `json:"id"`
			Meta Meta   `json:"meta"`
		}
		mustJSON(t, rec, &made)
		assert.Equal(t, path+"/"+made.ID, rec.Header().Get("Location"))
		assert.Equal(t, path+"/"+made.ID, made.Meta.Location)
	}
}

func TestToGroupResourceTimes(t *testing.T) {
	t.Parallel()
	m := &mount{Provider: NewProvider(nil), base: "/directory"}
	got := m.toGroupResource(Group{ID: "g-1", CreatedAt: time.UnixMilli(1_000), UpdatedAt: time.UnixMilli(2_000)}, false)
	assert.Equal(t, Meta{
		ResourceType: "Group", Location: "/directory/Groups/g-1", Created: "1970-01-01T00:00:01Z", LastModified: "1970-01-01T00:00:02Z",
	}, *got.Meta)
}

// groupsRefused refuses everything with one error.
type groupsRefused struct{ err error }

func (s groupsRefused) CreateGroup(context.Context, Group) (Group, error) { return Group{}, s.err }

func (s groupsRefused) GetGroup(context.Context, string, bool) (Group, error) { return Group{}, s.err }

func (s groupsRefused) ReplaceGroup(context.Context, string, Group) (Group, error) {
	return Group{}, s.err
}
func (s groupsRefused) PatchGroup(context.Context, string, GroupPatch) error { return s.err }
func (s groupsRefused) DeleteGroup(context.Context, string) error            { return s.err }
func (s groupsRefused) ListGroups(context.Context, GroupFilter) ([]Group, int, error) {
	return nil, 0, s.err
}

func TestGroupsTheStoreRefuses(t *testing.T) {
	t.Parallel()
	const group, patch = `{"displayName":"Crew"}`, `{"Operations":[{"op":"replace","path":"displayName","value":"Crew"}]}`
	for name, tc := range map[string]struct {
		err    error
		status int
	}{
		"not there":     {ErrNotFound, http.StatusNotFound},
		"not permitted": {fmt.Errorf("%w: no", ErrForbidden), http.StatusForbidden},
		"broken":        {errors.New("the database is away"), http.StatusInternalServerError},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := NewProvider(newMemStore()).WithGroups(groupsRefused{tc.err}).Handler(DefaultBasePath)
			for _, r := range []struct{ method, path, body string }{
				{http.MethodGet, "", ""},
				{http.MethodPost, "", group},
				{http.MethodGet, "/g-1", ""},
				{http.MethodPut, "/g-1", group},
				{http.MethodPatch, "/g-1", patch},
				{http.MethodDelete, "/g-1", ""},
			} {
				rec := do(t, h, r.method, DefaultBasePath+"/Groups"+r.path, r.body)
				assert.Equal(t, tc.status, rec.Code, "%s %s", r.method, r.path)
				assert.NotContains(t, rec.Body.String(), "database", "a fault says nothing of itself")
			}
		})
	}
}

func TestGroupPaths(t *testing.T) {
	t.Parallel()
	with := NewProvider(newMemStore()).WithGroups(newGroupsAsked()).Handler(DefaultBasePath)
	for _, r := range []struct {
		method, path string
		status       int
	}{
		{http.MethodPatch, "/Groups", http.StatusMethodNotAllowed},
		{http.MethodPost, "/Groups/g-1", http.StatusMethodNotAllowed},
		{http.MethodGet, "/Groups/", http.StatusNotFound},
		{http.MethodGet, "/Groups/g-1/members", http.StatusNotFound},
		{http.MethodPatch, "/Groups/g-1", http.StatusBadRequest},
	} {
		assert.Equal(t, r.status, do(t, with, r.method, DefaultBasePath+r.path, "").Code, "%s %s", r.method, r.path)
	}
	assert.Equal(t, http.StatusNotFound, do(t, NewProvider(newMemStore()).Handler(DefaultBasePath), http.MethodGet, DefaultBasePath+"/Groups", "").Code,
		"a host without groups has no such endpoint")
}

func TestDiscoveryOfGroups(t *testing.T) {
	t.Parallel()
	ids := func(p *Provider, path string) []string {
		var body struct {
			TotalResults int `json:"totalResults"`
			Resources    []struct {
				ID string `json:"id"`
			}
		}
		mustJSON(t, do(t, p.Handler(DefaultBasePath), http.MethodGet, DefaultBasePath+path, ""), &body)
		assert.Len(t, body.Resources, body.TotalResults)
		var ids []string
		for _, r := range body.Resources {
			ids = append(ids, r.ID)
		}
		return ids
	}
	without, with := NewProvider(newMemStore()), NewProvider(newMemStore()).WithGroups(newGroupsAsked())
	assert.Equal(t, []string{"User"}, ids(without, "/ResourceTypes"))
	assert.Equal(t, []string{SchemaUser}, ids(without, "/Schemas"))
	assert.Equal(t, []string{"User", "Group"}, ids(with, "/ResourceTypes"))
	assert.Equal(t, []string{SchemaUser, SchemaGroup}, ids(with, "/Schemas"))
}
