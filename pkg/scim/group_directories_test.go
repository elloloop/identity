package scim

import (
	"context"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// groupAsk is one call a store of groups got, with what came along.
type groupAsk struct {
	call    string
	id      string
	members bool
	group   Group
	patch   GroupPatch
	filter  GroupFilter
}

// groupsAsked keeps groups in memory and writes down every call it gets. The groups have the ids g-1, g-2 and so on.
type groupsAsked struct {
	rows  map[string]Group
	seq   int
	asked []groupAsk
}

func newGroupsAsked() *groupsAsked { return &groupsAsked{rows: map[string]Group{}} }

func (s *groupsAsked) CreateGroup(_ context.Context, g Group) (Group, error) {
	s.asked = append(s.asked, groupAsk{call: "create", group: g})
	for _, other := range s.rows {
		if g.ExternalID != "" && other.ExternalID == g.ExternalID {
			return Group{}, ErrConflict
		}
	}
	s.seq++
	g.ID = "g-" + strconv.Itoa(s.seq)
	s.rows[g.ID] = g
	return g, nil
}

func (s *groupsAsked) GetGroup(_ context.Context, id string, members bool) (Group, error) {
	s.asked = append(s.asked, groupAsk{call: "get", id: id, members: members})
	g, there := s.rows[id]
	if !there {
		return Group{}, ErrNotFound
	}
	return g, nil
}

func (s *groupsAsked) ReplaceGroup(_ context.Context, id string, g Group) (Group, error) {
	s.asked = append(s.asked, groupAsk{call: "replace", id: id, group: g})
	was, there := s.rows[id]
	if !there {
		return Group{}, ErrNotFound
	}
	was.DisplayName, was.Members = g.DisplayName, g.Members
	s.rows[id] = was
	return was, nil
}

func (s *groupsAsked) PatchGroup(_ context.Context, id string, p GroupPatch) error {
	s.asked = append(s.asked, groupAsk{call: "patch", id: id, patch: p})
	g, there := s.rows[id]
	if !there {
		return ErrNotFound
	}
	if p.DisplayName != nil {
		g.DisplayName = *p.DisplayName
	}
	in := map[string]bool{}
	if !p.Replace {
		for _, member := range g.Members {
			in[member] = true
		}
	}
	for _, member := range p.Add {
		in[member] = true
	}
	for _, member := range p.Remove {
		delete(in, member)
	}
	g.Members = slices.Sorted(maps.Keys(in))
	s.rows[id] = g
	return nil
}

func (s *groupsAsked) DeleteGroup(_ context.Context, id string) error {
	s.asked = append(s.asked, groupAsk{call: "delete", id: id})
	if _, there := s.rows[id]; !there {
		return ErrNotFound
	}
	delete(s.rows, id)
	return nil
}

func (s *groupsAsked) ListGroups(_ context.Context, f GroupFilter) ([]Group, int, error) {
	s.asked = append(s.asked, groupAsk{call: "list", filter: f})
	var found []Group
	for _, id := range slices.Sorted(maps.Keys(s.rows)) {
		if g := s.rows[id]; !f.Filtered || strings.EqualFold(g.DisplayName, f.DisplayName) {
			found = append(found, g)
		}
	}
	return found, len(found), nil
}

// groupStep is one request of a directory about its groups, and what comes of it. The steps of one directory follow
// each other on the same store, where the group they send has the id g-1.
type groupStep struct {
	name   string
	method string
	// path is below /Groups, with its query.
	path string
	// body is a file below testdata.
	body   string
	status int
	asked  groupAsk
	// answer is the group the answer holds, alone or in a list, as JSON without its schemas. An empty one is none.
	answer string
	// left is who is in the group afterwards.
	left []string
}

func TestWhatTheLargeDirectoriesSendOfGroups(t *testing.T) {
	t.Parallel()
	const (
		one   = "/g-1"
		entra = "8aa1a0c0-c4c3-4bc0-b4a5-2ef676900159"
		meta  = `"meta":{"resourceType":"Group","location":"/scim/v2/Groups/g-1"}`
	)
	member := func(id string) string {
		return `{"value":"` + id + `","$ref":"/scim/v2/Users/` + id + `","type":"User"}`
	}
	named := func(name, page string) string {
		return "?" + page + "filter=" + url.QueryEscape(`displayName eq "`+name+`"`)
	}
	lookedUp := func(name string, members bool, count int) groupAsk {
		return groupAsk{call: "list", filter: GroupFilter{
			DisplayName: name, Filtered: true, StartIndex: 1, Count: count, Members: members,
		}}
	}
	patched := func(p GroupPatch) groupAsk { return groupAsk{call: "patch", id: "g-1", patch: p} }

	for directory, steps := range map[string][]groupStep{
		"entra": {
			{
				name: "look up, and it is not there", method: http.MethodGet, path: named("Warehouse", "excludedAttributes=members&"),
				status: http.StatusOK, asked: lookedUp("Warehouse", false, defaultPageSize),
			},
			{
				name: "add", method: http.MethodPost, body: "entra/group_add.json", status: http.StatusCreated,
				asked:  groupAsk{call: "create", group: Group{ExternalID: entra, DisplayName: "Warehouse", Members: []string{}}},
				answer: `{"id":"g-1","externalId":"` + entra + `","displayName":"Warehouse","members":[],` + meta + `}`,
			},
			{
				name: "add again", method: http.MethodPost, body: "entra/group_add.json", status: http.StatusConflict,
				asked: groupAsk{call: "create", group: Group{ExternalID: entra, DisplayName: "Warehouse", Members: []string{}}},
			},
			{
				name: "two come in", method: http.MethodPatch, path: one, body: "entra/group_in.json",
				status: http.StatusNoContent, asked: patched(GroupPatch{Add: []string{"u-1", "u-2"}}), left: []string{"u-1", "u-2"},
			},
			{
				name: "read without its members", method: http.MethodGet, path: one + "?excludedAttributes=members",
				status: http.StatusOK, asked: groupAsk{call: "get", id: "g-1"}, left: []string{"u-1", "u-2"},
				answer: `{"id":"g-1","externalId":"` + entra + `","displayName":"Warehouse",` + meta + `}`,
			},
			{
				name: "one goes out by the value", method: http.MethodPatch, path: one, body: "entra/group_out.json",
				status: http.StatusNoContent, asked: patched(GroupPatch{Remove: []string{"u-1"}}), left: []string{"u-2"},
			},
			{
				name: "one goes out by the path", method: http.MethodPatch, path: one, body: "entra/group_out_path.json",
				status: http.StatusNoContent, asked: patched(GroupPatch{Remove: []string{"u-2"}}),
			},
			{
				name: "rename", method: http.MethodPatch, path: one, body: "entra/group_rename.json",
				status: http.StatusNoContent, asked: patched(GroupPatch{DisplayName: new("Night shift")}),
			},
			{
				name: "look up under its new name", method: http.MethodGet, path: named("Night shift", "excludedAttributes=members&"),
				status: http.StatusOK, asked: lookedUp("Night shift", false, defaultPageSize),
				answer: `{"id":"g-1","externalId":"` + entra + `","displayName":"Night shift",` + meta + `}`,
			},
			{
				name: "delete", method: http.MethodDelete, path: one,
				status: http.StatusNoContent, asked: groupAsk{call: "delete", id: "g-1"},
			},
			{
				name: "delete again", method: http.MethodDelete, path: one,
				status: http.StatusNotFound, asked: groupAsk{call: "delete", id: "g-1"},
			},
		},
		"okta": {
			{
				name: "read all there are", method: http.MethodGet, path: "?startIndex=1&count=100", status: http.StatusOK,
				asked: groupAsk{call: "list", filter: GroupFilter{StartIndex: 1, Count: 100, Members: true}},
			},
			{
				name: "look up, and it is not there", method: http.MethodGet, path: named("Warehouse", "startIndex=1&count=100&"),
				status: http.StatusOK, asked: lookedUp("Warehouse", true, 100),
			},
			{
				name: "add with somebody in it", method: http.MethodPost, body: "okta/group_add.json", status: http.StatusCreated,
				asked: groupAsk{call: "create", group: Group{DisplayName: "Warehouse", Members: []string{"u-1"}}}, left: []string{"u-1"},
				answer: `{"id":"g-1","displayName":"Warehouse","members":[` + member("u-1") + `],` + meta + `}`,
			},
			{
				name: "read", method: http.MethodGet, path: one, status: http.StatusOK,
				asked: groupAsk{call: "get", id: "g-1", members: true}, left: []string{"u-1"},
				answer: `{"id":"g-1","displayName":"Warehouse","members":[` + member("u-1") + `],` + meta + `}`,
			},
			{
				name: "one comes in", method: http.MethodPatch, path: one, body: "okta/group_in.json",
				status: http.StatusNoContent, asked: patched(GroupPatch{Add: []string{"u-2"}}), left: []string{"u-1", "u-2"},
			},
			{
				name: "one goes out", method: http.MethodPatch, path: one, body: "okta/group_out.json",
				status: http.StatusNoContent, asked: patched(GroupPatch{Remove: []string{"u-1"}}), left: []string{"u-2"},
			},
			{
				name: "rename", method: http.MethodPatch, path: one, body: "okta/group_rename.json",
				status: http.StatusNoContent, asked: patched(GroupPatch{DisplayName: new("Night shift")}), left: []string{"u-2"},
			},
			{
				name: "everybody anew", method: http.MethodPatch, path: one, body: "okta/group_members.json",
				status: http.StatusNoContent, asked: patched(GroupPatch{Replace: true, Add: []string{"u-1", "u-2"}}), left: []string{"u-1", "u-2"},
			},
			{
				name: "whole", method: http.MethodPut, path: one, body: "okta/group_put.json", status: http.StatusOK,
				asked: groupAsk{call: "replace", id: "g-1", group: Group{DisplayName: "Day shift", Members: []string{"u-2"}}}, left: []string{"u-2"},
				answer: `{"id":"g-1","displayName":"Day shift","members":[` + member("u-2") + `],` + meta + `}`,
			},
			{
				name: "read all there are again", method: http.MethodGet, path: "?startIndex=1&count=100", status: http.StatusOK,
				asked: groupAsk{call: "list", filter: GroupFilter{StartIndex: 1, Count: 100, Members: true}}, left: []string{"u-2"},
				answer: `{"id":"g-1","displayName":"Day shift","members":[` + member("u-2") + `],` + meta + `}`,
			},
			{
				name: "delete", method: http.MethodDelete, path: one,
				status: http.StatusNoContent, asked: groupAsk{call: "delete", id: "g-1"},
			},
		},
	} {
		t.Run(directory, func(t *testing.T) {
			t.Parallel()
			st := newGroupsAsked()
			h := NewProvider(newMemStore()).WithGroups(st).Handler(DefaultBasePath)
			for _, step := range steps {
				st.asked = nil
				rec := do(t, h, step.method, DefaultBasePath+"/Groups"+step.path, sentBody(t, step.body))

				require.Equal(t, step.status, rec.Code, "%s: %s", step.name, rec.Body.String())
				require.Equal(t, []groupAsk{step.asked}, st.asked, step.name)
				assert.ElementsMatch(t, step.left, st.rows["g-1"].Members, step.name)

				if step.status == http.StatusNoContent {
					require.Empty(t, rec.Body.String(), step.name)
					continue
				}
				var body map[string]any
				mustJSON(t, rec, &body)
				var found []any
				switch {
				case step.status >= http.StatusBadRequest:
				case step.asked.call == "list":
					found = body["Resources"].([]any)
					require.InDelta(t, len(found), body["totalResults"], 0, step.name)
				default:
					found = []any{body}
				}
				if step.answer == "" {
					require.Empty(t, found, step.name)
					continue
				}
				require.Len(t, found, 1, step.name)
				group := found[0].(map[string]any)
				require.Equal(t, []any{SchemaGroup}, group["schemas"], step.name)
				delete(group, "schemas")
				assert.JSONEq(t, step.answer, mustEncode(t, group), step.name)
			}
		})
	}
}
