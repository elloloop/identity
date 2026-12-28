package scim

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ask is one call a store got, with what came along.
type ask struct {
	call   string
	id     string
	user   User
	patch  UserPatch
	filter ListFilter
}

// askedStore keeps people in memory and writes down every call it gets.
type askedStore struct {
	*memStore
	asked []ask
}

func (s *askedStore) CreateUser(ctx context.Context, u User) (User, error) {
	s.asked = append(s.asked, ask{call: "create", user: u})
	return s.memStore.CreateUser(ctx, u)
}

func (s *askedStore) GetUser(ctx context.Context, id string) (User, error) {
	s.asked = append(s.asked, ask{call: "get", id: id})
	return s.memStore.GetUser(ctx, id)
}

func (s *askedStore) ReplaceUser(ctx context.Context, id string, u User) (User, error) {
	s.asked = append(s.asked, ask{call: "replace", id: id, user: u})
	return s.memStore.ReplaceUser(ctx, id, u)
}

func (s *askedStore) PatchUser(ctx context.Context, id string, patch UserPatch) (User, error) {
	s.asked = append(s.asked, ask{call: "patch", id: id, patch: patch})
	return s.memStore.PatchUser(ctx, id, patch)
}

func (s *askedStore) DeleteUser(ctx context.Context, id string) error {
	s.asked = append(s.asked, ask{call: "delete", id: id})
	return s.memStore.DeleteUser(ctx, id)
}

func (s *askedStore) ListUsers(ctx context.Context, f ListFilter) ([]User, int, error) {
	s.asked = append(s.asked, ask{call: "list", filter: f})
	return s.memStore.ListUsers(ctx, f)
}

// directoryStep is one request of a directory, and what comes of it. The steps
// of one directory follow each other on the same store, where the person they
// send has the id u-1.
type directoryStep struct {
	name   string
	method string
	// path is below /Users, with its query.
	path string
	// body is a file below testdata.
	body   string
	status int
	asked  ask
	// person is who the answer holds, alone or in a list. Without one the
	// answer holds nobody.
	person *User
}

func TestWhatTheLargeDirectoriesSend(t *testing.T) {
	t.Parallel()
	const (
		one    = "/u-1"
		before = "alice@acme.example"
		after  = "alice.jones@acme.example"
	)
	filter := func(filter, page string) string { return "?filter=" + url.QueryEscape(filter) + page }
	smith := User{UserName: before, Email: before, EmailSaid: true, GivenName: "Alice", FamilyName: "Smith", Active: true, ActiveSaid: true}
	jones := smith
	jones.FamilyName = "Jones"
	moved := jones
	moved.UserName, moved.Email = after, after
	out := moved
	out.Active = false
	// of is the person as a directory knows them by its own id.
	of := func(u User, externalID string) User {
		u.ExternalID = externalID
		return u
	}

	const entra = "5c1f6f0e-8a83-4b0e-9f7e-2f0c8c1d7a11"
	const okta = "00u1a2b3c4d5e6f7g8h9"
	const google = "108204268033311374519"

	for directory, steps := range map[string][]directoryStep{
		"entra": {
			{
				name: "test of the connection", method: http.MethodGet,
				path:   filter(`userName eq "0b5c8a4e-6a55-4f0f-9d6e-1f1f9f3f2a77"`, ""),
				status: http.StatusOK,
				asked: ask{call: "list", filter: ListFilter{
					UserName: "0b5c8a4e-6a55-4f0f-9d6e-1f1f9f3f2a77", Filtered: true, StartIndex: 1, Count: defaultPageSize,
				}},
			},
			{
				name: "look up, and nobody is there", method: http.MethodGet,
				path:   filter(`emails[type eq "work"].value eq "`+before+`"`, ""),
				status: http.StatusOK,
				asked:  ask{call: "list", filter: ListFilter{Email: before, Filtered: true, StartIndex: 1, Count: defaultPageSize}},
			},
			{
				name: "add", method: http.MethodPost, body: "entra/add.json",
				status: http.StatusCreated, asked: ask{call: "create", user: of(smith, entra)}, person: new(of(smith, entra)),
			},
			{
				name: "look up", method: http.MethodGet, path: filter(`userName eq "`+before+`"`, ""),
				status: http.StatusOK,
				asked:  ask{call: "list", filter: ListFilter{UserName: before, Filtered: true, StartIndex: 1, Count: defaultPageSize}},
				person: new(of(smith, entra)),
			},
			{
				name: "rename", method: http.MethodPatch, path: one, body: "entra/rename.json",
				status: http.StatusOK,
				asked:  ask{call: "patch", id: "u-1", patch: UserPatch{GivenName: new("Alice"), FamilyName: new("Jones")}},
				person: new(of(jones, entra)),
			},
			{
				name: "change of address", method: http.MethodPatch, path: one, body: "entra/address.json",
				status: http.StatusOK,
				asked:  ask{call: "patch", id: "u-1", patch: UserPatch{UserName: new(after), Email: new(after)}},
				person: new(of(moved, entra)),
			},
			{
				name: "a manager and a department", method: http.MethodPatch, path: one, body: "entra/manager.json",
				status: http.StatusOK, asked: ask{call: "patch", id: "u-1"}, person: new(of(moved, entra)),
			},
			{
				name: "off", method: http.MethodPatch, path: one, body: "entra/off.json",
				status: http.StatusOK,
				asked:  ask{call: "patch", id: "u-1", patch: UserPatch{Active: new(false)}},
				person: new(of(out, entra)),
			},
			{
				name: "on", method: http.MethodPatch, path: one, body: "entra/on.json",
				status: http.StatusOK,
				asked:  ask{call: "patch", id: "u-1", patch: UserPatch{Active: new(true)}},
				person: new(of(moved, entra)),
			},
			{
				name: "delete", method: http.MethodDelete, path: one,
				status: http.StatusNoContent, asked: ask{call: "delete", id: "u-1"},
			},
			{
				name: "delete again", method: http.MethodDelete, path: one,
				status: http.StatusNotFound, asked: ask{call: "delete", id: "u-1"},
			},
		},
		"okta": {
			{
				name: "test of the connection", method: http.MethodGet, path: "?startIndex=1&count=2",
				status: http.StatusOK, asked: ask{call: "list", filter: ListFilter{StartIndex: 1, Count: 2}},
			},
			{
				name: "look up, and nobody is there", method: http.MethodGet,
				path:   filter(`userName eq "`+before+`"`, "&startIndex=1&count=100"),
				status: http.StatusOK,
				asked:  ask{call: "list", filter: ListFilter{UserName: before, Filtered: true, StartIndex: 1, Count: 100}},
			},
			{
				name: "add", method: http.MethodPost, body: "okta/add.json",
				status: http.StatusCreated, asked: ask{call: "create", user: of(smith, okta)}, person: new(of(smith, okta)),
			},
			{
				name: "add again", method: http.MethodPost, body: "okta/add.json",
				status: http.StatusConflict, asked: ask{call: "create", user: of(smith, okta)},
			},
			{
				name: "read", method: http.MethodGet, path: one,
				status: http.StatusOK, asked: ask{call: "get", id: "u-1"}, person: new(of(smith, okta)),
			},
			{
				name: "rename", method: http.MethodPut, path: one, body: "okta/rename.json",
				status: http.StatusOK, asked: ask{call: "replace", id: "u-1", user: of(jones, okta)}, person: new(of(jones, okta)),
			},
			{
				name: "change of address", method: http.MethodPut, path: one, body: "okta/address.json",
				status: http.StatusOK, asked: ask{call: "replace", id: "u-1", user: of(moved, okta)}, person: new(of(moved, okta)),
			},
			{
				name: "a manager and a department", method: http.MethodPut, path: one, body: "okta/manager.json",
				status: http.StatusOK, asked: ask{call: "replace", id: "u-1", user: of(moved, okta)}, person: new(of(moved, okta)),
			},
			{
				name: "off", method: http.MethodPatch, path: one, body: "okta/off.json",
				status: http.StatusOK,
				asked:  ask{call: "patch", id: "u-1", patch: UserPatch{Active: new(false)}},
				person: new(of(out, okta)),
			},
			{
				name: "on", method: http.MethodPatch, path: one, body: "okta/on.json",
				status: http.StatusOK,
				asked:  ask{call: "patch", id: "u-1", patch: UserPatch{Active: new(true)}},
				person: new(of(moved, okta)),
			},
			{
				name: "off by a whole person", method: http.MethodPut, path: one, body: "okta/off_put.json",
				status: http.StatusOK, asked: ask{call: "replace", id: "u-1", user: of(out, okta)}, person: new(of(out, okta)),
			},
		},
		"google": {
			{
				name: "test of the connection", method: http.MethodGet, path: "?count=1",
				status: http.StatusOK, asked: ask{call: "list", filter: ListFilter{StartIndex: 1, Count: 1}},
			},
			{
				name: "look up, and nobody is there", method: http.MethodGet,
				path:   filter(`userName eq "`+before+`"`, ""),
				status: http.StatusOK,
				asked:  ask{call: "list", filter: ListFilter{UserName: before, Filtered: true, StartIndex: 1, Count: defaultPageSize}},
			},
			{
				name: "add", method: http.MethodPost, body: "google/add.json",
				status: http.StatusCreated, asked: ask{call: "create", user: of(smith, google)}, person: new(of(smith, google)),
			},
			{
				name: "rename", method: http.MethodPatch, path: one, body: "google/rename.json",
				status: http.StatusOK,
				asked:  ask{call: "patch", id: "u-1", patch: UserPatch{GivenName: new("Alice"), FamilyName: new("Jones")}},
				person: new(of(jones, google)),
			},
			{
				name: "change of address", method: http.MethodPut, path: one, body: "google/address.json",
				status: http.StatusOK, asked: ask{call: "replace", id: "u-1", user: of(moved, google)}, person: new(of(moved, google)),
			},
			{
				name: "a manager and a department", method: http.MethodPatch, path: one, body: "google/manager.json",
				status: http.StatusOK, asked: ask{call: "patch", id: "u-1"}, person: new(of(moved, google)),
			},
			{
				name: "off", method: http.MethodPatch, path: one, body: "google/off.json",
				status: http.StatusOK,
				asked:  ask{call: "patch", id: "u-1", patch: UserPatch{Active: new(false)}},
				person: new(of(out, google)),
			},
			{
				name: "on", method: http.MethodPut, path: one, body: "google/on.json",
				status: http.StatusOK, asked: ask{call: "replace", id: "u-1", user: of(moved, google)}, person: new(of(moved, google)),
			},
			{
				name: "delete", method: http.MethodDelete, path: one,
				status: http.StatusNoContent, asked: ask{call: "delete", id: "u-1"},
			},
		},
	} {
		t.Run(directory, func(t *testing.T) {
			t.Parallel()
			st := &askedStore{memStore: newMemStore()}
			h := NewProvider(st).Handler(DefaultBasePath)
			for _, step := range steps {
				st.asked = nil
				rec := do(t, h, step.method, DefaultBasePath+"/Users"+step.path, sentBody(t, step.body))

				require.Equal(t, step.status, rec.Code, "%s: %s", step.name, rec.Body.String())
				require.Equal(t, []ask{step.asked}, st.asked, step.name)
				var found []Resource
				switch {
				case step.status >= http.StatusBadRequest || step.status == http.StatusNoContent:
				case step.asked.call == "list":
					var list ListResponse
					mustJSON(t, rec, &list)
					require.Len(t, list.Resources, list.TotalResults, step.name)
					found = list.Resources
				default:
					var r Resource
					mustJSON(t, rec, &r)
					found = []Resource{r}
				}
				if step.person == nil {
					require.Empty(t, found, step.name)
					continue
				}
				require.Len(t, found, 1, step.name)
				assert.Equal(t, "u-1", found[0].ID, step.name)
				assert.Equal(t, *step.person, fromResource(found[0]), step.name)
			}
		})
	}
}

// Every way a directory shuts somebody out reaches the store as a request to
// do so, whatever else it sends along: one that is refused or read as nothing
// leaves a leaver in.
func TestEveryDirectorySwitchesALeaverOff(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ method, body string }{
		{http.MethodPatch, "entra/off.json"},
		{http.MethodPatch, "okta/off.json"},
		{http.MethodPut, "okta/off_put.json"},
		{http.MethodPatch, "google/off.json"},
	} {
		t.Run(tc.body, func(t *testing.T) {
			t.Parallel()
			st := newMemStore()
			alice, err := st.CreateUser(t.Context(), User{
				UserName: "alice@acme.example", Email: "alice@acme.example", Active: true,
			})
			require.NoError(t, err)

			rec := do(t, NewProvider(st).Handler(DefaultBasePath), tc.method, DefaultBasePath+"/Users/"+alice.ID, sentBody(t, tc.body))

			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			left, err := st.GetUser(t.Context(), alice.ID)
			require.NoError(t, err)
			assert.False(t, left.Active)
		})
	}
}

// sentBody is a request body kept in a file below testdata, or none.
func sentBody(t *testing.T, name string) string {
	t.Helper()
	if name == "" {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join("testdata", filepath.FromSlash(name)))
	require.NoError(t, err)
	return string(raw)
}
