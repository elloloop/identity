package scim

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseEqFilterForms(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, filter, attr, value string }{
		{"plain", `userName eq "alice@acme.example"`, "userName", "alice@acme.example"},
		{"a selector", `emails[type eq "work"].value eq "alice@acme.example"`, `emails[type eq "work"].value`, "alice@acme.example"},
		{"EQ", `userName EQ "alice@acme.example"`, "userName", "alice@acme.example"},
		{"two spaces", `userName  eq  "alice@acme.example"`, "userName", "alice@acme.example"},
		{"spaces around it", `  userName eq "alice@acme.example"  `, "userName", "alice@acme.example"},
		{"an escaped quote", `userName eq "al\"ice"`, "userName", `al"ice`},
		{"an escaped backslash", `userName eq "ACME\\alice"`, "userName", `ACME\alice`},
		{"a value with eq in it", `externalId eq "a eq \"b\" eq c"`, "externalId", `a eq "b" eq c`},
		{"a value with spaces", `externalId eq " a  b "`, "externalId", " a  b "},
		{"an empty value", `userName eq ""`, "userName", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			attr, value, err := parseEqFilter(tc.filter)
			require.NoError(t, err)
			assert.Equal(t, tc.attr, attr)
			assert.Equal(t, tc.value, value)
		})
	}

	for name, filter := range map[string]string{
		"a second term with and":            `userName eq "alice" and active eq "true"`,
		"a second term with or":             `userName eq "alice" or userName eq "bob"`,
		"a second term that ends in quotes": `userName eq "alice" and externalId eq "e-1"`,
		"a term in brackets":                `(userName eq "alice")`,
		"another operator":                  `userName sw "alice"`,
		"no quotes":                         `userName eq alice`,
		"a number":                          `externalId eq 7`,
		"null":                              `externalId eq null`,
		"one quote":                         `userName eq "`,
		"a backslash that escapes nothing":  `userName eq "ACME\alice"`,
		"no value":                          `userName eq`,
		"no value but a space":              `userName eq `,
		"no attribute":                      ` eq "alice"`,
		"a selector that is never closed":   `emails[type eq "work" eq "alice"`,
	} {
		t.Run(name+" is refused", func(t *testing.T) {
			t.Parallel()
			_, _, err := parseEqFilter(filter)
			require.Error(t, err)
		})
	}
}

func TestParseListFilterNames(t *testing.T) {
	t.Parallel()
	read := func(t *testing.T, filter string) (ListFilter, error) {
		t.Helper()
		return parseListFilterQuery(t, "?filter="+url.QueryEscape(filter))
	}
	page := func(f ListFilter) ListFilter {
		f.StartIndex, f.Count = 1, defaultPageSize
		return f
	}
	for _, tc := range []struct {
		name, filter string
		want         ListFilter
	}{
		{"userName", `userName eq "alice"`, ListFilter{UserName: "alice", Filtered: true}},
		{"userName in capitals", `USERNAME eq "alice"`, ListFilter{UserName: "alice", Filtered: true}},
		{"the core schema before it", SchemaUser + `:userName eq "alice"`, ListFilter{UserName: "alice", Filtered: true}},
		{"emails", `emails.value eq "alice@acme.example"`, ListFilter{Email: "alice@acme.example", Filtered: true}},
		{
			"emails with work", `emails[type eq "work"].value eq "alice@acme.example"`,
			ListFilter{Email: "alice@acme.example", Filtered: true},
		},
		{"externalId", `externalId eq "e-1"`, ListFilter{ExternalID: "e-1", Filtered: true}},
		{"an empty value is a filter", `userName eq ""`, ListFilter{Filtered: true}},
		{"no filter is none", "", ListFilter{}},
		{"spaces are none", "   ", ListFilter{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := read(t, tc.filter)
			require.NoError(t, err)
			assert.Equal(t, page(tc.want), got)
		})
	}

	for name, filter := range map[string]string{
		"an attribute that is not modelled":         `title eq "Clerk"`,
		"a home address":                            `emails[type eq "home"].value eq "alice@example.com"`,
		"an enterprise attribute with a core name":  enterpriseUser + `:userName eq "alice"`,
		"a second term after one that is supported": `userName eq "alice" and title eq "Clerk"`,
	} {
		t.Run(name+" is a 400", func(t *testing.T) {
			t.Parallel()
			h := NewProvider(newMemStore()).Handler(DefaultBasePath)
			rec := do(t, h, http.MethodGet, DefaultBasePath+"/Users?filter="+url.QueryEscape(filter), "")
			assert.Equal(t, http.StatusBadRequest, rec.Code)
			var body ErrorResponse
			mustJSON(t, rec, &body)
			assert.Equal(t, "invalidFilter", body.SCIMType)
		})
	}
}

func TestDecodeJSONTooLong(t *testing.T) {
	t.Parallel()
	const body = `{"userName":"alice@acme.example"}`
	send := func(t *testing.T, method, path, body string, limit int) *httptest.ResponseRecorder {
		t.Helper()
		st := newMemStore()
		_, err := st.CreateUser(t.Context(), User{UserName: "bob@acme.example", Email: "bob@acme.example"})
		require.NoError(t, err)
		h := NewProvider(st).Handler(DefaultBasePath)
		return do(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, int64(limit))
			h.ServeHTTP(w, r)
		}), method, path, body)
	}
	users := DefaultBasePath + "/Users"

	t.Run("exactly the limit", func(t *testing.T) {
		t.Parallel()
		rec := send(t, http.MethodPost, users, body, len(body))
		assert.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	})
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch} {
		path := users
		if method != http.MethodPost {
			path += "/u-1"
		}
		t.Run("one byte over it is a 413: "+method, func(t *testing.T) {
			t.Parallel()
			rec := send(t, method, path, body, len(body)-1)
			require.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
			assert.Equal(t, scimContentType, rec.Header().Get("Content-Type"))
			var answer ErrorResponse
			mustJSON(t, rec, &answer)
			assert.Equal(t, []string{SchemaError}, answer.Schemas)
			assert.Equal(t, "413", answer.Status)
		})
	}
	t.Run("what is over it may be spaces only", func(t *testing.T) {
		t.Parallel()
		rec := send(t, http.MethodPost, users, body+"  ", len(body))
		assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
	})
	for name, bad := range map[string]string{
		"malformed":                 `{"userName":`,
		"empty":                     ``,
		"something after the body":  body + `{}`,
		"a user name that is a map": `{"userName":{}}`,
	} {
		t.Run(name+" is a 400", func(t *testing.T) {
			t.Parallel()
			rec := send(t, http.MethodPost, users, bad, 1024)
			require.Equal(t, http.StatusBadRequest, rec.Code)
			var answer ErrorResponse
			mustJSON(t, rec, &answer)
			assert.Equal(t, "malformed JSON body", answer.Detail)
		})
	}
	t.Run("active that is a number is a 400 that says so", func(t *testing.T) {
		t.Parallel()
		rec := send(t, http.MethodPost, users, `{"userName":"alice@acme.example","active":1}`, 1024)
		require.Equal(t, http.StatusBadRequest, rec.Code)
		var answer ErrorResponse
		mustJSON(t, rec, &answer)
		assert.Equal(t, "invalidValue", answer.SCIMType)
		assert.Equal(t, errActiveValue.Error(), answer.Detail)
	})
}

func TestWriteStoreErrorTooMany(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name             string
		err              error
		status           int
		scimType, detail string
		retryAfter       string
	}{
		{
			"429 with the reason and the header", fmt.Errorf("%w: ten people at a time", ErrTooMany),
			http.StatusTooManyRequests, "", "scim: too many requests: ten people at a time", "60",
		},
		{"not found", ErrNotFound, http.StatusNotFound, "", "resource not found", ""},
		{
			"conflict", fmt.Errorf("%w: with somebody", ErrConflict),
			http.StatusConflict, "uniqueness", "a resource with this attribute already exists", "",
		},
		{"changed", ErrChanged, http.StatusConflict, "", ErrChanged.Error(), ""},
		{"invalid value", ErrInvalidValue, http.StatusBadRequest, "invalidValue", ErrInvalidValue.Error(), ""},
		{"forbidden", ErrForbidden, http.StatusForbidden, "", ErrForbidden.Error(), ""},
		{"a credential that ended", ErrUnauthenticated, http.StatusUnauthorized, "", ErrUnauthenticated.Error(), ""},
		{
			"an unknown error is a 500 without its text", errors.New("the database is at 10.0.0.1"),
			http.StatusInternalServerError, "", "internal error", "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rec := httptest.NewRecorder()
			writeStoreError(rec, tc.err)
			assert.Equal(t, tc.status, rec.Code)
			assert.Equal(t, tc.retryAfter, rec.Header().Get("Retry-After"))
			assert.Equal(t, scimContentType, rec.Header().Get("Content-Type"))
			var answer ErrorResponse
			mustJSON(t, rec, &answer)
			assert.Equal(t, ErrorResponse{
				Schemas:  []string{SchemaError},
				Detail:   tc.detail,
				Status:   itoa(tc.status),
				SCIMType: tc.scimType,
			}, answer)
		})
	}

	t.Run("a store that wants a pause is heard from every call", func(t *testing.T) {
		t.Parallel()
		h := NewProvider(pausingStore{}).Handler(DefaultBasePath)
		for _, c := range []struct{ method, path, body string }{
			{http.MethodPost, "/Users", `{"userName":"alice@acme.example"}`},
			{http.MethodGet, "/Users/u-1", ""},
			{http.MethodGet, "/Users", ""},
			{http.MethodPut, "/Users/u-1", `{"userName":"alice@acme.example"}`},
			{http.MethodPatch, "/Users/u-1", `{"Operations":[{"op":"replace","path":"active","value":false}]}`},
			{http.MethodDelete, "/Users/u-1", ""},
		} {
			rec := do(t, h, c.method, DefaultBasePath+c.path, c.body)
			assert.Equal(t, http.StatusTooManyRequests, rec.Code, "%s %s", c.method, c.path)
		}
	})
}

// pausingStore tells every caller to wait and send it again.
type pausingStore struct{}

func (pausingStore) CreateUser(context.Context, User) (User, error) { return User{}, ErrTooMany }
func (pausingStore) GetUser(context.Context, string) (User, error)  { return User{}, ErrTooMany }
func (pausingStore) ReplaceUser(context.Context, string, User) (User, error) {
	return User{}, ErrTooMany
}

func (pausingStore) PatchUser(context.Context, string, UserPatch) (User, error) {
	return User{}, ErrTooMany
}
func (pausingStore) DeleteUser(context.Context, string) error { return ErrTooMany }
func (pausingStore) ListUsers(context.Context, ListFilter) ([]User, int, error) {
	return nil, 0, ErrTooMany
}
