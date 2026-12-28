package directory

import (
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWhose(t *testing.T) {
	t.Parallel()
	forms := []struct {
		name string
		want asked
	}{
		{name: "the project's own", want: asked{base: "/scim/v2"}},
		{name: "a company's", want: asked{tenantID: "acme-1", base: "/scim/v2/tenants/acme-1"}},
		{name: "a project's that is named", want: asked{projectID: "p_1.a", base: "/scim/v2/projects/p_1.a"}},
		{
			name: "a company's of a project that is named",
			want: asked{projectID: "p_1.a", tenantID: "acme-1", base: "/scim/v2/projects/p_1.a/tenants/acme-1"},
		},
	}
	for _, f := range forms {
		for _, after := range []string{"/", "/Users", "/Users/", "/Users/0a1b", "/Schemas"} {
			t.Run(f.name+" with "+after, func(t *testing.T) {
				t.Parallel()
				got, ok := whose(f.want.base + after)
				require.True(t, ok)
				assert.Equal(t, f.want, got)
			})
		}
	}

	none := map[string]string{
		"nothing":                                "",
		"the root of the server":                 "/",
		"another path":                           "/identity.v1.Identity/GetLook",
		"another version":                        "/scim/v3/Users",
		"the first letters of the path":          "/scim/v2",
		"a path that only begins alike":          "/scim/v2x/tenants/acme/Users",
		"the path further inside":                "/a/scim/v2/tenants/acme/Users",
		"tenants with nothing after it":          "/scim/v2/tenants",
		"tenants with a slash after it":          "/scim/v2/tenants/",
		"a company and nothing after it":         "/scim/v2/tenants/acme",
		"an empty company":                       "/scim/v2/tenants//Users",
		"projects with nothing after it":         "/scim/v2/projects",
		"projects with a slash after it":         "/scim/v2/projects/",
		"a project and nothing after it":         "/scim/v2/projects/p1",
		"an empty project":                       "/scim/v2/projects//Users",
		"an empty project before a company":      "/scim/v2/projects//tenants/acme/Users",
		"tenants with nothing, inside a project": "/scim/v2/projects/p1/tenants",
		"an empty company inside a project":      "/scim/v2/projects/p1/tenants//Users",
		"a brace in a company":                   "/scim/v2/tenants/{acme}/Users",
		"a brace in a project":                   "/scim/v2/projects/{p1}/Users",
		"a space in a company":                   "/scim/v2/tenants/ac me/Users",
		"a percent sign in a company":            "/scim/v2/tenants/ac%me/Users",
		"a line end in a company":                "/scim/v2/tenants/ac\nme/Users",
		"a letter from elsewhere in a company":   "/scim/v2/tenants/ácme/Users",
		"a byte that is no letter in a company":  "/scim/v2/tenants/ac\xffme/Users",
		"a byte that is no letter in a person":   "/scim/v2/tenants/acme/Users/ac\xff",
		"a zero in a person":                     "/scim/v2/tenants/acme/Users/ac\x00",
		"a zero in a person of the project":      "/scim/v2/Users/\x00",
	}
	for name, path := range none {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, ok := whose(path)
			assert.False(t, ok)
			assert.Equal(t, asked{}, got)
		})
	}
}

// A server decodes a path before it is read, once. So a slash that was encoded ends an id like any other slash, and
// one that was encoded twice leaves a percent sign, which no id has.
func TestWhoseWithAnEncodedSlash(t *testing.T) {
	t.Parallel()
	once, err := url.Parse("https://id.example.com/scim/v2/tenants/acme%2Fbeta/Users")
	require.NoError(t, err)
	got, ok := whose(once.Path)
	require.True(t, ok)
	assert.Equal(t, asked{tenantID: "acme", base: "/scim/v2/tenants/acme"}, got)

	twice, err := url.Parse("https://id.example.com/scim/v2/tenants/acme%252Fbeta/Users")
	require.NoError(t, err)
	_, ok = whose(twice.Path)
	assert.False(t, ok)
}

func FuzzWhose(f *testing.F) {
	for _, path := range []string{
		"/scim/v2/Users", "/scim/v2/tenants/acme/Users/1", "/scim/v2/projects/p1/Users", "/scim/v2/tenants/{a}/Users",
		"/scim/v2/projects/p1/tenants/acme/Users", "/scim/v2/projects/p1/tenants//Users", "/scim/v2/tenants/a%2Fb/Users", "",
	} {
		f.Add(path)
	}
	f.Fuzz(func(t *testing.T, path string) {
		got, ok := whose(path)
		if !ok {
			assert.Equal(t, asked{}, got)
			return
		}
		for _, id := range []string{got.projectID, got.tenantID} {
			for _, r := range id {
				assert.True(t, strings.ContainsRune(idLetters, r), "%q is in the id %q", r, id)
			}
		}
		assert.True(t, strings.HasPrefix(path, got.base+"/"), "%q is not at the start of %q", got.base, path)
	})
}

func TestIDAfter(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, left, id, rest string
		ok                   bool
	}{
		{name: "an id and more", left: "tenants/acme/Users", id: "acme", rest: "Users", ok: true},
		{name: "an id and a slash", left: "tenants/acme/", id: "acme", ok: true},
		{name: "the word is not there", left: "Users/1", rest: "Users/1", ok: true},
		{name: "nothing is left", ok: true},
		{name: "a longer word", left: "tenantsold/acme/Users", rest: "tenantsold/acme/Users", ok: true},
		{name: "the word alone", left: "tenants", rest: "tenants"},
		{name: "no id", left: "tenants//Users", rest: "Users"},
		{name: "nothing after the id", left: "tenants/acme", id: "acme"},
		{name: "an id with a space", left: "tenants/a b/Users", id: "a b", rest: "Users"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			id, rest, ok := idAfter(tenantsPart, c.left)
			assert.Equal(t, c.id, id)
			assert.Equal(t, c.rest, rest)
			assert.Equal(t, c.ok, ok)
		})
	}
}

func TestServedProject(t *testing.T) {
	t.Parallel()
	const main = "main"
	cases := []struct{ name, named, came, want string }{
		{name: "nothing is named", came: "p1", want: "p1"},
		{name: "nothing is named at the server's own address", came: main, want: main},
		{name: "itself is named", named: "p1", came: "p1", want: "p1"},
		{name: "another is named at the server's own address", named: "p2", came: main, want: "p2"},
		{name: "another is named at a project's address", named: "p2", came: "p1"},
		{name: "the server's own is named at a project's address", named: main, came: "p1"},
		{name: "no project came", named: "p1"},
		{name: "no project came and none is named"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, servedProject(c.named, c.came, main))
		})
	}

	t.Run("no project came to a server without one of its own", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, servedProject("p1", "", ""))
	})
}

func TestCompanyURL(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, origin, want string
		own                bool
	}{
		{name: "an address of its own", origin: "https://id.acme.example", own: true, want: "https://id.acme.example/scim/v2/tenants/acme"},
		{name: "the server's address", origin: "https://id.example.com", want: "https://id.example.com/scim/v2/projects/p1/tenants/acme"},
		{name: "a slash at the end of its own", origin: "https://id.acme.example/", own: true, want: "https://id.acme.example/scim/v2/tenants/acme"},
		{name: "a slash at the end of the server's", origin: "https://id.example.com/", want: "https://id.example.com/scim/v2/projects/p1/tenants/acme"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got := companyURL(c.origin, c.own, "p1", "acme")
			assert.Equal(t, c.want, got)

			u, err := url.Parse(got + "/Users")
			require.NoError(t, err)
			read, ok := whose(u.Path)
			require.True(t, ok)
			came := "main"
			if c.own {
				came = "p1"
			}
			assert.Equal(t, "acme", read.tenantID)
			assert.Equal(t, "p1", servedProject(read.projectID, came, "main"))
		})
	}
}
