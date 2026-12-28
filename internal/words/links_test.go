package words

import (
	"maps"
	"net/url"
	"slices"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestLinksOfAMessage(t *testing.T) {
	t.Parallel()
	look := identity.ProjectLook{LinkBase: "https://app.example.com"}
	const back = "https://app.example.com/after?tab=1"

	for name, c := range map[string]struct {
		kind           string
		look           identity.ProjectLook
		fields, secret map[string]string
		want           map[string]string
	}{
		"an invitation has both, and only the first says where to go after": {
			kind: "invitation", look: look,
			fields: map[string]string{"redirect": back},
			secret: map[string]string{"link": "one", "report_link": "two"},
			want: map[string]string{
				"link":        "https://app.example.com/tenant-invitation?token=one&redirect=" + url.QueryEscape(back),
				"report_link": "https://app.example.com/report-invitation?token=two",
			},
		},
		"a code with a link beside it": {
			kind: "sign_in_code", look: look,
			secret: map[string]string{"code": "123456", "link": "one"},
			want:   map[string]string{"link": "https://app.example.com/sign-in?token=one"},
		},
		"a code with no link": {
			kind: "sign_in_code", look: look,
			secret: map[string]string{"code": "123456"},
			want:   map[string]string{},
		},
		"a code whose link has no address to open on": {
			kind:   "sign_in_code",
			secret: map[string]string{"code": "123456", "link": "one"},
			want:   map[string]string{},
		},
		"the page of an older app": {
			kind: "add_address_code", look: look,
			fields: map[string]string{"page": "auth/confirm-email-change"},
			secret: map[string]string{"code": "123456", "link": "one"},
			want:   map[string]string{"link": "https://app.example.com/auth/confirm-email-change?token=one"},
		},
		"a page that asks who is there": {
			kind: "program_connected", look: look,
			want: map[string]string{"link": "https://app.example.com/programs"},
		},
		"the same, whatever is handed over": {
			kind: "program_connected", look: look,
			fields: map[string]string{"page": "sign-in", "redirect": back},
			secret: map[string]string{"link": "one"},
			want:   map[string]string{"link": "https://app.example.com/programs"},
		},
		"the same, with no address to open on": {
			kind: "program_connected",
			want: map[string]string{},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := linksOf(c.kind, c.look, c.fields, c.secret)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	t.Run("an invitation with no address to open on is refused", func(t *testing.T) {
		t.Parallel()
		_, err := linksOf("invitation", identity.ProjectLook{}, nil, map[string]string{"link": "one", "report_link": "two"})
		drawRefused(t, err, connect.CodeFailedPrecondition, refusal.LinkBaseMissing)
	})

	t.Run("a link that leads to no page", func(t *testing.T) {
		t.Parallel()
		_, err := linksOf("place_ended", look, nil, map[string]string{"link": "one"})
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "one")
	})
}

func TestEveryLinkedKindHasAPage(t *testing.T) {
	t.Parallel()
	var linked []string
	for kind := range identity.Kinds {
		if slices.ContainsFunc(ValuesOf(kind), func(v Value) bool { return v.Name == "link" }) {
			linked = append(linked, kind)
		}
	}
	assert.ElementsMatch(t, linked, slices.Collect(maps.Keys(pages)))
	assert.NotContains(t, slices.Collect(maps.Values(pages)), reportPage)
	for _, kind := range signedIn {
		assert.Contains(t, linked, kind)
		assert.NotContains(t, identity.Kinds[kind].Required, "link", "%s: no token goes with it", kind)
	}
}

func TestLinkTo(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		base, page, token, redirect string
		want                        string
	}{
		"a base": {
			base: "https://example.com", page: "sign-in", token: "abc", want: "https://example.com/sign-in?token=abc",
		},
		"a base with a slash at its end": {
			base: "https://example.com/", page: "sign-in", token: "abc", want: "https://example.com/sign-in?token=abc",
		},
		"a base with a path": {
			base: "https://example.com/app/en/", page: "sign-in", token: "abc", want: "https://example.com/app/en/sign-in?token=abc",
		},
		"a token with signs of its own": {
			base: "https://example.com", page: "sign-in", token: "a+b/c=&d", want: "https://example.com/sign-in?token=a%2Bb%2Fc%3D%26d",
		},
		"a redirect with a query of its own": {
			base: "https://example.com", page: "sign-in", token: "abc", redirect: "https://example.com/x?a=1&b=2#c",
			want: "https://example.com/sign-in?token=abc&redirect=https%3A%2F%2Fexample.com%2Fx%3Fa%3D1%26b%3D2%23c",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := linkTo(c.base, c.page, c.token, c.redirect)
			assert.Equal(t, c.want, got)

			// The page reads back what was written.
			u, err := url.Parse(got)
			require.NoError(t, err)
			assert.Equal(t, c.token, u.Query().Get("token"))
			assert.Equal(t, c.redirect, u.Query().Get("redirect"))
		})
	}
}

func TestShownLink(t *testing.T) {
	t.Parallel()
	for link, want := range map[string]string{
		"https://example.com/sign-in?token=abc&redirect=https%3A%2F%2Fexample.com": "example.com/sign-in",
		"https://example.com/app/sign-in?token=abc":                                "example.com/app/sign-in",
		"https://example.com:8443/sign-in#token=abc":                               "example.com:8443/sign-in",
		"https://example.com/sign-in":                                              "example.com/sign-in",
	} {
		assert.Equal(t, want, shownLink(link), link)
	}
}
