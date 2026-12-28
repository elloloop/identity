package words

import (
	"maps"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

func TestFillLeavesNoHole(t *testing.T) {
	t.Parallel()
	const link = "https://app.example.com/tenant-invitation?token=one"
	gap := line{Is: lineGap}
	text := func(text string) line { return line{Text: text} }

	for name, c := range map[string]struct {
		kind, body  string
		vals, links map[string]string
		want        []line
	}{
		"every value is there": {
			kind: "invitation", body: "Hello {name},\n\n{inviter_address} asks you to join {tenant}.\nWelcome.",
			vals: map[string]string{"name": "Alice", "inviter_address": "bob@acme.example", "tenant": "Acme"},
			want: []line{text("Hello Alice,"), gap, text("bob@acme.example asks you to join Acme."), text("Welcome.")},
		},
		"a greeting to nobody goes, with the gap behind it": {
			kind: "invitation", body: "Hello {name},\n\nJoin {tenant}.",
			vals: map[string]string{"tenant": "Acme"},
			want: []line{text("Join Acme.")},
		},
		"a paragraph in the middle goes, and one gap is left": {
			kind: "invitation", body: "Join {tenant}.\n\nTheir name: {inviter}\nYou would be {role}\n\nSee you.",
			vals: map[string]string{"tenant": "Acme"},
			want: []line{text("Join Acme."), gap, text("See you.")},
		},
		"the last paragraph goes, and no gap is left": {
			kind: "sign_in_code", body: "{code}\n\nAsked from {asked_from}\n\n",
			vals: map[string]string{"code": "123456"},
			want: []line{{Is: lineCode, Text: "123456"}},
		},
		"nothing stays": {
			kind: "sign_in_code", body: "Hello {name},",
		},
		"one of several lines of a paragraph goes": {
			kind: "invitation", body: "Join {tenant}.\nTheir name: {inviter}\nSee you.",
			vals: map[string]string{"tenant": "Acme"},
			want: []line{text("Join Acme."), text("See you.")},
		},
		"a brace in a value is text": {
			kind: "invitation", body: "Join {tenant}.",
			vals: map[string]string{"tenant": "{name} {", "name": "Alice"},
			want: []line{text("Join {name} {.")},
		},
		"a code by itself, and one in a sentence": {
			kind: "sign_in_code", body: "  {code}  \n\nYour code is {code}.",
			vals: map[string]string{"code": "123456"},
			want: []line{{Is: lineCode, Text: "123456"}, gap, text("Your code is 123456.")},
		},
		"the button, and the way to report is drawn elsewhere": {
			kind: "invitation", body: "Join {tenant}.\n\n{link}\n\n{report_link}",
			vals: map[string]string{"tenant": "Acme"}, links: map[string]string{"link": link, "report_link": "https://app.example.com/report"},
			want: []line{text("Join Acme."), gap, {Is: lineButton, Text: "Open it", Href: link}},
		},
		"a button with nowhere to go, in a message that is whole without it": {
			kind: "sign_in_code", body: "{code}\n\n{link}\n\nIt works once.",
			vals: map[string]string{"code": "123456"},
			want: []line{{Is: lineCode, Text: "123456"}, gap, text("It works once.")},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := fill(c.kind, c.body, "Open it", c.vals, c.links)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	for name, c := range map[string]struct{ kind, body, needs string }{
		"a value the kind requires":  {"invitation", "{inviter_address} asks you to join {tenant}.", "tenant"},
		"a code":                     {"sign_in_code", "{code}", "code"},
		"a link the kind requires":   {"invitation", "{link}", "link"},
		"words that are not written": {"invitation", "Join {tenant", "{tenant"},
	} {
		t.Run(name+" is missing", func(t *testing.T) {
			t.Parallel()
			_, err := fill(c.kind, c.body, "Open it", map[string]string{"inviter_address": "bob@acme.example"}, nil)
			require.ErrorContains(t, err, c.needs)
			assert.NotContains(t, err.Error(), "bob@", "an error holds no value")
		})
	}
}

func TestTheCodeIsNeverLeftOut(t *testing.T) {
	t.Parallel()
	_, err := fill("sign_in_code_text", "{code} is your code. It works for {expires_in}.", "", map[string]string{"code": "123456"}, nil)
	require.ErrorContains(t, err, "expires_in")
	assert.NotContains(t, err.Error(), "123456", "an error holds no code")
}

func TestSubject(t *testing.T) {
	t.Parallel()
	l := testLibrary(t, "de")
	const code = "123456"
	words := identity.Words{Kind: "sign_in_code", Language: English, Subject: "Come in to {product}"}
	news := identity.Words{Kind: "place_ended", Language: English, Subject: "You left {tenant}"}

	for name, c := range map[string]struct {
		words           identity.Words
		vals            map[string]string
		codeFirst, test bool
		want            string
	}{
		"a code in front": {
			words: words, vals: map[string]string{"product": "Acme", "code": code}, codeFirst: true, want: "123456 Come in to Acme",
		},
		"a project that wants no code there": {
			words: words, vals: map[string]string{"product": "Acme", "code": code}, want: "Come in to Acme",
		},
		"news has no code": {
			words: news, vals: map[string]string{"tenant": "Acme"}, codeFirst: true, want: "You left Acme",
		},
		"a test": {
			words: words, vals: map[string]string{"product": "Acme", "code": code}, codeFirst: true, test: true,
			want: "Test: 123456 Come in to Acme",
		},
		"a line break in a value starts no header": {
			words: news, vals: map[string]string{"tenant": "A\r\nBcc: bob@acme.example\u2028x"}, want: "You left A  Bcc: bob@acme.example x",
		},
		"a brace in a value is text": {
			words: news, vals: map[string]string{"tenant": "{code}"}, want: "You left {code}",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := l.subjectOf(c.words, c.vals, c.codeFirst, c.test)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	t.Run("a long one is cut, and never the code", func(t *testing.T) {
		t.Parallel()
		vals := map[string]string{"product": strings.Repeat("ä", 300), "code": code}
		for _, language := range []string{English, "de"} {
			w := words
			w.Language = language
			got, err := l.subjectOf(w, vals, true, true)
			require.NoError(t, err)
			assert.Equal(t, subjectShownMost, utf8.RuneCountInString(got), language)
			assert.Contains(t, got, code+" Come in to ä", language)
			assert.True(t, strings.HasSuffix(got, "ä…"), language)
		}
	})

	t.Run("a value that is missing", func(t *testing.T) {
		t.Parallel()
		_, err := l.subjectOf(news, map[string]string{"product": "Beta"}, false, false)
		require.ErrorContains(t, err, "tenant")
		assert.NotContains(t, err.Error(), "Beta")
	})
}

func TestPreviewOf(t *testing.T) {
	t.Parallel()
	const code = "123456"
	gap := line{Is: lineGap}
	long := strings.TrimSpace(strings.Repeat("word ", 30))

	for name, c := range map[string]struct {
		lines []line
		want  string
	}{
		"up to the code": {
			[]line{{Text: "Hello Alice,"}, gap, {Text: "Use this code:"}, gap, {Is: lineCode, Text: code}, gap, {Text: "It works once."}},
			"Hello Alice, Use this code:",
		},
		"up to a line with the code in it": {[]line{{Text: "Hello."}, {Text: "Your code is " + code + "."}}, "Hello."},
		"nothing before the code":          {[]line{{Is: lineCode, Text: code}, gap, {Text: "It works once."}}, ""},
		"up to the button":                 {[]line{{Text: "Join."}, {Is: lineButton, Text: "Open it"}, {Text: "Bye."}}, "Join."},
		"no more than a mailbox shows":     {[]line{{Text: long}, gap, {Text: "More."}}, long},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, previewOf(c.lines, code))
		})
	}
	assert.Equal(t, "You left Acme.", previewOf([]line{{Text: "You left Acme."}}, ""), "news has no code")
}

func TestNoticesOfCodes(t *testing.T) {
	t.Parallel()
	l := testLibrary(t)
	look := identity.ProjectLook{Name: "Beta"}
	of := func(t *testing.T, kind string, without ...string) (said []string, vals map[string]string) {
		t.Helper()
		fields, secret := exampleOf(kind, "Acme", valuesNow)
		for _, name := range without {
			delete(fields, name)
		}
		vals, err := l.valuesFor(kind, fields, secret, look, English)
		require.NoError(t, err)
		said, err = l.noticesOf(kind, English, vals)
		require.NoError(t, err)
		return said, vals
	}

	for kind := range identity.Kinds {
		var keys []string
		switch kind {
		case "sign_in_code", "add_address_code", "merge_code":
			keys = []string{"notice." + kind, "notice.asked", "notice.never_pass_on", "notice.not_you"}
		case "set_up_account", "reset_password": // The examples of both were asked for by an admin.
			keys = []string{"notice." + kind, "notice.never_pass_on", "notice.not_you"}
		case "sign_in_code_text", "add_phone_code_text", "merge_code_text":
			keys = []string{"text." + kind}
		}
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			said, vals := of(t, kind)
			want := make([]string, len(keys))
			for i, key := range keys {
				var err error
				want[i], err = l.phrase(English, key, vals)
				require.NoError(t, err)
			}
			assert.Equal(t, want, said)
		})
	}

	t.Run("what asked is not known", func(t *testing.T) {
		t.Parallel()
		all, _ := of(t, "sign_in_code")
		for _, name := range []string{"asked_from", "asked_at"} {
			said, _ := of(t, "sign_in_code", name)
			assert.Equal(t, append(all[:1:1], all[2:]...), said, "no line is left with a hole for "+name)
		}
	})

	t.Run("a password to choose anew", func(t *testing.T) {
		t.Parallel()
		said, vals := of(t, "reset_password", "asked")
		asked, err := l.phrase(English, "notice.asked", vals)
		require.NoError(t, err)
		assert.Contains(t, said, asked, "the person learns from where they asked")
	})

	t.Run("a phrase asks for a value that is not there", func(t *testing.T) {
		t.Parallel()
		_, err := l.noticesOf("add_address_code", English, map[string]string{"product": "Beta"})
		require.ErrorContains(t, err, "account")
	})
}

func TestCompanyBox(t *testing.T) {
	t.Parallel()
	l := testLibrary(t)
	company := identity.ShownTenant{
		Name: "Acme", Domain: "acme.example", LogoURL: "https://cdn.example.com/acme.png", Help: "The front desk", Live: true,
	}
	vals := map[string]string{"tenant": "“Acme”", "inviter": "Dana Jones", "inviter_address": "dana@beta.example"}
	// apart is a domain as it is drawn: nothing makes a link of it.
	const apart = "acme\u2060.\u2060example"

	noted := maps.Clone(vals)
	noted["note"] = "Welcome\nto the team"

	for name, c := range map[string]struct {
		kind string
		vals map[string]string
		t    *identity.ShownTenant
		want *box
	}{
		"an invitation": {
			"invitation", vals, &company,
			&box{
				Label: "box company “Acme”", Name: "“Acme”", LogoURL: company.LogoURL, Domain: "box verified " + apart,
				Help: "box help “Acme” The front desk",
			},
		},
		"with a note": {
			"invitation", noted, &company,
			&box{
				Label: "box company “Acme”", Name: "“Acme”", LogoURL: company.LogoURL, Domain: "box verified " + apart,
				NoteLabel: "box note Dana Jones", Note: []string{"Welcome", "to the team"}, Help: "box help “Acme” The front desk",
			},
		},
		"a note of somebody with no name": {
			"invitation",
			map[string]string{"tenant": "“Acme”", "inviter_address": "dana@beta.example", "note": "Hello"},
			nil,
			&box{Label: "box company “Acme”", Name: "“Acme”", NoteLabel: "box note dana@beta.example", Note: []string{"Hello"}},
		},
		"a company with no domain and no look": {
			"set_up_account", vals, &identity.ShownTenant{Name: "Acme"},
			&box{Label: "box company “Acme”", Name: "“Acme”", Domain: "box not verified"},
		},
		"a company that is gone": {
			"place_ended", vals, nil, &box{Label: "box company “Acme”", Name: "“Acme”"},
		},
		"news says nothing of who to ask": {
			"staff_acted", vals, &company,
			&box{Label: "box company “Acme”", Name: "“Acme”", LogoURL: company.LogoURL, Domain: "box verified " + apart},
		},
		"help that reads as an address": {
			"invitation", vals, &identity.ShownTenant{Name: "Acme", Help: "acme.example\n\u202eat noon"},
			&box{
				Label: "box company “Acme”", Name: "“Acme”", Domain: "box not verified",
				Help: "box help “Acme” " + apart + " at noon",
			},
		},
		"a code does not advertise a company":   {"sign_in_code", vals, &company, nil},
		"news of a way in has no company's box": {"domain_claimed", vals, &company, nil},
		"a message about no company":            {"invitation", map[string]string{"inviter": "Dana Jones"}, nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := l.boxOf(c.kind, English, c.vals, c.t)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
}

func TestFoot(t *testing.T) {
	t.Parallel()
	l := testLibrary(t)
	const page = "https://example.com/help"
	name := anchor{Text: "Beta"}

	for title, c := range map[string]struct {
		look identity.ProjectLook
		want []anchor
	}{
		"nothing set but the name": {identity.ProjectLook{Name: "Beta"}, []anchor{name}},
		"a mailbox to ask, and both pages": {
			identity.ProjectLook{
				Name: "Beta", Support: "help+100%@example.com", TermsURL: "https://example.com/terms", PrivacyURL: "https://example.com/privacy",
			},
			[]anchor{
				name,
				{Text: "foot help help+100%@example.com", Href: "mailto:help+100%25@example.com", Shown: "help+100%@example.com"},
				{Text: "foot terms", Href: "https://example.com/terms", Shown: "https://example.com/terms"},
				{Text: "foot privacy", Href: "https://example.com/privacy", Shown: "https://example.com/privacy"},
			},
		},
		"a page to ask": {
			identity.ProjectLook{Name: "Beta", Support: page}, []anchor{name, {Text: "foot help " + page, Href: page, Shown: page}},
		},
	} {
		t.Run(title, func(t *testing.T) {
			t.Parallel()
			got, err := l.footOf(English, c.look)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
}
