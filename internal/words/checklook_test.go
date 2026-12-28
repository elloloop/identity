package words

import (
	"strconv"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// lookOf is a look with everything set and nothing wrong, with one change.
func lookOf(change func(*identity.ProjectLook)) identity.ProjectLook {
	l := identity.ProjectLook{
		Source: "project", Name: "Example", LogoURL: "https://cdn.example.com/mark.png", LogoHosts: []string{"cdn.example.com"},
		Color: "#1a73e8", Support: "help@example.com", TermsURL: "https://example.com/terms",
		PrivacyURL: "https://example.com/privacy?in=en#top", SenderAddress: "hello@mail.example.com", SenderName: "Example",
		ReplyTo: "help@example.com", TextName: "Example 1", TextDomain: "app.example.com", LinkBase: "https://app.example.com/in",
		AuthenticatorName: "Example", DefaultLanguage: "pt-BR", Stopped: []string{"place_ended", "member_left"},
	}
	change(&l)
	return l
}

// lookCase is a change of a good look. reason is empty where it stays good, and otherwise what it is refused for, in a
// sentence that names the setting.
type lookCase struct {
	name    string
	change  func(*identity.ProjectLook)
	reason  refusal.Reason
	setting string
}

func lookCases(t *testing.T, check func(identity.ProjectLook) error, cases []lookCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			err := check(lookOf(c.change))
			if c.reason == "" {
				require.NoError(t, err)
				return
			}
			lookRefused(t, err, connect.CodeInvalidArgument, c.reason, c.setting)
		})
	}
}

// lookRefused holds an error to be a refusal whose sentence holds some words.
func lookRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason, says string) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code, refused.Code)
	assert.Equal(t, reason, refused.Reason)
	assert.Contains(t, refused.Say, says)
}

func TestCheckLook(t *testing.T) {
	t.Parallel()
	require.NoError(t, CheckLook(identity.ProjectLook{}), "an empty look")
	require.NoError(t, CheckLook(lookOf(func(*identity.ProjectLook) {})), "a whole good one")

	hosts := func(hosts ...string) func(*identity.ProjectLook) {
		return func(l *identity.ProjectLook) { l.LogoHosts, l.LogoURL = hosts, "" }
	}
	many := make([]string, logoHostsMost+1)
	for i := range many {
		many[i] = "cdn" + strconv.Itoa(i) + ".example.com"
	}
	colour := func(text string) func(*identity.ProjectLook) {
		return func(l *identity.ProjectLook) { l.Color = text }
	}
	language := func(tag string) func(*identity.ProjectLook) {
		return func(l *identity.ProjectLook) { l.DefaultLanguage = tag }
	}
	stopped := func(kinds ...string) func(*identity.ProjectLook) {
		return func(l *identity.ProjectLook) { l.Stopped = kinds }
	}
	lookCases(t, CheckLook, []lookCase{
		{"a name of 80 characters", func(l *identity.ProjectLook) { l.Name = strings.Repeat("é", nameMost) }, "", ""},
		{"a name of 81", func(l *identity.ProjectLook) { l.Name = strings.Repeat("é", nameMost+1) }, refusal.LookInvalid, "look.name"},
		{"a name on two lines", func(l *identity.ProjectLook) { l.Name = "Exam\nple" }, refusal.LookInvalid, "look.name"},
		{"a sender's name on two lines", func(l *identity.ProjectLook) { l.SenderName = "Exam\r\nBcc: x" }, refusal.LookInvalid, "look.sender_name"},

		{"a page that is none", func(l *identity.ProjectLook) { l.TermsURL = "terms" }, refusal.LookInvalid, "look.terms_url"},
		{"a name that a text cannot have", func(l *identity.ProjectLook) { l.TextName = "Example.com" }, refusal.LookInvalid, "look.text_name"},

		{"no hosts and no mark", hosts(), "", ""},
		{"twenty hosts", hosts(many[:logoHostsMost]...), "", ""},
		{"one host more", hosts(many...), refusal.LookInvalid, "look.logo_hosts"},
		{"a host with a scheme", hosts("https://cdn.example.com"), refusal.LookInvalid, "look.logo_hosts"},
		{"a host with a star", hosts("*.example.com"), refusal.LookInvalid, "look.logo_hosts"},
		{"a host with a port", hosts("cdn.example.com:443"), refusal.LookInvalid, "look.logo_hosts"},
		{"a host with a path", hosts("cdn.example.com/marks"), refusal.LookInvalid, "look.logo_hosts"},
		{"a host in capitals", hosts("CDN.example.com"), refusal.LookInvalid, "look.logo_hosts"},
		{"a host without a dot", hosts("localhost"), refusal.LookInvalid, "look.logo_hosts"},
		{"a host that ends in a dot", hosts("cdn.example.com."), refusal.LookInvalid, "look.logo_hosts"},
		{"a host of numbers", hosts("192.0.2.1"), refusal.LookInvalid, "look.logo_hosts"},
		{"an empty host", hosts(""), refusal.LookInvalid, "look.logo_hosts"},
		{"a host twice", hosts("cdn.example.com", "img.example.com", "cdn.example.com"), refusal.LookInvalid, "look.logo_hosts"},

		{"a mark on a host that is not named", func(l *identity.ProjectLook) { l.LogoURL = "https://example.net/mark.png" }, refusal.LookMarkHost, "cdn.example.com"},
		{"a mark and no hosts", func(l *identity.ProjectLook) { l.LogoHosts = nil }, refusal.LookMarkHost, "names no host"},

		{"no colour", colour(""), "", ""},
		{"the name of a colour", colour("red"), refusal.LookColour, "look.color"},
		{"more than a colour", colour("#1a73e8;background:url(x)"), refusal.LookColour, "look.color"},

		{"no default language", language(""), "", ""},
		{"a language in another form", language("pt_br"), refusal.LanguageUnknown, "look.default_language"},
		{"a language that is none", language("english"), refusal.LanguageUnknown, "look.default_language"},

		{"nothing stopped", stopped(), "", ""},
		{"a code that is stopped", stopped("sign_in_code"), refusal.LookInvalid, "look.stopped"},
		{"a kind that is none", stopped("place_ended", "smoke_signal"), refusal.LookInvalid, "look.stopped"},
		{"a kind that is stopped twice", stopped("place_ended", "member_left", "place_ended"), refusal.LookInvalid, "look.stopped"},
	})
}

// TestNoNameReadsAsAMailbox holds each name a project shows to one that cannot pass for the address of a sender.
func TestNoNameReadsAsAMailbox(t *testing.T) {
	t.Parallel()
	for setting, set := range map[string]func(*identity.ProjectLook, string){
		"look.name":               func(l *identity.ProjectLook, name string) { l.Name = name },
		"look.sender_name":        func(l *identity.ProjectLook, name string) { l.SenderName = name },
		"look.authenticator_name": func(l *identity.ProjectLook, name string) { l.AuthenticatorName = name },
	} {
		for _, name := range []string{"Acme", "acme.example", "acme.example/shop", "@acme", "Acme @", "Acme & Beta", "ا\u200cب"} {
			assert.NoError(t, CheckLook(lookOf(func(l *identity.ProjectLook) { set(l, name) })), "%s %q", setting, name)
		}
		for _, name := range []string{
			"alice@acme.example", "Acme <alice@acme.example>", "alice@acme", "alice_@acme.example", "alice@[192.0.2.1]",
			"alice @ acme.example", "alice @acme.example", "@alice@acme.example", "alice@acme.example@",
			"alice\uff20acme.example", "alice\ufe6bacme.example",
			"Acme\nBeta", "Acme\r\nReply-To: alice@beta.example", "Acme\u2028Beta", "Acme\u2029Beta", "Acme\u0085Beta",
			"Acme\tBeta", "Ac\x00me", "Ac\x1bme", "Ac\x7fme", "Ac\u200bme", "Acme \u202eateB", "\u2067ateB\u2069", "Acme\xff",
		} {
			err := CheckLook(lookOf(func(l *identity.ProjectLook) { set(l, name) }))
			lookRefused(t, err, connect.CodeInvalidArgument, refusal.LookInvalid, setting)
			assert.NotContains(t, err.Error(), "acme", "a refusal never repeats the name")
		}
	}
}

func TestCheckPages(t *testing.T) {
	t.Parallel()
	base := func(text string) func(*identity.ProjectLook) {
		return func(l *identity.ProjectLook) { l.LinkBase = text }
	}
	terms := func(text string) func(*identity.ProjectLook) {
		return func(l *identity.ProjectLook) { l.TermsURL = text }
	}
	support := func(text string) func(*identity.ProjectLook) {
		return func(l *identity.ProjectLook) { l.Support = text }
	}
	long := func(length int) string {
		return "https://example.com/" + strings.Repeat("a", length-len("https://example.com/"))
	}
	lookCases(t, checkPages, []lookCase{
		{"none at all", func(l *identity.ProjectLook) { *l = identity.ProjectLook{} }, "", ""},

		{"a base with a path", base("https://example.com/in"), "", ""},
		{"a base with a port", base("https://example.com:8443"), "", ""},
		{"a base with a query", base("https://example.com/?a=b"), refusal.LookInvalid, "look.link_base"},
		{"a base with an empty query", base("https://example.com/?"), refusal.LookInvalid, "look.link_base"},
		{"a base with a fragment", base("https://example.com/#in"), refusal.LookInvalid, "look.link_base"},
		{"a base with an empty fragment", base("https://example.com/#"), refusal.LookInvalid, "look.link_base"},
		{"a base with a user", base("https://example.com@example.net"), refusal.LookInvalid, "look.link_base"},
		{"a base without a scheme", base("example.com"), refusal.LookInvalid, "look.link_base"},
		{"a base without a host", base("https:///in"), refusal.LookInvalid, "look.link_base"},
		{"a base on this machine", base("http://localhost:3000"), "", ""},
		{"a base on this machine by its number", base("http://127.0.0.1:3000/in"), "", ""},
		{"a base on this machine by its other number", base("http://[::1]:3000"), "", ""},
		{"a base elsewhere without https", base("http://example.com"), refusal.LookInvalid, "look.link_base"},
		{"a base that only begins like this machine", base("http://localhost.example.com"), refusal.LookInvalid, "look.link_base"},
		{"a base that is a script", base("javascript:alert(1)"), refusal.LookInvalid, "look.link_base"},
		{"a base of 2048 characters", base(long(pageMost)), "", ""},
		{"a base of 2049", base(long(pageMost + 1)), refusal.LookInvalid, "look.link_base"},

		{"a page with a query and a fragment", terms("https://example.com/terms?in=en#top"), "", ""},
		{"a page without https", terms("http://example.com/terms"), refusal.LookInvalid, "look.terms_url"},
		{"a page on this machine", terms("http://localhost:3000/terms"), refusal.LookInvalid, "look.terms_url"},
		{"a page that is a script", terms("javascript:alert(1)"), refusal.LookInvalid, "look.terms_url"},
		{"a page without a scheme", terms("//example.com/terms"), refusal.LookInvalid, "look.terms_url"},
		{"a page with a space", terms("https://example.com/our terms"), refusal.LookInvalid, "look.terms_url"},
		{"a page with a line break", terms("https://example.com/\nterms"), refusal.LookInvalid, "look.terms_url"},
		{"a page with a backslash", terms(`https://example.com\@example.net`), refusal.LookInvalid, "look.terms_url"},
		{"a page with a quote", terms(`https://example.com/"terms"`), refusal.LookInvalid, "look.terms_url"},
		{"a page in angle brackets", terms("https://example.com/<terms>"), refusal.LookInvalid, "look.terms_url"},
		{"a page with a placeholder", terms("https://example.com/{language}/terms"), refusal.LookInvalid, "look.terms_url"},
		{"a page of 2049 characters", terms(long(pageMost + 1)), refusal.LookInvalid, "look.terms_url"},
		{"another page without a host", func(l *identity.ProjectLook) { l.PrivacyURL = "https:privacy" }, refusal.LookInvalid, "look.privacy_url"},

		{"an address to ask", support("help@example.com"), "", ""},
		{"a page to ask", support("https://example.com/help"), "", ""},
		{"an address with a name", support("Help <help@example.com>"), refusal.LookInvalid, "look.support"},
		{"an address with a scheme", support("mailto:help@example.com"), refusal.LookInvalid, "look.support"},
		{"a page to ask without https", support("http://example.com/help"), refusal.LookInvalid, "look.support"},
		{"words", support("call us"), refusal.LookInvalid, "look.support"},
	})
}

func TestCheckNames(t *testing.T) {
	t.Parallel()
	text := func(name string) func(*identity.ProjectLook) {
		return func(l *identity.ProjectLook) { l.TextName = name }
	}
	domain := func(name string) func(*identity.ProjectLook) {
		return func(l *identity.ProjectLook) { l.TextDomain = name }
	}
	authenticator := func(name string) func(*identity.ProjectLook) {
		return func(l *identity.ProjectLook) { l.AuthenticatorName = name }
	}
	reply := func(address string) func(*identity.ProjectLook) {
		return func(l *identity.ProjectLook) { l.ReplyTo = address }
	}
	lookCases(t, checkNames, []lookCase{
		{"none at all", func(l *identity.ProjectLook) { *l = identity.ProjectLook{} }, "", ""},

		{"a text's name of 11 characters", text("Example Ltd"), "", ""},
		{"a text's name of 12", text("Example Ltds"), refusal.LookInvalid, "look.text_name"},
		{"a text's name of one letter", text("X"), "", ""},
		{"a text's name with digits", text("24 Example"), "", ""},
		{"a text's name of digits alone", text("15550100"), refusal.LookInvalid, "look.text_name"},
		{"a text's name with an accent", text("Café"), refusal.LookInvalid, "look.text_name"},
		{"a text's name with a sign", text("Ex-ample"), refusal.LookInvalid, "look.text_name"},
		{"a text's name with a space in front", text(" Example"), refusal.LookInvalid, "look.text_name"},
		{"a text's name with a space behind", text("Example "), refusal.LookInvalid, "look.text_name"},

		{"a domain", domain("example.com"), "", ""},
		{"a domain with a scheme", domain("https://example.com"), refusal.LookInvalid, "look.text_domain"},
		{"a domain with a port", domain("example.com:443"), refusal.LookInvalid, "look.text_domain"},
		{"a domain with a path", domain("example.com/in"), refusal.LookInvalid, "look.text_domain"},
		{"a domain in capitals", domain("Example.com"), refusal.LookInvalid, "look.text_domain"},
		{"a domain without a dot", domain("example"), refusal.LookInvalid, "look.text_domain"},

		{"an authenticator's name of 64 bytes", authenticator(strings.Repeat("é", authenticatorMost/2)), "", ""},
		{"an authenticator's name of 66 bytes", authenticator(strings.Repeat("é", authenticatorMost/2+1)), refusal.LookInvalid, "look.authenticator_name"},
		{"an authenticator's name of 65 characters", authenticator(strings.Repeat("a", authenticatorMost+1)), refusal.LookInvalid, "look.authenticator_name"},
		{"an authenticator's name with a colon", authenticator("Acme: test"), refusal.LookInvalid, "look.authenticator_name"},
		{"an authenticator's name on two lines", authenticator("Acme\ntest"), refusal.LookInvalid, "look.authenticator_name"},

		{"an address for replies", reply("a@acme.example"), "", ""},
		{"an address for replies with a name", reply("Acme <a@acme.example>"), refusal.LookInvalid, "look.reply_to"},
		{"an address for replies in brackets", reply("<a@acme.example>"), refusal.LookInvalid, "look.reply_to"},
		{"two addresses for replies", reply("a@acme.example, b@acme.example"), refusal.LookInvalid, "look.reply_to"},
		{"a page for replies", reply("https://acme.example"), refusal.LookInvalid, "look.reply_to"},
	})
}

func TestAuthenticatorName(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		look identity.ProjectLook
		want string
	}{
		"set":                        {identity.ProjectLook{Name: "Example", AuthenticatorName: "Example login"}, "Example login"},
		"not set":                    {identity.ProjectLook{Name: "Example"}, "Example"},
		"a name with a colon":        {identity.ProjectLook{Name: "Acme: test"}, "Acme test"},
		"a colon between two spaces": {identity.ProjectLook{Name: "Acme : test"}, "Acme test"},
		"a name of 64 bytes":         {identity.ProjectLook{Name: strings.Repeat("a", 64)}, strings.Repeat("a", 64)},
		"a name of 65 bytes":         {identity.ProjectLook{Name: strings.Repeat("a", 65)}, strings.Repeat("a", 64)},
		// 1 byte and then two for each letter, so the 64th byte is the first half of one.
		"a long name with letters of two bytes": {identity.ProjectLook{Name: "a" + strings.Repeat("é", 40)}, "a" + strings.Repeat("é", 31)},
		// 63 letters, and one with its accent typed behind it as two bytes more.
		"a letter that would lose its accent": {identity.ProjectLook{Name: strings.Repeat("a", 63) + "e\u0301"}, strings.Repeat("a", 63)},
		"a cut behind a space":                {identity.ProjectLook{Name: strings.Repeat("a", 63) + " bc"}, strings.Repeat("a", 63)},
		"both empty":                          {identity.ProjectLook{}, ""},
		"a name of nothing but a colon":       {identity.ProjectLook{Name: ":"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := AuthenticatorName(c.look)
			assert.Equal(t, c.want, got)
			assert.Equal(t, got, (&Service{}).AuthenticatorName(c.look), "as the service answers it")
			require.NoError(t, checkNames(identity.ProjectLook{AuthenticatorName: got}), "it could have been set")
		})
	}
}

func TestTheServiceChecksWhatIsTyped(t *testing.T) {
	t.Parallel()
	require.NoError(t, (&Service{}).CheckTyped("name", "Acme\nof Beta", 20, true))
	lookRefused(t, (&Service{}).CheckTyped("name", "acme.example", 20, false), connect.CodeInvalidArgument, refusal.TypedAddress, "name")
	lookRefused(t, (&Service{}).CheckTyped("name", "Acme", 3, false), connect.CodeInvalidArgument, refusal.WordsRefused, "name")
	lookRefused(t, (&Service{}).CheckTyped("name", "Acme\nof Beta", 20, false), connect.CodeInvalidArgument, refusal.WordsRefused, "name")
}

func TestOnlyKindsThatMayStopAreStopped(t *testing.T) {
	t.Parallel()
	for kind, k := range identity.Kinds {
		assert.Equal(t, k.MayStop, lookStopped([]string{kind}) == nil, kind)
	}
}
