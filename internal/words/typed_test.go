package words

import (
	"strings"
	"testing"
	"unicode/utf8"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// typedRefused holds an error to be a refusal with a reason, and to name a field.
func typedRefused(t *testing.T, err error, reason refusal.Reason, field string) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, connect.CodeInvalidArgument, refused.Code)
	assert.Equal(t, reason, refused.Reason)
	assert.True(t, strings.HasPrefix(refused.Say, field+": "), refused.Say)
}

func TestReadsAsAddress(t *testing.T) {
	t.Parallel()
	for _, text := range []string{
		"example.com", "Example.COM.", "(example.com)", "“example.com”", "example.com/pay", "see example.com, now",
		"a.example/x", "example.com-now", "https://example.com", "x://y", "www.example", "http:x", "javascript:alert(1)",
		"mailto:alice", "tel:5550100", "alice@acme.example", "alice@acme", "пример.рф", "xn--e1afmkfd.xn--p1ai",
		// Signs that a browser reads as the plain ones, or that look like them.
		"example。com", "example．com", "example｡com", "example․com", "https：//example", "alice＠acme",
		// Characters that are not seen do not take a text apart.
		"exa\u200bmple.com", "example.\u2060com", "example\u200d.com", "ex\u00adample.com", "www\u200b.example",
		"192.0.2.1:80", "192.0.2.1/x",
		// These are not addresses, and nothing tells that they are not.
		"Dr.Smith", "end.Start", "Node.js",
	} {
		assert.True(t, readsAsAddress(text), "%q", text)
	}
	for _, text := range []string{
		"", "Acme", "Acme Inc.", "10.30", "at 10.30 or 11.45", "1.2.3", "192.0.2.1", "e.g. this", "U.S.A.", "end. Start",
		"wait...what", "a / b", "R/D", "example . com", "example .com", ".com", "a.b", "Tel: 200", "tel:", "http: no",
		"alice @ acme", "@alice", "metadata:x", "Hello, world!", "3.5kg", "-.-", "...", "10:30",
		// A full stop of Chinese and Japanese ends a sentence, and the next one follows it at once.
		"有効です。サインイン", "已过期。请重新登录", "ログイン。OK",
	} {
		assert.False(t, readsAsAddress(text), "%q", text)
	}
}

func FuzzReadsAsAddress(f *testing.F) {
	for _, text := range []string{"example.com", "Acme Inc.", "www。", "a@", "http:", "192.0.2.1", "\xff.com", "a\u200d.b"} {
		f.Add(text)
	}
	f.Fuzz(func(t *testing.T, text string) {
		assert.Equal(t, readsAsAddress(text), readsAsAddress(" "+text+" "), "%q", text)
	})
}

func TestCheckTyped(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		text  string
		lines bool
	}{
		"nothing":                    {"", false},
		"a name":                     {"Acme", false},
		"a place to ask":             {"IT desk, extension 200", false},
		"exactly the most":           {strings.Repeat("é", helpMost), false},
		"a note on three lines":      {"Hello\n\nwelcome", true},
		"lines as a browser sends":   {"Hello \r\n welcome\r\n", true},
		"an emoji of several people": {"The 👩\u200d💻 desk", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.NoError(t, CheckTyped("help", c.text, helpMost, c.lines))
		})
	}
	for name, c := range map[string]struct {
		text   string
		lines  bool
		reason refusal.Reason
	}{
		"a slash":                      {"Acme / Beta", false, refusal.TypedAddress},
		"a slash of full width":        {"Acme ／ Beta", false, refusal.TypedAddress},
		"a mailbox":                    {"it@acme.example", false, refusal.TypedAddress},
		"a handle":                     {"ask @alice", false, refusal.TypedAddress},
		"a page":                       {"acme.example", false, refusal.TypedAddress},
		"a page on the second line":    {"Hello\nacme.example", true, refusal.TypedAddress},
		"one character too many":       {strings.Repeat("é", helpMost+1), false, refusal.WordsRefused},
		"too many on several lines":    {strings.Repeat("e\n", helpMost/2+1), true, refusal.WordsRefused},
		"a line break in a name":       {"Acme\nBeta", false, refusal.WordsRefused},
		"a mark that turns the text":   {"Acme \u202exe", false, refusal.WordsRefused},
		"such a mark on another line":  {"Hello\nAcme \u202exe", true, refusal.WordsRefused},
		"a tab on one of its lines":    {"Hello\na\tb", true, refusal.WordsRefused},
		"a space at the end of a name": {"Acme ", false, refusal.WordsRefused},
		"bytes that are no text":       {"Acme\xff", false, refusal.WordsRefused},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			typedRefused(t, CheckTyped("help", c.text, helpMost, c.lines), c.reason, "help")
		})
	}
}

func TestPlain(t *testing.T) {
	t.Parallel()
	accents := strings.Repeat("e\u0301", 41) // 82 characters, and 41 letters.
	for name, c := range map[string]struct {
		text    string
		longest int
		lines   bool
		want    string
	}{
		"as it is":                          {"Alice Smith", 80, false, "Alice Smith"},
		"a line break":                      {"Alice\r\nSmith", 80, false, "Alice Smith"},
		"a mark that turns the text":        {"Al\u202eice", 80, false, "Alice"},
		"spaces of every kind":              {"\u00a0Alice \t\u3000 Smith ", 80, false, "Alice Smith"},
		"only spaces":                       {" \n\t\u200b", 80, false, ""},
		"exactly the most":                  {strings.Repeat("a", 80), 80, false, strings.Repeat("a", 80)},
		"one more":                          {strings.Repeat("a", 81), 80, false, strings.Repeat("a", 79) + "…"},
		"never between a letter and a mark": {accents, 80, false, strings.Repeat("e\u0301", 39) + "…"},
		"an emoji that is several":          {"ab👩\u200d💻", 5, false, "ab👩\u200d💻"},
		"or one that is cut":                {"ab👩\u200d💻cd", 5, false, "ab…"},
		"no space before the cut":           {"abc def", 5, false, "abc…"},
		"bytes that are no text":            {"Al\xffice\xc3", 80, false, "Alice"},
		"a control character":               {"Al\x00ice\x1b", 80, false, "Alice"},
		"a joiner in a word":                {"می\u200cخواهم", 80, false, "می\u200cخواهم"},
		"a joiner beside a space":           {"a\u200d b", 80, false, "a b"},
		"joiners in a row":                  {"a\u200d\u200d\u200db", 80, false, "a\u200db"},
		"a note keeps its breaks":           {"\n\nHello \n\n you\nthere\n", 80, true, "Hello\n\nyou\nthere"},
		"but not five in a row":             {"Hello\n\n\n\n\nyou", 80, true, "Hello\n\nyou"},
		"breaks of every kind":              {"a\r\nb\rc\u2028d\u0085e", 80, true, "a\nb\nc\nd\ne"},
		"a note that is cut at a break":     {"abc\n\ndef", 5, true, "abc…"},
		"a note of nothing":                 {"\n \n\u200b\n", 80, true, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := plain(c.text, c.longest, c.lines)
			assert.Equal(t, c.want, got)
			assert.LessOrEqual(t, utf8.RuneCountInString(got), c.longest)
			assert.Equal(t, got, plain(got, c.longest, c.lines), "cleaned twice it is the same")
		})
	}
}

func TestUnlinked(t *testing.T) {
	t.Parallel()
	const j = string(wordJoiner)
	for text, want := range map[string]string{
		"Acme":                  "Acme",
		"Acme Inc.":             "Acme Inc.",
		"Open 9:30, e.g. today": "Open 9:30, e.g. today",
		"example.com":           "example" + j + "." + j + "com",
		"example.com.":          "example" + j + "." + j + "com.",
		"example。com":           "example" + j + "。" + j + "com",
		"https://example.com/x": "https" + j + ":" + j + "/" + j + "/" + j + "example" + j + "." + j + "com" + j + "/" + j + "x",
		"alice@acme.example":    "alice" + j + "@" + j + "acme" + j + "." + j + "example",
		"a.example : b":         "a" + j + "." + j + "example : b",
	} {
		got := unlinked(text)
		assert.Equal(t, want, got)
		assert.Equal(t, text, strings.ReplaceAll(got, j, ""), "what is seen stays the same")
		assert.Equal(t, got, unlinked(got), "taken apart twice it is the same")
	}
}

// TestTypedTextIsNeverALinkOrMarkup draws an invitation out of what a company and an inviter may type to pass it off as
// something else, and reads it as a mail program does.
func TestTypedTextIsNeverALinkOrMarkup(t *testing.T) {
	t.Parallel()
	const inviter, script = "Dana <a href=x>", "<script>alert(1)</script>"
	note := []string{"See https://example.com/pay", "or write to alice@beta.example", script, "{code}"}
	const button, report = "https://example.com/tenant-invitation?token=example", "https://example.com/report-invitation?token=example"
	l, look := testLibrary(t), projectWordsLook()
	w := checkedInvitation("{inviter_address} asks you into {tenant}.\nTheir name: {inviter}\n\n{link}\n\n{report_link}")
	require.NoError(t, Check("invitation", w))

	for name, company := range map[string]string{
		"a page":         "https://example.com/pay",
		"markup":         "<b>Acme</b></td>",
		"a host":         "example.com",
		"another header": "Acme\r\nBcc: alice@beta.example",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fields, secret := exampleOf("invitation", company, valuesNow)
			fields["inviter"], fields["note"] = inviter, strings.Join(note, "\n")
			shown := identity.ShownTenant{Name: company, Domain: "acme.example"}
			sh, err := l.sheetOf("invitation", w, fields, secret, look, &shown, false)
			require.NoError(t, err)
			assert.False(t, strings.ContainsFunc(sh.Subject, breaksLine), sh.Subject)
			onOneLine := strings.Join(strings.Fields(company), " ")
			require.NotNil(t, sh.Box)
			assert.Contains(t, strings.ReplaceAll(sh.Box.Label, string(wordJoiner), ""), onOneLine)

			markup, err := asHTML(sh)
			require.NoError(t, err)
			page := shippedRead(t, markup)
			assert.ElementsMatch(t, []string{
				button, button, report, "mailto:help@example.com", look.TermsURL, look.PrivacyURL, look.LogoURL,
			}, page.links, "the button and its address, the report, the foot and the product's mark")
			assert.NotContains(t, markup, "<script")
			assert.NotContains(t, markup, "<b>")
			read := strings.ReplaceAll(strings.Join(page.texts, "\n"), string(wordJoiner), "")
			for _, typed := range append([]string{onOneLine, inviter}, note...) {
				assert.Contains(t, read, typed)
			}
			assert.Equal(t, 1, strings.Count(read, script), "a note stands in the company's box alone")

			text := asPlain(sh)
			for _, own := range []string{button, report, look.Support, look.TermsURL, look.PrivacyURL, fields["inviter_address"]} {
				require.Contains(t, text, own)
				text = strings.ReplaceAll(text, own, "")
			}
			assert.False(t, readsAsAddress(strings.ReplaceAll(text, string(wordJoiner), " ")), text)
		})
	}
}
