package words

import (
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// checkedWords are words for a code to sign in that pass, with a subject and a body to change.
func checkedWords(subject, body string) identity.Words {
	return identity.Words{Kind: "sign_in_code", Language: English, Subject: subject, Body: body}
}

// checkedInvitation are words for an invitation that pass, with a body to change.
func checkedInvitation(body string) identity.Words {
	return identity.Words{Kind: "invitation", Language: English, Subject: "Join {tenant}", Button: "Open", Body: body}
}

// checkedRefused holds an error to be a refusal of words, and to say which field breaks which rule.
func checkedRefused(t *testing.T, err error, field, rule string) {
	t.Helper()
	typedRefused(t, err, refusal.WordsRefused, field)
	assert.ErrorContains(t, err, rule)
}

func TestCheckTakesGoodWords(t *testing.T) {
	t.Parallel()
	l := testLibrary(t)
	for kind := range identity.Kinds {
		w, ok := l.builtIn(kind, English)
		require.True(t, ok, kind)
		assert.NoError(t, Check(kind, w), kind)
	}
	for name, w := range map[string]identity.Words{
		"a subject of the most":            checkedWords(strings.Repeat("é", subjectMost), "{code}"),
		"a body of the most":               checkedWords("S", "{code}\n"+strings.Repeat("é", bodyMost-len("{code}\n"))),
		"a body with empty lines":          checkedWords("S", "Hello {name},\n\n\n{code}\n\n"),
		"a language with a region":         {Language: "pt-BR", Subject: "S", Body: "{code}"},
		"the kind is not said twice":       {Language: English, Subject: "S", Body: "{code}"},
		"a link that need not be there":    {Language: English, Subject: "S", Body: "{code}\n{link}", Button: "Open {product}"},
		"a button of the most":             {Language: English, Subject: "S", Body: "{code}\n{link}", Button: strings.Repeat("é", buttonMost)},
		"an address as a value":            checkedWords("S", "{code}\nHelp: {support}."),
		"a time with a dot":                checkedWords("S", "{code} at 10.30, e.g. now"),
		"a sentence that ends with a name": checkedWords("S", "Open {product}. {code}"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			require.NoError(t, Check("sign_in_code", w))
		})
	}

	text := identity.Words{Language: English, Body: "{code} " + strings.Repeat("é", textBodyMost-len("{code} "))}
	assert.NoError(t, Check("sign_in_code_text", text))
	assert.NoError(t, Check("invitation", identity.Words{
		Language: English, Subject: "S", Button: "Join {tenant} in {product}",
		Body: "{tenant}, by {inviter_address}\n{link}\n{report_link}",
	}))
}

func TestCheckRefusesBadWords(t *testing.T) {
	t.Parallel()
	t.Run("what the words are for", func(t *testing.T) {
		t.Parallel()
		for kind, w := range map[string]identity.Words{
			"greeting":            {Kind: "greeting", Language: English, Subject: "S", Body: "B"},
			"add_phone_code_text": {Kind: "sign_in_code_text", Language: English, Body: "{code}"},
		} {
			var refused *identity.Refusal
			require.ErrorAs(t, Check(kind, w), &refused)
			assert.Equal(t, connect.CodeInvalidArgument, refused.Code)
			assert.Equal(t, refusal.MessageKindUnknown, refused.Reason)
		}
		for _, language := range []string{"pt_br", "PT", "no language", ""} {
			var refused *identity.Refusal
			require.ErrorAs(t, Check("sign_in_code", identity.Words{Language: language, Subject: "S", Body: "{code}"}), &refused)
			assert.Equal(t, connect.CodeInvalidArgument, refused.Code)
			assert.Equal(t, refusal.LanguageUnknown, refused.Reason, language)
		}
	})
	for name, c := range map[string]struct {
		kind        string
		words       identity.Words
		field, rule string
	}{
		"no subject":                      {"sign_in_code", checkedWords("", "{code}"), "subject", "missing"},
		"a subject on two lines":          {"sign_in_code", checkedWords("S\nBcc: x", "{code}"), "subject", "one line"},
		"a subject that is too long":      {"sign_in_code", checkedWords(strings.Repeat("é", subjectMost+1), "{code}"), "subject", "120"},
		"a subject for a text":            {"sign_in_code_text", identity.Words{Language: English, Subject: "S", Body: "{code}"}, "subject", "none"},
		"a brace that is not closed":      {"sign_in_code", checkedWords("To {product", "{code}"), "subject", `"{product"`},
		"a body with a tab":               {"sign_in_code", checkedWords("S", "\t{code}"), "body", "tab"},
		"a body with a carriage return":   {"sign_in_code", checkedWords("S", "{code}\r\n"), "body", "not seen"},
		"a body with a turning mark":      {"sign_in_code", checkedWords("S", "{code}\u202e"), "body", "not seen"},
		"no body":                         {"sign_in_code", checkedWords("S", ""), "body", "empty"},
		"a body of only spaces":           {"sign_in_code", checkedWords("S", " \n "), "body", "empty"},
		"a body that is too long":         {"sign_in_code", checkedWords("S", "{code}"+strings.Repeat("é", bodyMost)), "body", "2000"},
		"a text that is too long":         {"sign_in_code_text", identity.Words{Language: English, Body: "{code}" + strings.Repeat("é", textBodyMost-5)}, "body", "300"},
		"a button that is too long":       {"reset_password", identity.Words{Language: English, Subject: "S", Body: "{link}", Button: strings.Repeat("é", buttonMost+1)}, "button", "40"},
		"a button for news":               {"way_added", identity.Words{Language: English, Subject: "S", Body: "{what}", Button: "Open"}, "button", "no line"},
		"a button for a text":             {"sign_in_code_text", identity.Words{Language: English, Body: "{code}", Button: "Open"}, "button", "no line"},
		"no button for an invitation":     {"invitation", identity.Words{Language: English, Subject: "S", Body: "{tenant} {inviter_address}\n{link}\n{report_link}"}, "button", "missing"},
		"a link and no button":            {"sign_in_code", checkedWords("S", "{code}\n{link}"), "button", "missing"},
		"a button and no link":            {"sign_in_code", identity.Words{Language: English, Subject: "S", Body: "{code}", Button: "Open"}, "button", "no line"},
		"a button on two lines":           {"reset_password", identity.Words{Language: English, Subject: "S", Body: "{link}", Button: "Open\nit"}, "button", "one line"},
		"a button that names an address":  {"sign_in_code", identity.Words{Language: English, Subject: "S", Body: "{code}\n{link}", Button: "Ask {support}"}, "button", "{support}"},
		"a button that may miss its name": {"reset_password", identity.Words{Language: English, Subject: "S", Body: "{link}", Button: "Join {tenant}"}, "button", "{tenant}"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			checkedRefused(t, Check(c.kind, c.words), c.field, c.rule)
		})
	}
}

func TestCheckRefusesAddressesInWords(t *testing.T) {
	t.Parallel()
	for _, text := range []string{
		"https://example.com", "www.example.com", "example.com", "Go to EXAMPLE.COM/x", "{product}.com", "javascript:x",
		"help@example.com", "{name}@{product}", "https:{product}", "mailto:{support}", "www.{product}",
	} {
		checkedRefused(t, Check("sign_in_code", checkedWords("S", "{code}\n"+text)), "body", "address")
		if !strings.Contains(text, "{") {
			checkedRefused(t, Check("sign_in_code", checkedWords(text, "{code}")), "subject", "address")
			checkedRefused(t, Check("sign_in_code", identity.Words{
				Language: English, Subject: "S", Body: "{code}\n{link}", Button: text,
			}), "button", "address")
		}
	}
	for _, text := range []string{"example . com", "at 10.30", "e.g. this", "Ask {support}.", "{product}: {expires_in}"} {
		assert.NoError(t, Check("sign_in_code", checkedWords("S", "{code}\n"+text)), text)
	}
}

func TestSplitWords(t *testing.T) {
	t.Parallel()
	for text, want := range map[string][]piece{
		"":                      nil,
		"Hello":                 {{text: "Hello"}},
		"{code}":                {{name: "code"}},
		"{code} is it":          {{name: "code"}, {text: " is it"}},
		"It is {code}":          {{text: "It is "}, {name: "code"}},
		"{name}{code}":          {{name: "name"}, {name: "code"}},
		"By {inviter_address}.": {{text: "By "}, {name: "inviter_address"}, {text: "."}},
	} {
		pieces, err := split(text)
		require.NoError(t, err, text)
		assert.Equal(t, want, pieces, text)
	}
	for text, shown := range map[string]string{
		"a {code":                              `"{code"`,
		"code}":                                `"}"`,
		"{}":                                   `"{}"`,
		"{Code}":                               `"{Code}"`,
		"{{code}}":                             `"{{code}}"`,
		"{ code }":                             `"{ code }"`,
		"{code1}":                              `"{code1}"`,
		"{" + strings.Repeat("é", 100) + "end": `"{` + strings.Repeat("é", 19) + `"`,
	} {
		_, err := split(text)
		assert.ErrorContains(t, err, shown, text)
	}
}

func FuzzSplitWords(f *testing.F) {
	for _, text := range []string{"Hello {name},\n\n{code}", "{", "}", "{}", "{a}{b}", "{\xff}", "\xff{a}"} {
		f.Add(text)
	}
	f.Fuzz(func(t *testing.T, text string) {
		pieces, err := split(text)
		if err != nil {
			assert.Nil(t, pieces)
			return
		}
		var joined strings.Builder
		for _, p := range pieces {
			assert.NotEqual(t, p.name == "", p.text == "", "each is a text or a name")
			if p.name != "" {
				joined.WriteString("{" + p.name + "}")
			}
			joined.WriteString(p.text)
		}
		assert.Equal(t, text, joined.String())
	})
}

func TestWordsNameWhatTheyMust(t *testing.T) {
	t.Parallel()
	const link, report, by = "{link}\n", "{report_link}\n", "{inviter_address} of {tenant}\n"
	for name, c := range map[string]struct {
		words       identity.Words
		field, rule string
	}{
		"a code to sign in without it":        {checkedWords("S", "Hello"), "body", "{code}"},
		"a code in the subject":               {checkedWords("{code}", "{code}"), "subject", "{code}"},
		"a code in the subject alone":         {checkedWords("{code}", "Hello"), "subject", "{code}"},
		"a code twice":                        {checkedWords("S", "{code} or {code}"), "body", "once"},
		"an invitation without its report":    {checkedInvitation(by + link), "body", "{report_link}"},
		"an invitation from nobody":           {checkedInvitation("To {tenant}\n" + link + report), "body", "{inviter_address}"},
		"a company in the subject alone":      {checkedInvitation("{inviter_address}\n" + link + report), "body", "{tenant}"},
		"a link in a sentence":                {checkedInvitation(by + "Go to {link}\n" + report), "body", "its own"},
		"a link before a space":               {checkedInvitation(by + "{link} \n" + report), "body", "its own"},
		"both links on one line":              {checkedInvitation(by + "{link}{report_link}"), "body", "its own"},
		"a link twice":                        {checkedInvitation(by + link + link + report), "body", "once"},
		"a note":                              {checkedInvitation(by + link + report + "{note}"), "body", "company's box"},
		"a count for a kind that has none":    {checkedWords("S", "{code} {count}"), "body", "{count}"},
		"such a count in the subject":         {checkedWords("{count}", "{code}"), "subject", "{count}"},
		"a name nobody knows":                 {checkedWords("S", "{code} {colour}"), "body", "{colour}"},
		"two values that may be missing":      {checkedInvitation(by + link + report + "{name} and {inviter}"), "body", "{name}"},
		"two of them for a code":              {checkedWords("S", "{code}\n{name} at {tenant}"), "body", "{tenant}"},
		"a code beside a name":                {checkedWords("S", "Hello {name}, your code is {code}"), "body", "{code}"},
		"a code beside a browser":             {checkedWords("S", "{code}, asked from {asked_from}"), "body", "{code}"},
		"a company only beside a name":        {checkedInvitation("{inviter} of {tenant}\n{inviter_address}\n" + link + report), "body", "{tenant}"},
		"a name beside a browser":             {checkedWords("S", "{code}\n{name} from {asked_from}"), "body", "{asked_from}"},
		"a wait beside a name, for news":      {identity.Words{Kind: "way_added", Language: English, Subject: "S", Body: "{what}\n{name}: {expires_in}"}, "body", "{expires_in}"},
		"the browser of whoever invites":      {checkedInvitation(by + link + report + "From {asked_from}"), "body", "{asked_from}"},
		"a subject that may miss its name":    {checkedWords("Hello {name}", "{code}"), "subject", "{name}"},
		"a subject that may miss when it was": {checkedWords("At {asked_at}", "{code}"), "subject", "{asked_at}"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			checkedRefused(t, Check(c.words.Kind, c.words), c.field, c.rule)
		})
	}
	for name, w := range map[string]identity.Words{
		"a company for a code to sign in":     checkedWords("S", "{tenant}\n{code}"),
		"the same value twice on one line":    checkedWords("S", "{name}, is it {name}?\n{code}"),
		"values that every message has":       checkedWords("S", "{code} for {product}, asked for on {asked_at}, works for {expires_in}\n{name}, {asked_at}, {expires_in}, {product}"),
		"required ones and one that may miss": {Kind: "staff_acted", Language: English, Subject: "S", Body: "{tenant}: {what}\n{what}, {reason}"},
		"required ones in the subject":        {Kind: "sign_in_ending", Language: English, Subject: "{tenant}: {count}", Body: "{tenant} {count}"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.NoError(t, Check(w.Kind, w))
		})
	}

	err := Check("sign_in_code_text", identity.Words{Language: English, Body: "{code} {name}"})
	checkedRefused(t, err, "body", "only {code}, {product}, {expires_in}")
}

func TestCheckLine(t *testing.T) {
	t.Parallel()
	for name, text := range map[string]string{
		"nothing":              "",
		"exactly the most":     strings.Repeat("é", 20),
		"a joiner in a word":   "क्\u200dष",
		"an emoji of several":  "👩\u200d💻 desk",
		"a space inside of it": "Acme Inc.",
	} {
		assert.NoError(t, checkLine("button", text, 20), name)
	}
	for name, c := range map[string]struct{ text, rule string }{
		"one more":              {strings.Repeat("é", 21), "20"},
		"a line break":          {"a\nb", "one line"},
		"a line separator":      {"a\u2028b", "one line"},
		"a tab":                 {"a\tb", "one line"},
		"a right-to-left mark":  {"a\u202eb", "not seen"},
		"a space of no width":   {"a\u200bb", "not seen"},
		"a joiner at the end":   {"a\u200d", "not seen"},
		"a filler for a letter": {"a\u3164b", "not seen"},
		"a space at the start":  {" a", "space"},
		"a space at the end":    {"a ", "space"},
		"a wide space at one":   {"a\u3000", "space"},
		"bytes that are none":   {"a\xff", "not seen"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			checkedRefused(t, checkLine("button", c.text, 20), "button", c.rule)
		})
	}
}

func TestLinesOfABody(t *testing.T) {
	t.Parallel()
	pieces, err := split("Hello {name},\n\n{code}\n{link}")
	require.NoError(t, err)
	assert.Equal(t, [][]piece{
		{{text: "Hello "}, {name: "name"}, {text: ","}}, nil, {{name: "code"}}, {{name: "link"}},
	}, linesOf(pieces))
	assert.Equal(t, [][]piece{nil}, linesOf(nil))
}
