package words

import (
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// filesWith is a tree that is in order but for one file: one text in it is put in place of another, which has to be
// there. Where no text is named the file holds the new one alone, and with none of them there is no such file.
func filesWith(t *testing.T, file, was, now string) fstest.MapFS {
	t.Helper()
	files := testTree("pt")
	if was != "" {
		require.Contains(t, files, file)
		text := string(files[file].Data)
		require.Contains(t, text, was)
		now = strings.Replace(text, was, now, 1)
	}
	delete(files, file)
	if now != "" {
		files[file] = &fstest.MapFile{Data: []byte(now)}
	}
	return files
}

func TestLoad(t *testing.T) {
	t.Parallel()
	l, err := Load()
	require.NoError(t, err)
	assert.Equal(t, English, l.Languages()[0])
	for kind := range identity.Kinds {
		_, ok := l.builtIn(kind, English)
		assert.True(t, ok, kind)
	}
}

func TestReadRefusesABrokenTree(t *testing.T) {
	t.Parallel()
	const phrases, code = "builtin/en/phrases.txt", "builtin/en/sign_in_code.txt"
	for name, c := range map[string]struct {
		file, was, now string
		says           string
	}{
		"an English kind that is missing": {"builtin/en/way_added.txt", "", "", "missing"},
		"no English phrases":              {phrases, "", "", "missing"},
		"no phrases of another language":  {"builtin/pt/phrases.txt", "", "", "missing"},
		"a kind that is not listed":       {"builtin/en/greeting.txt", "", "Subject: S\n\nB", "neither"},
		"a kind in another form":          {"builtin/en/sign_in_code.md", "", "Subject: S\n\n{code}", "neither"},
		"a phrase that is missing":        {phrases, "month.7: July\n", "", "month.7"},
		"a word of a list with no phrase": {phrases, "role.guest: ", "role.host: ", "role.guest"},
		"a phrase nobody asks for":        {phrases, "report: ", "farewell: Bye\nreport: ", "farewell"},
		"a phrase in a form of no number": {phrases, "days.one: ", "days.some: Days\ndays.one: ", "days.some"},
		"a phrase that names too much":    {phrases, "“{name}”", "“{name}” {code}", "{code}"},
		"a phrase with a loose brace":     {phrases, "“{name}”", "“{name”", "quoted"},
		"a phrase that holds a page":      {phrases, "the product's staff", "staff of example.com", "address"},
		"a phrase that makes a page":      {phrases, "“{name}”", "{name}.example", "address"},
		"a phrase that begins too late":   {phrases, "quoted: ", "quoted:  ", "space"},
		"a phrase that stands twice":      {phrases, "report: ", "quoted: “{name}”\nreport: ", "twice"},
		"words without their code":        {code, "{code}", "The code", "{code}"},
		"words with a page":               {code, "It works", "See example.com. It works", "address"},
		"words with a header twice":       {code, "Subject: ", "Subject: Twice\nSubject: ", "twice"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l, err := read(filesWith(t, c.file, c.was, c.now))
			require.ErrorContains(t, err, c.file+": ")
			assert.ErrorContains(t, err, c.says)
			assert.Nil(t, l)
		})
	}

	for name, c := range map[string]struct {
		file, says string
	}{
		"a folder that is no language":      {"builtin/words/phrases.txt", "builtin/words: "},
		"a language in another form":        {"builtin/pt_BR/phrases.txt", "builtin/pt_BR: "},
		"a file beside the folders":         {"builtin/readme.txt", "builtin/readme.txt: "},
		"a file named as a language can be": {"builtin/de", "builtin/de: "},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := read(filesWith(t, c.file, "", "Words"))
			assert.ErrorContains(t, err, c.says)
		})
	}

	t.Run("nothing at all", func(t *testing.T) {
		t.Parallel()
		_, err := read(fstest.MapFS{})
		assert.Error(t, err)
	})
	t.Run("a folder in the place of a file", func(t *testing.T) {
		t.Parallel()
		files := testTree()
		delete(files, code)
		files[code+"/words.txt"] = &fstest.MapFile{Data: []byte("Words")}
		_, err := read(files)
		assert.ErrorContains(t, err, code)
	})
	t.Run("a form that only some languages have", func(t *testing.T) {
		t.Parallel()
		l, err := read(filesWith(t, "builtin/pt/phrases.txt", "days.one: ", "days.many: {count} de dias\ndays.one: "))
		require.NoError(t, err)
		assert.Equal(t, "{count} de dias", l.phrases["pt"]["days.many"])
	})
}

func TestParseWords(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		text                  string
		subject, button, body string
	}{
		"both headers":         {"Subject: S\nButton: Open it\n\nHello\n\n{link}\n", "S", "Open it", "Hello\n\n{link}"},
		"a text":               {"\n{code} is it.\n", "", "", "{code} is it."},
		"lines at the top":     {"# One\n#Two\nSubject: S\n\nB", "S", "", "B"},
		"a text with a line":   {"# One\n\nB\n", "", "", "B"},
		"a colon in a subject": {"Subject: Now: {product} \n\nB", "Now: {product}", "", "B"},
		"many empty lines":     {"Subject: S\n\n\n\nA\n\n\nB\n\n\n", "S", "", "A\n\n\nB"},
		"a mark in the body":   {"Subject: S\n\n# One\nSubject: Two\n", "S", "", "# One\nSubject: Two"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, err := parseWords("sign_in_code", "pt", c.text)
			require.NoError(t, err)
			assert.Equal(t, identity.Words{
				Kind: "sign_in_code", Language: "pt", Subject: c.subject, Button: c.button, Body: c.body,
			}, w)
		})
	}
	for name, c := range map[string]struct{ text, says string }{
		"a subject twice":          {"# One\nSubject: S\nSubject: S\n\nB", "line 3: Subject"},
		"a header nobody knows":    {"Subject: S\nFrom: a\n\nB", "line 2: "},
		"a header in small":        {"subject: S\n\nB", "line 1: "},
		"a header with no text":    {"Subject: \n\nB", "line 1: Subject"},
		"no empty line":            {"Subject: S\nHello", "line 2: "},
		"a header alone":           {"Subject: S", "no empty line"},
		"nothing":                  {"# One", "no empty line"},
		"an empty body":            {"Subject: S\n\n\n", "no body"},
		"a body of spaces":         {"Subject: S\n\n  \n", "no body"},
		"a carriage return":        {"Subject: S\r\n\r\nB\r\n", "carriage return"},
		"a line below the comment": {"Subject: S\n# One\n\nB", "line 2: "},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, err := parseWords("sign_in_code", "pt", c.text)
			require.ErrorContains(t, err, c.says)
			assert.Zero(t, w)
		})
	}
}

func TestParsePhrases(t *testing.T) {
	t.Parallel()
	phrases, err := parsePhrases("# One\n\nquoted: “{name}”  \nbox.note: {inviter} wrote: this\n#two: 2\nlast:  a")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"quoted": "“{name}”", "box.note": "{inviter} wrote: this", "last": " a"}, phrases)

	phrases, err = parsePhrases("")
	require.NoError(t, err)
	assert.Empty(t, phrases)

	for name, c := range map[string]struct{ text, says string }{
		"a key twice":       {"a: 1\n\na: 2", "line 3: the phrase a stands there twice"},
		"an empty text":     {"a: ", "line 1: "},
		"a text of spaces":  {"# One\na:    ", "line 2: "},
		"no colon":          {"a: 1\nb", "line 2: "},
		"no space after it": {"a:1", "line 1: "},
		"no key":            {": 1", "line 1: "},
		"a carriage return": {"a: 1\r\n", "carriage return"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			phrases, err := parsePhrases(c.text)
			require.ErrorContains(t, err, c.says)
			assert.Nil(t, phrases)
		})
	}
}

func TestLanguagesOfTheLibrary(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{"en"}, testLibrary(t).Languages())
	l := testLibrary(t, "pt-BR", "de", "ar")
	for range 20 {
		assert.Equal(t, []string{"en", "ar", "de", "pt-BR"}, l.Languages())
	}
}

func TestPhraseFallsBack(t *testing.T) {
	t.Parallel()
	l := testLibrary(t, "pt")
	for language, want := range map[string]string{
		"pt": "pt what passkey", "pt-BR": "pt what passkey", "en": "what passkey", "en-GB": "what passkey",
		"de": "what passkey", "de-AT": "what passkey", "": "what passkey",
	} {
		got, err := l.phrase(language, "what.passkey", nil)
		require.NoError(t, err)
		assert.Equal(t, want, got, language)
	}
	got, err := testLibrary(t).phrase("pt-BR", "what.passkey", nil)
	require.NoError(t, err)
	assert.Equal(t, "what passkey", got)

	got, err = l.phrase(English, "asked_from", map[string]string{"browser": "{system}", "system": "{", "more": "x"})
	require.NoError(t, err)
	assert.Equal(t, "{system} on {", got, "nothing in a value is read as a brace")

	_, err = l.phrase("pt", "what.nothing", nil)
	assert.ErrorContains(t, err, "what.nothing")
	_, err = l.phrase("pt", "asked_from", map[string]string{"browser": "secret of theirs"})
	require.ErrorContains(t, err, "{system}")
	assert.NotContains(t, err.Error(), "theirs")
}

func TestPhraseValues(t *testing.T) {
	t.Parallel()
	for _, key := range phrasesAsked() {
		assert.NotNil(t, phraseValues(key), key)
	}
	assert.Len(t, slices.Compact(slices.Sorted(slices.Values(phrasesAsked()))), len(phrasesAsked()), "each is asked for once")
	for key, want := range map[string][]string{
		"quoted":                  {"name"},
		"time":                    {"day", "month", "year", "hour", "minute"},
		"minutes.one":             {"count"},
		"days.few":                {"count"},
		"subject.code":            {"code", "subject"},
		"notice.sign_in_code":     {"product"},
		"notice.add_address_code": {"product", "account"},
		"notice.set_up_account":   {"product", "account", "tenant"},
		"notice.asked":            {"asked_from", "asked_at"},
		"notice.not_you":          {},
		"text.merge_code_text":    {"product"},
		"what.account_released":   {},
		"month.12":                {},
		"who.staff":               {},
		"minutes.some":            nil,
		"minutes":                 nil,
		"month.13":                nil,
		"notice.way_added":        nil,
		"text.sign_in_code":       nil,
		"browser.netscape":        nil,
		"":                        nil,
	} {
		assert.Equal(t, want, phraseValues(key), key)
	}
}
