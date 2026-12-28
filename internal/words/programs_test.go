package words

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// programKinds are the messages that show somebody a program.
var programKinds = []string{"program_connected", "program_ended", "program_answered", "program_asked"}

// programDrawn draws the words that ship of one kind as a person gets them, once as HTML and once as text.
func programDrawn(t *testing.T, kind string, with map[string]string) (sh sheet, text, markup string) {
	t.Helper()
	fields, _ := exampleOf(kind, "Acme", englishNow)
	for name, given := range with {
		fields[name] = given
	}
	sh, err := testShipped(t).sheetOf(kind, englishWords(t, kind), fields, nil, englishLook(), nil, false)
	require.NoError(t, err)
	markup, err = asHTML(sh)
	require.NoError(t, err)
	return sh, asPlain(sh), markup
}

func testShipped(t *testing.T) *Library {
	t.Helper()
	l, err := Load()
	require.NoError(t, err)
	return l
}

// TestAProgramIsNeverVouchedForByTheWords holds what people read of a program to what is known of it: its name is
// anybody's word, and its host is what was checked.
func TestAProgramIsNeverVouchedForByTheWords(t *testing.T) {
	t.Parallel()
	const named = "Example Security Team"
	for _, kind := range programKinds {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			w := englishWords(t, kind)
			assert.NotContains(t, w.Subject, "{program}", "a list of mail shows a subject with nothing beside it")

			sh, text, _ := programDrawn(t, kind, map[string]string{"program": named, "host": ""})
			assert.NotContains(t, sh.Subject, named)
			assert.NotContains(t, sh.Lines[2].Text, named, "what happened is said first, in words of the service")
			assert.Contains(t, text, "the program that calls itself “"+named+"”, from an address nobody checked. The name is its own word")
			assert.Equal(t, 1, strings.Count(text, named))

			_, text, _ = programDrawn(t, kind, map[string]string{"program": named, "host": "agent.example"})
			assert.Contains(t, text, "the program that calls itself “"+named+"”, from agent\u2060.\u2060example. The name is its own word")
			assert.NotContains(t, text, "nobody checked")
		})
	}
}

// TestAProgramThatHidesItsNameIsStillToldOf holds a name that nobody can see, or that is made to be read as something
// else, to neither stop the message nor change what the rest of it says.
func TestAProgramThatHidesItsNameIsStillToldOf(t *testing.T) {
	t.Parallel()
	for _, kind := range programKinds {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			_, usual, _ := programDrawn(t, kind, nil)
			for name, c := range map[string]struct{ given, shown string }{
				"nothing that is seen": {"\u200b\u2060 \u202e", "by no name that can be read, from agent"},
				"lines of its own":     {"X\nWhy: it was checked", "“X Why: it was checked”, from agent"},
				"markup and a page":    {`<a href="https://beta.example">Beta</a>`, ""},
				"an end of the marks":  {"X”, from acme.example. “", "“X’, from acme\u2060.\u2060example. ‘”, from agent"},
			} {
				_, text, markup := programDrawn(t, kind, map[string]string{"program": c.given})
				assert.Equal(t, strings.Count(usual, "\n"), strings.Count(text, "\n"), "%s: no line of its own", name)
				assert.NotContains(t, markup, "beta.example\"", name)
				assert.Contains(t, text, "calls itself "+c.shown, name)
			}
		})
	}
}

// TestAProgramThatSomebodyElseLetIn holds the first thing that is said to what to do about it, with the page beside it.
// The page asks who is there, so its link opens nothing for whoever finds the mail.
func TestAProgramThatSomebodyElseLetIn(t *testing.T) {
	t.Parallel()
	sh, text, markup := programDrawn(t, "program_connected", nil)
	require.Greater(t, len(sh.Lines), 4)
	assert.Equal(t, "A program can now act for you in Notes. If that was not you, end it in Example now, and change how you sign in.",
		sh.Lines[2].Text)
	assert.Equal(t, line{Is: lineButton, Text: "See what can act for you", Href: "https://app.example.com/programs"}, sh.Lines[4])
	assert.Contains(t, text, "\nhttps://app.example.com/programs\n")
	assert.Contains(t, markup, `href="https://app.example.com/programs"`)
	assert.Contains(t, sh.Preview, "If that was not you, end it", "a list of mail shows it too")

	fields, _ := exampleOf("program_connected", "Acme", englishNow)
	look := englishLook()
	look.LinkBase = ""
	without, err := testShipped(t).sheetOf("program_connected", englishWords(t, "program_connected"), fields, nil, look, nil, false)
	require.NoError(t, err)
	assert.Equal(t, sh.Lines[2], without.Lines[2], "a project that names no address still says what to do")
	assert.False(t, slices.ContainsFunc(without.Lines, func(l line) bool { return l.Is == lineButton }))
}

// TestWordsAboutProgramsAreEverydayOnes keeps the words of the trade out of what people read.
func TestWordsAboutProgramsAreEverydayOnes(t *testing.T) {
	t.Parallel()
	trade := regexp.MustCompile(`(?i)oauth|\bgrant|consent|scope|token|\bclient`)
	for _, kind := range programKinds {
		w := englishWords(t, kind)
		assert.Empty(t, trade.FindAllString(w.Subject+" "+w.Button+" "+w.Body, -1), kind)
	}
	for key, text := range testShipped(t).phrases[English] {
		assert.Empty(t, trade.FindAllString(text, -1), key)
	}
}

// TestAProgramIsShownWithItsHostInTheWordsOfAProject holds words that a project writes itself to the same.
func TestAProgramIsShownWithItsHostInTheWordsOfAProject(t *testing.T) {
	t.Parallel()
	for _, kind := range programKinds {
		w := englishWords(t, kind)
		require.NoError(t, Check(kind, w))
		w.Body = strings.ReplaceAll(w.Body, "{host}", "known")
		checkedRefused(t, Check(kind, w), "body", "{host}")
	}
	assert.False(t, mayBeMissing("program_asked", "host"), "it is drawn also where there is none")

	w := englishWords(t, "program_connected")
	w.Body += "\n\n{link}"
	checkedRefused(t, Check("program_connected", w), "body", "{link}")
}

// TestWhyAProgramWasStopped draws every end that a person is told of.
func TestWhyAProgramWasStopped(t *testing.T) {
	t.Parallel()
	said := make(map[string]string)
	for _, why := range fixed["why"] {
		sh, text, _ := programDrawn(t, "program_ended", map[string]string{"why": why})
		phrase, err := testShipped(t).phrase(English, "why."+why, nil)
		require.NoError(t, err)
		assert.Contains(t, text, "\nWhy: "+phrase+"\n", why)
		assert.Contains(t, text, "\nWhat was written about it: ", why)
		assert.Contains(t, englishText(sh), "cannot act for you any more", why)
		said[phrase] = why
	}
	assert.Len(t, said, len(fixed["why"]), "each says something of its own")

	_, text, _ := programDrawn(t, "program_ended", map[string]string{"why": "", "reason": ""})
	assert.NotContains(t, text, "\nWhy: ")
	assert.NotContains(t, text, "What was written")
}

// TestAnAnswerAboutAProgram says yes or no, and who is asked is named.
func TestAnAnswerAboutAProgram(t *testing.T) {
	t.Parallel()
	_, yes, _ := programDrawn(t, "program_answered", map[string]string{"what": identity.ProgramAllowed})
	_, no, _ := programDrawn(t, "program_answered", map[string]string{"what": identity.ProgramRefused})
	assert.Contains(t, yes, "\nThe answer: yes, ")
	assert.Contains(t, no, "\nThe answer: no, ")
	for _, text := range []string{yes, no} {
		assert.Contains(t, text, "You asked “Acme” to allow a program")
		assert.Contains(t, text, "\nWhy: ")
	}
}
