package words

import (
	"path"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// testLibrary makes the built-in words that the tests of this package draw with, so that none of them waits for the
// words that ship or breaks with them. Each language has every phrase, and the kinds that testShips says.
func testLibrary(t *testing.T, languages ...string) *Library {
	t.Helper()
	l, err := read(testTree(languages...))
	require.NoError(t, err)
	return l
}

// testTree makes the files of such a library. Every text in another language than English begins with its tag.
func testTree(languages ...string) fstest.MapFS {
	files := fstest.MapFS{}
	for _, language := range append([]string{English}, languages...) {
		files[path.Join("builtin", language, "phrases.txt")] = &fstest.MapFile{Data: []byte(testPhrases(language))}
		for _, kind := range testKinds() {
			if testShips(language, kind) {
				files[path.Join("builtin", language, kind+".txt")] = &fstest.MapFile{Data: []byte(testWords(language, kind))}
			}
		}
	}
	return files
}

// testShips says whether such a library has the words of a kind in a language. English has every one, and any other
// language leaves a kind of each group out.
func testShips(language, kind string) bool {
	leftOut := []string{"merge_code_text", "way_removed", "place_paused", "member_left"}
	return language == English || !slices.Contains(leftOut, kind)
}

// testKinds are every kind, in the order of the groups.
func testKinds() []string {
	var kinds []string
	for _, group := range Groups {
		kinds = append(kinds, group.Kinds...)
	}
	return kinds
}

// testNamed are the values that the words of a kind always name: the ones it requires, and the host of a program.
func testNamed(kind string) []string {
	named := slices.Clone(identity.Kinds[kind].Required)
	for _, v := range ValuesOf(kind) {
		if v.form == asHost {
			named = append(named, v.Name)
		}
	}
	return named
}

// testMark is what the texts of a language begin with.
func testMark(language string) string {
	if language == English {
		return ""
	}
	return language + " "
}

// testWords writes the file of a kind: its name in the subject, a greeting, each value it always names in a paragraph of
// its own, and how long it works.
func testWords(language, kind string) string {
	k, mark := identity.Kinds[kind], testMark(language)
	if k.Channel == "text" {
		return "\n" + mark + "{code} is your code for {product}. It works for {expires_in}.\n"
	}
	head := []string{"# For whoever translates.", "Subject: " + mark + strings.ReplaceAll(kind, "_", " ") + " in {product}"}
	body := []string{mark + "Hello {name},"}
	if slices.Contains(k.Required, "link") {
		head = append(head, "Button: "+mark+"Open it")
	}
	for _, name := range testNamed(kind) {
		if values[name].secret() {
			body = append(body, "{"+name+"}")
		} else {
			body = append(body, mark+"The "+strings.ReplaceAll(name, "_", " ")+" is {"+name+"}")
		}
	}
	body = append(body, mark+"It works for {expires_in}.")
	return strings.Join(head, "\n") + "\n\n" + strings.Join(body, "\n\n") + "\n"
}

// testPhrases writes the file of the phrases. The ones that write a value read as they would in a message. Every other
// one is its key in words, and then the values it may name.
func testPhrases(language string) string {
	said := map[string]string{
		"quoted": "“{name}”", "time": "{day} {month} {year} at {hour}:{minute} UTC",
		"asked_from": "{browser} on {system}", "asked_from.unknown": "an unknown browser",
		"minutes.one": "{count} minute", "minutes.other": "{count} minutes",
		"hours.one": "{count} hour", "hours.other": "{count} hours",
		"days.one": "{count} day", "days.other": "{count} days",
		"subject.code": "{code} {subject}", "subject.test": "Test: {subject}",
		"who.staff": "the product's staff",
	}
	var file strings.Builder
	file.WriteString("# One phrase on a line.\n\n")
	for _, key := range phrasesAsked() {
		text, ok := said[key]
		if month, found := strings.CutPrefix(key, "month."); found {
			at, err := time.Parse("1", month)
			if err != nil {
				panic(err)
			}
			text, ok = at.Month().String(), true
		}
		if !ok {
			all := []string{strings.NewReplacer("_", " ", ".", " ").Replace(key)}
			for _, name := range phraseValues(key) {
				all = append(all, "{"+name+"}")
			}
			text = strings.Join(all, " ")
		}
		file.WriteString(key + ": " + testMark(language) + text + "\n")
	}
	return file.String()
}
