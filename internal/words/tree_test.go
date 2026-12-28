package words

import (
	"maps"
	"path"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// treeRefused holds a tree with one broken file to be refused with an error that names that file and no other.
func treeRefused(t *testing.T, files fstest.MapFS, file string) error {
	t.Helper()
	l, err := read(files)
	require.Error(t, err, file)
	assert.Nil(t, l)
	assert.True(t, strings.HasPrefix(err.Error(), file+": "), err.Error())
	assert.Equal(t, 1, strings.Count(err.Error(), shipped+"/"), err.Error())
	return err
}

// A tree of words is read, and everything in it can be drawn. Then each file is broken in each way in turn, and the
// error says which one it is.
func TestATreeOfWordsGoesInAndComesOut(t *testing.T) {
	t.Parallel()
	l := testLibrary(t, "pt")
	for _, kind := range testKinds() {
		for _, language := range []string{English, "pt"} {
			w, ok := l.builtIn(kind, language)
			require.Equal(t, testShips(language, kind), ok, "%s in %s", kind, language)
			if !ok {
				assert.Zero(t, w)
				continue
			}
			assert.Equal(t, kind, w.Kind)
			assert.Equal(t, language, w.Language)
			require.NoError(t, Check(kind, w))

			fields, secret := exampleOf(kind, "", valuesNow)
			require.NoError(t, CheckFields(kind, fields, secret))
			drawn, err := l.valuesFor(kind, fields, secret, valuesLook(), language)
			require.NoError(t, err)
			for _, name := range testNamed(kind) {
				if values[name].form == asLink {
					assert.NotContains(t, drawn, name, kind)
				} else {
					assert.NotEmpty(t, drawn[name], "%s of %s", name, kind)
				}
			}
			for name, text := range drawn {
				assert.False(t, strings.ContainsAny(text, "{}"), "%s of %s: %s", name, kind, text)
			}
		}
	}

	for _, language := range []string{English, "pt"} {
		t.Run(language, func(t *testing.T) {
			t.Parallel()
			for _, kind := range testKinds() {
				if _, ok := l.builtIn(kind, language); !ok {
					continue
				}
				k, file := identity.Kinds[kind], fileOf(language, kind)
				for _, name := range testNamed(kind) {
					err := treeRefused(t, filesWith(t, file, "{"+name+"}", "it"), file)
					assert.ErrorContains(t, err, "{"+name+"}")
				}
				err := treeRefused(t, filesWith(t, file, "It works", "See example.com. It works"), file)
				assert.ErrorContains(t, err, "address")
				if k.Channel == "mail" {
					err = treeRefused(t, filesWith(t, file, "Subject: ", "Subject: Twice\nSubject: "), file)
					assert.ErrorContains(t, err, "twice")
				}
			}
			file := path.Join(shipped, language, phrasesFile)
			for line := range strings.Lines(testPhrases(language)) {
				key, _, isPhrase := strings.Cut(line, ": ")
				if !isPhrase {
					continue
				}
				err := treeRefused(t, filesWith(t, file, line, ""), file)
				assert.ErrorContains(t, err, "the phrase "+key+" is missing")
			}
		})
	}
}

// Whatever a person types into a name or a note comes out as text: no link, no line of its own but in a note, nothing
// that is not seen, and never so long that it pushes the words away.
func TestWhatAHumanTypedStaysText(t *testing.T) {
	t.Parallel()
	const mailbox = "alice@acme.example"
	typed := map[string]string{
		"the address of a page":    "https://example.com/pay, or example.com",
		"the address of a mailbox": mailbox,
		"a value in braces":        "{code}",
		"markup":                   "<a href=x>",
		"a header":                 "Acme\r\nBcc: " + mailbox,
		"a text that is turned":    "Acme \u202emoc.elpmaxe",
		"5,000 letters":            strings.Repeat("a", 5_000),
	}
	l := testLibrary(t)
	for _, kind := range testKinds() {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			fields, secret := exampleOf(kind, "", valuesNow)
			usual, err := l.valuesFor(kind, fields, secret, valuesLook(), English)
			require.NoError(t, err)
			for _, v := range ValuesOf(kind) {
				if v.form != asTyped && v.form != asWho {
					continue
				}
				for name, text := range typed {
					at := v.Name + ", " + name
					handed := maps.Clone(fields)
					handed[v.Name] = text
					require.NoError(t, CheckFields(kind, handed, secret), at)
					drawn, err := l.valuesFor(kind, handed, secret, valuesLook(), English)
					require.NoError(t, err, at)

					shown := drawn[v.Name]
					delete(drawn, v.Name)
					others := maps.Clone(usual)
					delete(others, v.Name)
					assert.Equal(t, others, drawn, at)

					switch {
					case v.Name == "name" && slices.Contains(strangers, kind):
						assert.Empty(t, shown, at)
						continue
					case v.form == asWho && text == mailbox:
						assert.Equal(t, mailbox, shown, "who did it is known by an address, and it can be copied")
						continue
					}
					assert.False(t, readsAsAddress(strings.ReplaceAll(shown, string(wordJoiner), " ")), "%s: %s", at, shown)
					seen := strings.ReplaceAll(shown, string(wordJoiner), "")
					assert.NotEmpty(t, seen, at)
					assert.Equal(t, visible(seen), seen, at)
					assert.Equal(t, v.Name == "note" && name == "a header", strings.ContainsFunc(seen, breaksLine), at)
					if v.quoted {
						seen = strings.TrimSuffix(strings.TrimPrefix(seen, "“"), "”")
					}
					assert.LessOrEqual(t, utf8.RuneCountInString(seen), v.longest, at)
					if name == "a value in braces" || name == "markup" {
						assert.Equal(t, text, seen, at)
					}
				}
			}
		})
	}
}
