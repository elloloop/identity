package words

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// englishNow is the moment the messages of these tests are asked for at.
const englishNow = int64(1_767_276_000_000)

// englishLook is a product with a name, a place to ask for help and an address its links open on.
func englishLook() identity.ProjectLook {
	return identity.ProjectLook{
		Name: "Example", Support: "help@example.com", LinkBase: "https://app.example.com",
	}
}

// englishKinds are the kinds of one group, in the order of the list.
func englishKinds(t *testing.T, group string) []string {
	t.Helper()
	at := slices.IndexFunc(Groups, func(g Group) bool { return g.ID == group })
	require.GreaterOrEqual(t, at, 0, "no group %s", group)
	return Groups[at].Kinds
}

// englishWords reads the file of one kind by itself, and holds it to the rules of all words.
func englishWords(t *testing.T, kind string) identity.Words {
	t.Helper()
	text, err := builtin.ReadFile("builtin/" + English + "/" + kind + ".txt")
	require.NoError(t, err)
	w, err := parseWords(kind, English, string(text))
	require.NoError(t, err)
	require.NoError(t, Check(kind, w))
	return w
}

// englishPhrases is a library that has the phrases of the file, and no words of any kind.
func englishPhrases(t *testing.T) *Library {
	t.Helper()
	text, err := builtin.ReadFile("builtin/" + English + "/phrases.txt")
	require.NoError(t, err)
	phrases, err := parsePhrases(string(text))
	require.NoError(t, err)
	return &Library{
		kinds:   map[string]map[string]identity.Words{English: {}},
		phrases: map[string]map[string]string{English: phrases},
	}
}

// englishRequired keeps of the fields of an example those without which the kind is not sent.
func englishRequired(kind string, fields map[string]string) map[string]string {
	kept := make(map[string]string)
	for _, name := range identity.Kinds[kind].Required {
		if given, ok := fields[name]; ok {
			kept[name] = given
		}
	}
	return kept
}

// englishText is all the lines of a sheet that hold text.
func englishText(sh sheet) string {
	var said []string
	for _, l := range sh.Lines {
		if l.Is == lineText {
			said = append(said, l.Text)
		}
	}
	return strings.Join(said, "\n")
}

// englishNews draws news twice, with every value and with the required ones alone, and holds both to what no news may
// break. It returns the two.
func englishNews(t *testing.T, l *Library, w identity.Words, fields map[string]string) (full, bare sheet) {
	t.Helper()
	look := englishLook()
	full, err := l.sheetOf(w.Kind, w, fields, nil, look, nil, false)
	require.NoError(t, err)

	look.Support = ""
	required := englishRequired(w.Kind, fields)
	bare, err = l.sheetOf(w.Kind, w, required, nil, look, nil, false)
	require.NoError(t, err)

	for name, sh := range map[string]sheet{"every value": full, "the required ones": bare} {
		assert.NotContains(t, sh.Subject+englishText(sh), "{", name)
		assert.NotContains(t, sh.Subject+englishText(sh), "}", name)
		require.NotEmpty(t, sh.Lines, name)
		assert.NotEqual(t, lineGap, sh.Lines[0].Is, "%s: it begins with a gap", name)
		assert.NotEqual(t, lineGap, sh.Lines[len(sh.Lines)-1].Is, "%s: it ends with a gap", name)
		for i, row := range sh.Lines {
			assert.False(t, strings.HasSuffix(strings.TrimSpace(row.Text), ":"), "%s: nothing after %q", name, row.Text)
			assert.False(t, i > 0 && row.Is == lineGap && sh.Lines[i-1].Is == lineGap, "%s: two gaps in a row", name)
		}
	}

	// With a name there is a greeting and a gap. What happened comes next, and is there without a name as well.
	require.Greater(t, len(full.Lines), 2)
	assert.Contains(t, full.Lines[0].Text, fields["name"])
	assert.Equal(t, full.Lines[2].Text, bare.Lines[0].Text, "what happened is said with the required values alone")

	vals, err := l.valuesFor(w.Kind, required, nil, look, English)
	require.NoError(t, err)
	for name := range required {
		assert.Contains(t, englishText(full), vals[name], name)
		assert.Contains(t, englishText(bare), vals[name], name)
	}
	return full, bare
}

// TestEnglishWordsOfCodes holds the words of codes and links, and every phrase, to what a person has to learn from
// them: what a code is for, and who invites.
func TestEnglishWordsOfCodes(t *testing.T) {
	t.Parallel()

	for _, kind := range englishKinds(t, "codes") {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			w := englishWords(t, kind)
			fields, secret := exampleOf(kind, "Acme", englishNow)
			sh, err := englishPhrases(t).sheetOf(kind, w, fields, secret, englishLook(), nil, false)
			require.NoError(t, err)
			assert.NotContains(t, sh.Subject+englishText(sh), "{")
			assert.NotContains(t, sh.Subject+englishText(sh), "}")
		})
	}

	t.Run("what a code is for is said first, and is never the same", func(t *testing.T) {
		t.Parallel()
		l := englishPhrases(t)
		notices, subjects := make(map[string]string), make(map[string]string)
		for _, kind := range []string{"sign_in_code", "add_address_code", "merge_code"} {
			fields, secret := exampleOf(kind, "Acme", englishNow)
			vals, err := l.valuesFor(kind, fields, secret, englishLook(), English)
			require.NoError(t, err)
			said, err := l.noticesOf(kind, English, vals)
			require.NoError(t, err)
			require.NotEmpty(t, said, kind)
			subject := englishWords(t, kind).Subject
			assert.Empty(t, notices[said[0]], "%s says what another kind says", kind)
			assert.Empty(t, subjects[subject], "%s has the subject of another kind", kind)
			notices[said[0]], subjects[subject] = kind, kind
		}
	})

	t.Run("a text fits one part", func(t *testing.T) {
		t.Parallel()
		l := englishPhrases(t)
		look := englishLook()
		look.Name = strings.Repeat("N", 20)
		site := strings.Repeat("s", 12) + ".example"
		require.Len(t, site, 20)
		// These stand in ASCII, but a phone's plain alphabet writes them as two characters or not at all.
		const notPlain = "[\\]^{|}~`"
		for _, kind := range []string{"sign_in_code_text", "add_phone_code_text", "merge_code_text"} {
			fields, secret := exampleOf(kind, "", englishNow)
			sh, err := l.sheetOf(kind, englishWords(t, kind), fields, secret, look, nil, false)
			require.NoError(t, err, kind)
			text := asPhone(sh, site, secret["code"])
			assert.LessOrEqual(t, len(text), 160, "%s: %s", kind, text)
			assert.False(t, strings.ContainsFunc(text, func(r rune) bool {
				return r > '~' || strings.ContainsRune(notPlain, r)
			}), "%s is not in the plain alphabet of phones: %s", kind, text)
			assert.Contains(t, text, look.Name, kind)
			assert.True(t, strings.HasPrefix(text, secret["code"]+" "), "%s: the code comes first", kind)
		}
	})

	t.Run("every phrase that is asked for is there, and no other", func(t *testing.T) {
		t.Parallel()
		phrases := englishPhrases(t).phrases[English]
		there := make([]string, 0, len(phrases))
		for key, text := range phrases {
			there = append(there, key)
			assert.False(t, readsAsAddress(text), "%s reads as an address", key)
			pieces, err := split(text)
			require.NoError(t, err, key)
			for _, p := range pieces {
				if p.name != "" {
					assert.Contains(t, phraseValues(key), p.name, key)
				}
			}
		}
		assert.ElementsMatch(t, phrasesAsked(), there)
	})

	t.Run("an invitation says who invites and to what", func(t *testing.T) {
		t.Parallel()
		const kind = "invitation"
		fields, secret := exampleOf(kind, "Acme", englishNow)
		sh, err := englishPhrases(t).sheetOf(kind, englishWords(t, kind), fields, secret, englishLook(), nil, false)
		require.NoError(t, err)

		said := englishText(sh)
		assert.Contains(t, said, fields["inviter"])
		assert.Contains(t, said, fields["inviter_address"])
		assert.Contains(t, said, "Acme")
		assert.Contains(t, sh.Subject, "Acme")

		at := slices.IndexFunc(sh.Lines, func(l line) bool { return l.Is == lineButton })
		require.GreaterOrEqual(t, at, 0, "no button")
		assert.True(t, strings.HasPrefix(sh.Lines[at].Href, "https://app.example.com/"+pages[kind]+"?"), sh.Lines[at].Href)
		assert.NotEmpty(t, sh.Lines[at].Text)
		require.NotNil(t, sh.Report)
		assert.True(t, strings.HasPrefix(sh.Report.Href, "https://app.example.com/"+reportPage+"?"), sh.Report.Href)
		assert.NotEmpty(t, sh.Report.Text)
	})
}
