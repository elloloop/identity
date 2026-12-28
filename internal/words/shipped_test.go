package words

import (
	"net/url"
	"regexp"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/html"

	"github.com/elloloop/identity/internal/identity"
)

// onAPhone are the characters of the plain alphabet of a text to a phone. One with any other character has room for
// 70 of them in a part, and one with these alone for 160.
const (
	onAPhone = "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?¡" +
		"ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà"
	onePart = 160
)

var (
	// shippedHost finds what reads as the name of a host.
	shippedHost = regexp.MustCompile(`(?i)[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}`)
	// shippedName finds a word with a capital inside a sentence, which in English is a name.
	shippedName = regexp.MustCompile(`[a-z,;}] \p{Lu}\p{L}*`)
)

// TestTheShippedWordsAreWhole reads what this repository ships as a server does when it starts, and draws every
// message of it as a person gets it.
func TestTheShippedWordsAreWhole(t *testing.T) {
	t.Parallel()
	l, err := Load()
	require.NoError(t, err)
	assert.Len(t, l.kinds[English], len(identity.Kinds), "English has every kind")

	look := projectWordsLook()
	for _, language := range l.Languages() {
		for kind, words := range l.kinds[language] {
			t.Run(language+"/"+kind, func(t *testing.T) {
				t.Parallel()
				fields, secret := exampleOf(kind, "", projectWordsNow)
				sh, err := l.sheetOf(kind, words, fields, secret, look, nil, false)
				require.NoError(t, err)
				if identity.Kinds[kind].Channel == "text" {
					shippedText(t, asPhone(sh, look.TextDomain, secret["code"]))
					return
				}
				shippedMail(t, sh)
			})
		}
	}

	t.Run("no words name anybody", func(t *testing.T) {
		t.Parallel()
		for kind, words := range l.kinds[English] {
			for _, text := range []string{words.Subject, words.Body, words.Button} {
				assert.Empty(t, shippedName.FindAllString(text, -1), kind)
			}
		}
		for key, text := range l.phrases[English] {
			group, _, _ := strings.Cut(key, ".")
			if group == "browser" || group == "system" || group == "month" || group == "time" {
				continue
			}
			assert.Empty(t, shippedName.FindAllString(text, -1), key)
		}
	})
}

// shippedText holds a text to a phone to what a phone and the reader of one need.
func shippedText(t *testing.T, text string) {
	t.Helper()
	assert.NotContains(t, text, "{")
	assert.NotContains(t, text, "}")
	assert.LessOrEqual(t, utf8.RuneCountInString(text), onePart, text)
	for _, r := range text {
		assert.Contains(t, onAPhone, string(r), text)
	}
	shippedHosts(t, text)
}

// shippedMail holds the two parts of a mail to say the same.
func shippedMail(t *testing.T, sh sheet) {
	t.Helper()
	plainPart := asPlain(sh)
	markup, err := asHTML(sh)
	require.NoError(t, err)
	page := shippedRead(t, markup)

	require.NotEmpty(t, sh.Subject)
	text, seen := shippedLine(sh.Subject+" "+plainPart), shippedLine(strings.Join(page.texts, ""))
	for _, part := range []string{text, seen} {
		assert.NotContains(t, part, "{")
		assert.NotContains(t, part, "}")
	}
	for _, said := range shippedSaid(sh) {
		assert.Contains(t, text, said, "in the text")
		assert.Contains(t, seen, said, "in the HTML")
	}
	// Nor does the HTML say anything the text leaves out. The dot between two parts of its foot says nothing.
	for _, shown := range page.texts {
		if strings.ContainsFunc(shown, unicode.IsLetter) {
			assert.Contains(t, text, strings.Trim(shippedLine(shown), "· "), "only in the HTML")
		}
	}

	shippedHosts(t, text)
	for _, link := range page.links {
		to, err := url.Parse(link)
		require.NoError(t, err)
		shippedHosts(t, to.Host+" "+to.Opaque)
	}
}

// shippedHosts holds every address in a text to be one of the example's.
func shippedHosts(t *testing.T, text string) {
	t.Helper()
	for _, host := range shippedHost.FindAllString(text, -1) {
		assert.True(t, strings.HasSuffix(host, ".example") || strings.HasSuffix("."+host, ".example.com"), host)
	}
}

// shippedSaid is every text a sheet has a reader read, each on one line.
func shippedSaid(sh sheet) []string {
	texts := []string{sh.Product}
	for _, l := range sh.Lines {
		texts = append(texts, l.Text)
	}
	if sh.Box != nil {
		texts = append(texts, sh.Box.Label, sh.Box.Name, sh.Box.Domain, sh.Box.NoteLabel, sh.Box.Help)
		texts = append(texts, sh.Box.Note...)
	}
	texts = append(texts, sh.Notices...)
	if sh.Report != nil {
		texts = append(texts, sh.Report.Text)
	}
	for _, a := range sh.Foot {
		texts = append(texts, a.Text)
	}
	said := texts[:0]
	for _, text := range texts {
		if text = shippedLine(text); text != "" {
			said = append(said, text)
		}
	}
	return said
}

// shippedLine is a text on one line, with one space where there were more.
func shippedLine(text string) string { return strings.Join(strings.Fields(text), " ") }

// shippedPage is what a page has a reader read, and every address it names.
type shippedPage struct{ texts, links []string }

func shippedRead(t *testing.T, markup string) shippedPage {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(markup))
	require.NoError(t, err)
	var page shippedPage
	for node := range doc.Descendants() {
		if node.Type == html.TextNode && node.Parent.Data != "style" {
			page.texts = append(page.texts, strings.TrimSuffix(node.Data, filler))
		}
		for _, attribute := range node.Attr {
			if attribute.Key == "href" || attribute.Key == "src" {
				page.links = append(page.links, attribute.Val)
			}
		}
	}
	return page
}
