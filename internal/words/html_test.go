package words

import (
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/html"

	"github.com/elloloop/identity/internal/identity"
)

// drawPage is what a mail program finds in the HTML of a mail, each in the order it stands there.
type drawPage struct {
	// tags are the elements, each where it begins and, with a slash, where it ends.
	tags []string
	// texts are what stands in the body, without the spaces and dots between them.
	texts []string
	// links lead somewhere when pressed. marks are loaded when the mail is opened, and alts stand in for them.
	links, marks, alts []string
	classes            []string
	// uncoloured are the elements with a colour for their text that no dark mode finds by a class.
	uncoloured []string
	style      string
}

// drawRead reads one. It holds each element to be closed in its turn, as the parser of a mail program guesses where one
// is not, and each program guesses in another way.
func drawRead(t *testing.T, markup string) drawPage {
	t.Helper()
	var page drawPage
	var open []string
	z := html.NewTokenizer(strings.NewReader(markup))
	for kind := z.Next(); kind != html.ErrorToken; kind = z.Next() {
		token := z.Token()
		switch kind {
		case html.StartTagToken:
			page.opened(token)
			if !slices.Contains([]string{"meta", "br", "img"}, token.Data) {
				open = append(open, token.Data)
			}
		case html.EndTagToken:
			require.NotEmpty(t, open, token.Data)
			require.Equal(t, open[len(open)-1], token.Data)
			open = open[:len(open)-1]
			page.tags = append(page.tags, "/"+token.Data)
		case html.TextToken:
			text := strings.Trim(token.Data, "· \n\u00a0")
			switch {
			case slices.Contains(open, "style"):
				page.style += token.Data
			case slices.Contains(open, "body") && text != "":
				page.texts = append(page.texts, text)
			}
		}
	}
	require.ErrorIs(t, z.Err(), io.EOF)
	require.Empty(t, open)
	return page
}

func (p *drawPage) opened(token html.Token) {
	p.tags = append(p.tags, token.Data)
	given := make(map[string]string)
	for _, a := range token.Attr {
		given[a.Key] = a.Val
		switch a.Key {
		case "href":
			p.links = append(p.links, a.Val)
		case "src":
			p.marks = append(p.marks, a.Val)
		case "alt":
			p.alts = append(p.alts, a.Val)
		case "class":
			p.classes = append(p.classes, strings.Fields(a.Val)...)
		}
	}
	if given["class"] == "" && strings.Contains(given["style"], ";color:") {
		p.uncoloured = append(p.uncoloured, token.Data)
	}
}

// drawSeen is what the page of a sheet should hold.
func drawSeen(sh sheet) drawPage {
	var page drawPage
	say := func(texts ...string) {
		for _, text := range texts {
			if text != "" {
				page.texts = append(page.texts, text)
			}
		}
	}
	mark := func(address, name string) {
		if address != "" {
			page.marks, page.alts = append(page.marks, address), append(page.alts, name)
		}
	}
	say(strings.TrimSuffix(sh.Preview+filler, "\u00a0"), sh.Test)
	mark(sh.LogoURL, sh.Product)
	if sh.LogoURL == "" {
		say(sh.Product)
	}
	say(sh.Heading)
	for _, b := range blocksOf(sh.Lines) {
		if b.Button != nil {
			say(b.Button.Text, b.Button.Shown)
			page.links = append(page.links, b.Button.Href, b.Button.Href)
			page.uncoloured = append(page.uncoloured, "a")
		}
		say(b.Code)
		say(b.Lines...)
	}
	if sh.Box != nil {
		mark(sh.Box.LogoURL, sh.Box.Name)
		say(sh.Box.Label, sh.Box.Domain, sh.Box.NoteLabel)
		say(sh.Box.Note...)
		say(sh.Box.Help)
	}
	say(sh.Notices...)
	if sh.Report != nil {
		say(sh.Report.Text)
		page.links = append(page.links, sh.Report.Href)
	}
	for _, a := range sh.Foot {
		say(a.Text)
		if a.Href != "" {
			page.links = append(page.links, a.Href)
		}
	}
	return page
}

func TestAsHTML(t *testing.T) {
	t.Parallel()
	l := testLibrary(t)
	kinds := []string{
		"html", "head", "meta", "title", "style", "body", "div", "table", "tr", "td", "p", "h1", "a", "img", "br", "blockquote",
	}

	for kind, k := range identity.Kinds {
		if k.Channel == "text" {
			continue
		}
		for name, look := range map[string]identity.ProjectLook{
			"": drawLook(), " of a project that set little": {Name: "Beta", LinkBase: "https://app.example.com"}, //nolint:gocritic // It is the end of a test's name.
		} {
			t.Run(kind+name, func(t *testing.T) {
				t.Parallel()
				sh := drawSheet(t, l, kind, look, drawCompany())
				sh.Test = "This is a test."
				markup, err := asHTML(sh)
				require.NoError(t, err)
				assert.True(t, strings.HasPrefix(markup, `<!DOCTYPE html>`))
				assert.Contains(t, markup, `<html lang="en" dir="ltr">`)

				page, want := drawRead(t, markup), drawSeen(sh)
				assert.Equal(t, want.texts, page.texts, "all the sheet says, in its order, and nothing else")
				assert.Equal(t, want.links, page.links)
				assert.Equal(t, want.marks, page.marks)
				assert.Equal(t, want.alts, page.alts, "a mark that is not shown leaves the name")
				assert.Equal(t, want.uncoloured, page.uncoloured, "only a button keeps its colours in the dark")

				for _, tag := range page.tags {
					assert.Contains(t, kinds, strings.TrimPrefix(tag, "/"))
				}
				for _, class := range page.classes {
					assert.Contains(t, page.style, "\n."+class+" {", "in the dark mode of a system")
					assert.Contains(t, page.style, "] ."+class+" {", "in the dark mode of a mail program")
				}
				assert.NotContains(t, markup, "url(")
				assert.NotContains(t, markup, "@import")
				assert.NotContains(t, markup, "ZgotmplZ", "the template took every value for its place")
				// Large mailboxes cut a mail that is longer than 102 kB, and drop a style sheet longer than 8192 characters.
				assert.Less(t, len(markup), 100_000)
				assert.Less(t, len(page.style), 8192)
			})
		}
	}

	t.Run("in a language that is written from right to left", func(t *testing.T) {
		t.Parallel()
		sh := drawSheet(t, l, "invitation", drawLook(), drawCompany())
		sh.Language, sh.RightToLeft = "ar", true
		sh.Lines = append(sh.Lines, line{Is: lineCode, Text: "123456"})
		markup, err := asHTML(sh)
		require.NoError(t, err)
		assert.Contains(t, markup, `<html lang="ar" dir="rtl">`)
		assert.Contains(t, markup, `<div class="page" lang="ar" dir="rtl"`, "mail programs drop the html element")
		assert.Contains(t, markup, "border-right:3px")
		assert.NotContains(t, markup, "border-left:3px")
		assert.Regexp(t, `<td [^>]*dir="ltr"[^>]*>123456</td>`, markup, "a code is read from left to right")
	})

	t.Run("in the project's colour, and in none", func(t *testing.T) {
		t.Parallel()
		for colour, button := range map[string]string{"#1a3c8c": "#1a3c8c", "": "#111827"} {
			look := drawLook()
			look.Color = colour
			markup, err := asHTML(drawSheet(t, l, "invitation", look, nil))
			require.NoError(t, err)
			assert.Regexp(t, `<a [^>]*background-color:`+button+`;[^>]*;color:#ffffff;[^>]*>Open it</a>`, markup)
		}
	})

	t.Run("a link keeps all of its address", func(t *testing.T) {
		t.Parallel()
		link := linkTo("https://app.example.com", "sign-in", "a+b/c=", "https://app.example.com/?q=ü&n=1")
		sh := sheet{Lines: []line{{Is: lineButton, Text: "Open it", Href: link}}, Foot: []anchor{{Text: "Beta"}}}
		markup, err := asHTML(sh)
		require.NoError(t, err)
		assert.Equal(t, []string{link, link}, drawRead(t, markup).links)
	})
}

func TestAsHTMLKeepsTypedTextText(t *testing.T) {
	t.Parallel()
	l := testLibrary(t)
	w, _ := l.builtIn("invitation", English)

	// Everything somebody else than us wrote is the same text here.
	drawTyped := func(t *testing.T, typed string) (page drawPage, markup, text string) {
		t.Helper()
		fields, secret := exampleOf("invitation", typed, valuesNow)
		fields["inviter"], fields["note"] = typed, typed
		company := drawCompany()
		company.Name, company.Help = typed, typed
		sh, err := l.sheetOf("invitation", w, fields, secret, drawLook(), company, false)
		require.NoError(t, err)
		markup, err = asHTML(sh)
		require.NoError(t, err)
		return drawRead(t, markup), markup, asPlain(sh)
	}
	harmless, _, _ := drawTyped(t, "Acme")

	for _, typed := range []string{
		"<b>x</b>", "</table><h1>x", "&lt;b&gt;", `x" onload="x`, "{{.Sheet.Product}}", "{link}", "<!-- x", "<style>*{}</style>",
		`<a href="https://evil.example/x">here</a>`, "evil.example", "bob@evil.example",
	} {
		t.Run(typed, func(t *testing.T) {
			t.Parallel()
			page, markup, text := drawTyped(t, typed)
			assert.Equal(t, harmless.tags, page.tags)
			assert.Equal(t, harmless.links, page.links)
			assert.Equal(t, harmless.marks, page.marks)

			said := make([]string, len(page.texts))
			for i, shown := range page.texts {
				said[i] = strings.ReplaceAll(shown, string(wordJoiner), "")
			}
			assert.Contains(t, said, typed, "the note reads as it was typed")
			assert.NotContains(t, markup+text, "evil.example", "no mail program finds an address in it")
		})
	}
}
