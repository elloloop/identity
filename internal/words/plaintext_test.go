package words

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/identity"
)

func TestAsPlain(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		sheet sheet
		want  []string
	}{
		"a code": {
			sheet{
				Lines: []line{
					{Is: lineText, Text: "Here it is:"},
					{Is: lineGap},
					{Is: lineCode, Text: "123456"},
					{Is: lineGap},
					{Is: lineText, Text: "It works once."},
					{Is: lineText, Text: "It works for 10 minutes."},
				},
				Notices: []string{"It signs you in to Beta.", "Give it to nobody."},
				Foot: []anchor{
					{Text: "Beta"},
					{Text: "Help: help@example.com", Href: "mailto:help@example.com", Shown: "help@example.com"},
					{Text: "Terms", Href: "https://example.com/terms", Shown: "https://example.com/terms"},
				},
			},
			[]string{
				"Here it is:", "", "123456", "", "It works once.", "It works for 10 minutes.", "",
				"It signs you in to Beta.", "Give it to nobody.", "",
				"-- ", "Beta", "Help: help@example.com", "Terms: https://example.com/terms", "",
			},
		},
		"an invitation": {
			sheet{
				Lines: []line{
					{Is: lineText, Text: "Come and join."},
					{Is: lineGap},
					{Is: lineButton, Text: "Accept", Href: "https://app.example.com/tenant-invitation?token=one"},
				},
				Box: &box{
					Label: "About “Acme”", LogoURL: drawCompanyMark, Name: "“Acme”", Domain: "It has shown that acme.example is its own.",
					NoteLabel: "Dana Jones wrote:", Note: []string{"Welcome", "", "See you soon"}, Help: "Questions? The front desk",
				},
				Report: &anchor{Text: "You did not expect this", Href: "https://app.example.com/report-invitation?token=two"},
				Foot:   []anchor{{Text: "Beta"}},
			},
			[]string{
				"Come and join.", "", "Accept:", "https://app.example.com/tenant-invitation?token=one", "",
				"About “Acme”", "It has shown that acme.example is its own.", "",
				"Dana Jones wrote:", "> Welcome", ">", "> See you soon", "",
				"Questions? The front desk", "",
				"You did not expect this:", "https://app.example.com/report-invitation?token=two", "",
				"-- ", "Beta", "",
			},
		},
		"news about a company that is gone": {
			sheet{
				Lines: []line{{Is: lineText, Text: "Your place has ended."}},
				Box:   &box{Label: "About “Acme”", Name: "“Acme”"},
				Foot:  []anchor{{Text: "Beta"}},
			},
			[]string{"Your place has ended.", "", "About “Acme”", "", "-- ", "Beta", ""},
		},
		"a test": {
			sheet{
				Test:  "This is a test.",
				Lines: []line{{Is: lineText, Text: "Your place has ended."}},
				Foot:  []anchor{{Text: "Beta"}},
			},
			[]string{"This is a test.", "", "Your place has ended.", "", "-- ", "Beta", ""},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, strings.Join(c.want, "\n"), asPlain(c.sheet))
		})
	}

	l := testLibrary(t)
	for kind, k := range identity.Kinds {
		if k.Channel == "text" {
			continue
		}
		t.Run("every link of "+kind, func(t *testing.T) {
			t.Parallel()
			sh := drawSheet(t, l, kind, drawLook(), drawCompany())
			var addresses []string
			for _, b := range blocksOf(sh.Lines) {
				if b.Button != nil {
					addresses = append(addresses, b.Button.Href)
				}
			}
			if sh.Report != nil {
				addresses = append(addresses, sh.Report.Href)
			}
			for _, a := range sh.Foot[1:] {
				addresses = append(addresses, a.Shown)
			}
			text := asPlain(sh)
			for _, address := range addresses {
				assert.Equal(t, 1, strings.Count(text, address), address)
			}
			assert.NotContains(t, text, "\n\n\n")
			assert.NotContains(t, text, "\r")
		})
	}
}

func TestAsPhone(t *testing.T) {
	t.Parallel()
	code := line{Is: lineText, Text: "123456 is your code for Beta."}
	for name, c := range map[string]struct {
		lines      []line
		notices    []string
		textDomain string
		want       string
	}{
		"bound to the project's site": {
			[]line{code},
			[]string{"Give it to nobody."},
			"app.example.com",
			"123456 is your code for Beta. Give it to nobody.\n@app.example.com #123456",
		},
		"of a project that names no site": {
			[]line{code}, []string{"Give it to nobody."}, "", "123456 is your code for Beta. Give it to nobody.",
		},
		"of words that do not say whose code it is": {
			[]line{{Is: lineText, Text: "123456 is your code."}},
			[]string{"Type it in at Beta alone."},
			"",
			"Beta: 123456 is your code. Type it in at Beta alone.",
		},
		"on more lines than one": {
			[]line{code, {Is: lineGap}, {Is: lineText, Text: "It works for 10 minutes."}},
			nil, "",
			"123456 is your code for Beta. It works for 10 minutes.",
		},
		"of the code alone": {
			[]line{{Is: lineCode, Text: "123456"}}, nil, "app.example.com", "Beta: 123456\n@app.example.com #123456",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sh := sheet{Product: "Beta", Lines: c.lines, Notices: c.notices}
			assert.Equal(t, c.want, asPhone(sh, c.textDomain, "123456"))
		})
	}
}
