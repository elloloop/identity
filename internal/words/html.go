package words

import (
	"embed"
	"fmt"
	"html/template"
	"strings"
)

// layoutFile holds the one HTML every mail is drawn with. There is no other: a project changes words and a look, and
// never the markup.
//
//go:embed layout.html
var layoutFile embed.FS

// layout is parsed once. A layout that does not parse stops the server from starting, and the test of asHTML before.
var layout = template.Must(template.ParseFS(layoutFile, "layout.html"))

// filler stands behind the hidden preview. Without it a mailbox goes on with the text of the mail, and shows the code
// on a locked screen also where the project keeps it out of the subject. None of its characters is seen.
var filler = strings.Repeat("\u034f\u200c\u00a0", 120)

// mailPage is what the layout is run with.
type mailPage struct {
	Sheet     sheet
	Direction string
	Blocks    []block
	Filler    string
}

// asHTML lays a sheet out as the HTML part of a mail.
//
// The layout is one column of 480 pixels in tables, with its style on each element: many mail programs take no other.
// It loads nothing but the two marks, from hosts the project names, and nothing that tells who opened it. A program
// that shows no pictures shows the names in their place. Colours are given for every text and for what is behind it,
// so that a dark mode cannot make one vanish.
//
// Every value goes in as text and is escaped for its place, also colours and links. None is ever made a template.HTML,
// template.CSS or template.URL.
func asHTML(sh sheet) (string, error) {
	p := mailPage{Sheet: sh, Direction: "ltr", Blocks: blocksOf(sh.Lines), Filler: filler}
	if sh.RightToLeft {
		p.Direction = "rtl"
	}
	var b strings.Builder
	if err := layout.Execute(&b, p); err != nil {
		return "", fmt.Errorf("laying out a mail: %w", err)
	}
	return b.String(), nil
}
