package words

import (
	"slices"
	"strings"
)

// asPlain lays a sheet out as the text part of a mail. It says all the HTML says, in the same order, for whoever
// reads mail as text and for the programs that judge mail by it.
//
// Its lines are not wrapped: programs wrap them by the width of the screen.
func asPlain(sh sheet) string {
	var parts []string
	if sh.Test != "" {
		parts = append(parts, sh.Test)
	}
	for _, b := range blocksOf(sh.Lines) {
		switch {
		case b.Button != nil:
			parts = append(parts, wholeLink(*b.Button))
		case b.Code != "":
			parts = append(parts, b.Code)
		default:
			parts = append(parts, strings.Join(b.Lines, "\n"))
		}
	}
	if sh.Box != nil {
		parts = append(parts, boxAsPlain(*sh.Box)...)
	}
	if len(sh.Notices) > 0 {
		parts = append(parts, strings.Join(sh.Notices, "\n"))
	}
	if sh.Report != nil {
		parts = append(parts, wholeLink(*sh.Report))
	}
	// Mail programs know what follows this line as the foot, and leave it out of an answer.
	foot := []string{"-- "}
	for _, a := range sh.Foot {
		said := a.Text
		if !strings.Contains(said, a.Shown) {
			said += ": " + a.Shown
		}
		foot = append(foot, said)
	}
	return strings.Join(append(parts, strings.Join(foot, "\n")), "\n\n") + "\n"
}

// wholeLink writes a link on a line of its own, so that it can be copied.
func wholeLink(a anchor) string { return a.Text + ":\n" + a.Href }

// boxAsPlain writes the company's box, with the note as mail quotes what somebody else wrote.
func boxAsPlain(b box) []string {
	company := b.Label
	if b.Domain != "" {
		company += "\n" + b.Domain
	}
	parts := []string{company}
	if len(b.Note) > 0 {
		note := []string{b.NoteLabel}
		for _, row := range b.Note {
			note = append(note, strings.TrimRight("> "+row, " "))
		}
		parts = append(parts, strings.Join(note, "\n"))
	}
	if b.Help != "" {
		parts = append(parts, b.Help)
	}
	return parts
}

// asPhone writes a text message. The code is written so that a phone finds it: digits with nothing between them, and,
// where the project named its site, a last line that binds the code to that site, so the phone offers it nowhere else.
//
// That line has the form phones and browsers read, so not a character of it is translated and nothing follows it. A
// long text goes out in two parts and is never cut, as the code could be what is lost.
func asPhone(sh sheet, textDomain, code string) string {
	var said []string
	for _, l := range sh.Lines {
		if l.Is != lineGap {
			said = append(said, l.Text)
		}
	}
	text := strings.Join(said, " ")
	if !strings.Contains(text, sh.Product) { // Nobody gets a code from nobody.
		text = sh.Product + ": " + text
	}
	text = strings.Join(slices.Concat([]string{text}, sh.Notices), " ")
	if textDomain != "" {
		text += "\n@" + textDomain + " #" + code
	}
	return text
}
