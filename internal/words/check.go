package words

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// What the words of one message may be, in characters.
const (
	subjectMost  = 120
	bodyMost     = 2000
	textBodyMost = 300
	buttonMost   = 40
	helpMost     = 200
)

// Check refuses words that could not be sent, whoever wrote them: a project, or this repository. It says which rule
// they break, for the person who writes them.
//
// They must name every value their kind requires, and may name no other than ValuesOf. They hold no address of a page:
// the only links in a message are those a value puts there. Nor do they put a code in the subject. The drawing puts it
// there for every mail that has one, and a project that wants no code on a locked screen turns that off for all of
// them (ProjectLook.CodeInSubject).
func Check(kind string, w identity.Words) error {
	k, ok := identity.Kinds[kind]
	if !ok || w.Kind != "" && w.Kind != kind {
		return kindUnknown()
	}
	tag, err := tagOf(w.Language)
	if err != nil {
		return err
	}
	if tag != w.Language {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.LanguageUnknown,
			"language: its usual form is "+tag)
	}
	most := bodyMost
	if k.Channel == "text" {
		most = textBodyMost
		if w.Subject != "" {
			return refuseWords("subject", "a text to a phone has none")
		}
	} else if w.Subject == "" {
		return refuseWords("subject", "it is missing")
	}
	if err := checkLine("subject", w.Subject, subjectMost); err != nil {
		return err
	}
	if err := checkBody(w.Body, most); err != nil {
		return err
	}
	subject, err := piecesOf("subject", w.Subject)
	if err != nil {
		return err
	}
	body, err := piecesOf("body", w.Body)
	if err != nil {
		return err
	}
	if err := checkNamed(kind, subject, body); err != nil {
		return err
	}
	return checkButton(k, w.Button, times(body, "link") > 0)
}

// checkBody holds a body to its length and to what can be shown. Line breaks are part of it, and a tab is not.
func checkBody(body string, most int) error {
	if strings.TrimSpace(body) == "" {
		return refuseWords("body", "it is empty")
	}
	if strings.ContainsFunc(body, func(r rune) bool { return r != '\n' && breaksLine(r) }) || visible(body) != body {
		return refuseWords("body", "it holds a tab or another character that is not seen")
	}
	return checkLength("body", body, most)
}

// checkButton holds the text of the button to its rules. There is one exactly where the body has a place for it.
func checkButton(k identity.MessageKind, button string, hasPlace bool) error {
	switch {
	case button == "" && hasPlace:
		return refuseWords("button", "it is missing, and the body has a line for it with {link}")
	case button != "" && !hasPlace:
		return refuseWords("button", "the body has no line for it with {link}")
	}
	if err := checkLine("button", button, buttonMost); err != nil {
		return err
	}
	pieces, err := piecesOf("button", button)
	if err != nil {
		return err
	}
	for _, p := range pieces {
		if p.name != "" && p.name != "product" && (p.name != "tenant" || !slices.Contains(k.Required, "tenant")) {
			return refuseWords("button", "it cannot name {"+p.name+"}")
		}
	}
	return nil
}

// piece is a run of text, or the name of a value.
type piece struct {
	text string
	name string
}

// split cuts words into text and the values they name. Its pieces give the words back when they are joined.
//
// There is no way to write a brace as text: no message needs one, and a rule less is a mistake less.
func split(text string) ([]piece, error) {
	var pieces []piece
	for text != "" {
		at := strings.IndexAny(text, "{}")
		if at < 0 {
			return append(pieces, piece{text: text}), nil
		}
		if at > 0 {
			pieces = append(pieces, piece{text: text[:at]})
			text = text[at:]
		}
		name, rest, closed := strings.Cut(text[1:], "}")
		if text[0] == '}' || !closed || name == "" || strings.ContainsFunc(name, notInName) {
			return nil, fmt.Errorf("a value is written as {name}, and nothing else has braces: %q", beginning(text))
		}
		pieces = append(pieces, piece{name: name})
		text = rest
	}
	return pieces, nil
}

func notInName(r rune) bool { return r != '_' && (r < 'a' || r > 'z') }

// beginning returns the first 20 characters of a text, for an error that shows where it is.
func beginning(text string) string {
	runes := []rune(text)
	return string(runes[:min(len(runes), 20)])
}

// piecesOf splits one of a message's texts, and refuses it where it holds an address or where one would come out of a
// value and the text beside it.
func piecesOf(field, text string) ([]piece, error) {
	pieces, err := split(text)
	if err != nil {
		return nil, refuseWords(field, err.Error())
	}
	if readsAsAddress(filled(pieces)) {
		return nil, refuseWords(field, "it holds the address of a page or of a mailbox, or a value that becomes one")
	}
	return pieces, nil
}

// numbers are the values that are drawn as digits. A dot between two of them is part of a time or a date.
var numbers = []string{"day", "year", "hour", "minute", "count"}

// filled returns words with something in the place of each value that reads as what will stand there: a number, or a
// word. The values themselves do not say what the words would become, as some of them are addresses.
func filled(pieces []piece) string {
	var b strings.Builder
	for _, p := range pieces {
		switch {
		case p.name == "":
			b.WriteString(p.text)
		case slices.Contains(numbers, p.name):
			b.WriteString("1")
		default:
			b.WriteString("value")
		}
	}
	return b.String()
}

// times counts how often words name a value.
func times(pieces []piece, name string) int {
	n := 0
	for _, p := range pieces {
		if p.name == name {
			n++
		}
	}
	return n
}

// checkNamed holds what words name to what their kind may and must name.
//
// The subject is held to more than the body. A line of the body that names a value which is not there is left out, and
// a subject cannot be, so it names only what always is.
func checkNamed(kind string, subject, body []piece) error {
	required := identity.Kinds[kind].Required
	if err := checkKnown("subject", kind, subject); err != nil {
		return err
	}
	if err := checkKnown("body", kind, body); err != nil {
		return err
	}
	for _, p := range subject {
		if p.name == "" || p.name == "product" {
			continue
		}
		if values[p.name].secret() {
			return refuseWords("subject", "{"+p.name+"} stands in the body only")
		}
		if !slices.Contains(required, p.name) {
			return refuseWords("subject", "{"+p.name+"} may be missing, and a subject cannot be left out")
		}
	}
	for _, name := range required {
		if times(body, name) == 0 {
			return refuseWords("body", "it has to name {"+name+"}")
		}
	}
	for _, v := range ValuesOf(kind) {
		switch n := times(body, v.Name); {
		case (v.secret() || v.form == asPage) && n > 1:
			return refuseWords("body", "{"+v.Name+"} stands in it once")
		case v.form == asHost && n == 0:
			return refuseWords("body", "it has to name {"+v.Name+"}, as nobody checked the name of a program")
		}
	}
	lines := linesOf(body)
	for _, line := range lines {
		if err := checkPlaces(kind, line); err != nil {
			return err
		}
	}
	return checkStays(kind, lines)
}

// checkStays holds words to say each required value on a line that is never left out: one that names no value which may
// be missing. A mail to somebody without a name would else come without its code.
func checkStays(kind string, lines [][]piece) error {
	for _, name := range identity.Kinds[kind].Required {
		if !slices.ContainsFunc(lines, func(line []piece) bool {
			return times(line, name) > 0 && !slices.ContainsFunc(line, func(p piece) bool { return mayBeMissing(kind, p.name) })
		}) {
			return refuseWords("body", "{"+name+"} stands on a line with a value that may be missing, and is left out with it")
		}
	}
	return nil
}

// checkKnown refuses a name that a kind has no value for. It says which there are.
func checkKnown(field, kind string, pieces []piece) error {
	var known, shown []string
	for _, v := range ValuesOf(kind) {
		if v.Name != "note" {
			known = append(known, v.Name)
			shown = append(shown, "{"+v.Name+"}")
		}
	}
	for _, p := range pieces {
		switch {
		case p.name == "note":
			return refuseWords(field, "{note} is always shown in the company's box, so no words name it")
		case p.name != "" && !slices.Contains(known, p.name):
			return refuseWords(field, "there is no {"+beginning(p.name)+"} in this message, only "+strings.Join(shown, ", "))
		}
	}
	return nil
}

// checkPlaces holds one line of a body to what can be drawn. A link becomes a button, or the line that reports, so it
// has the line for itself. And a line is left out where the value it names is missing, so it names one such value.
func checkPlaces(kind string, line []piece) error {
	missing := ""
	for _, p := range line {
		if p.name == "" {
			continue
		}
		if values[p.name].form == asLink && len(line) > 1 {
			return refuseWords("body", "{"+p.name+"} stands on a line of its own")
		}
		if !mayBeMissing(kind, p.name) || p.name == missing {
			continue
		}
		if missing != "" {
			return refuseWords("body", "{"+missing+"} and {"+p.name+"} may both be missing, so each stands on its own line")
		}
		missing = p.name
	}
	return nil
}

// mayBeMissing says whether a line that names a value has to be ready to be left out. The product always has a name, a
// message always says when it was asked for and that a program proved no host, and whoever sends a code or a link says how
// long it works.
func mayBeMissing(kind, name string) bool {
	required := identity.Kinds[kind].Required
	switch name {
	case "", "product", "asked_at", "host":
		return false
	case "expires_in":
		return !slices.ContainsFunc(required, func(name string) bool { return values[name].secret() })
	}
	return !slices.Contains(required, name)
}

// linesOf returns the pieces of each line of a body. A line with nothing on it has none.
func linesOf(body []piece) [][]piece {
	lines := [][]piece{nil}
	for _, p := range body {
		if p.name != "" {
			lines[len(lines)-1] = append(lines[len(lines)-1], p)
			continue
		}
		for i, text := range strings.Split(p.text, "\n") {
			if i > 0 {
				lines = append(lines, nil)
			}
			if text != "" {
				lines[len(lines)-1] = append(lines[len(lines)-1], piece{text: text})
			}
		}
	}
	return lines
}

// checkLine refuses a text that is not one plain line of at most so many characters. An empty text passes: whether one
// must be there is for whoever asks.
func checkLine(field, text string, most int) error {
	switch {
	case strings.ContainsFunc(text, breaksLine):
		return refuseWords(field, "it is one line, without tabs")
	case visible(text) != text:
		return refuseWords(field, "it holds a character that is not seen")
	case strings.TrimSpace(text) != text:
		return refuseWords(field, "it begins or ends with a space")
	}
	return checkLength(field, text, most)
}

// breaksLine says whether a character ends a line or is a tab.
func breaksLine(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Zl, unicode.Zp)
}

// checkLength counts characters and not bytes, so a text may be as long in one script as in another.
func checkLength(field, text string, most int) error {
	if utf8.RuneCountInString(text) > most {
		return refuseWords(field, "at most "+strconv.Itoa(most)+" characters")
	}
	return nil
}

// refuseWords says which rule a text breaks.
func refuseWords(field, rule string) error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.WordsRefused, field+": "+rule)
}
