package words

import (
	"cmp"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/elloloop/identity/internal/identity"
)

const (
	// subjectShownMost is the most characters of a subject line with every value in it. A company's name may be long,
	// and no mailbox shows more.
	subjectShownMost = 200
	// previewEnough is how many characters fill the line a mailbox shows beside the subject.
	previewEnough = 100
)

// sheet is one message with every value in its place, before it is laid out. The HTML, the text beside it and a text
// message are all made from the same sheet, so none says more or less than another.
type sheet struct {
	Language    string
	RightToLeft bool
	Product     string
	LogoURL     string
	Paint       paint
	Subject     string
	// Heading is the subject as the words have it, with no code and no mark of a test in it.
	Heading string
	// Preview is what a mailbox shows beside the subject. It never holds the code.
	Preview string
	Lines   []line
	Box     *box
	// Notices are what a code or a link always says, whatever the words say.
	Notices []string
	// Report is the way to say an invitation was not expected.
	Report *anchor
	Foot   []anchor
	// Test marks a message somebody sent themselves to see it.
	Test string
}

// lineIs is what one line of a message is drawn as.
type lineIs int

const (
	lineText lineIs = iota
	// lineGap stands between two paragraphs.
	lineGap
	// lineCode is a line that holds nothing but the code: it is drawn large.
	lineCode
	// lineButton is where the one button stands.
	lineButton
)

// line is one line of the body.
type line struct {
	Is   lineIs
	Text string
	// Href is where a button leads.
	Href string
}

// anchor is a link this service built, with what it says.
type anchor struct {
	Text string
	Href string
	// Shown is where it leads, as a person reads it.
	Shown string
}

// box is what a company says of itself or an inviter wrote, under a line that says whose words they are.
type box struct {
	Label     string
	LogoURL   string
	Name      string
	Domain    string
	NoteLabel string
	Note      []string
	Help      string
}

// put writes values into a text, each once: a brace inside a value is text. missing are the values that it names and
// that are not there.
func put(text string, vals map[string]string) (filled string, missing []string, err error) {
	pieces, err := split(text)
	if err != nil {
		return "", nil, fmt.Errorf("reading the words of a message: %w", err)
	}
	var b strings.Builder
	for _, p := range pieces {
		switch value := vals[p.name]; {
		case p.name == "":
			b.WriteString(p.text)
		case value == "":
			missing = append(missing, p.name)
		default:
			b.WriteString(value)
		}
	}
	return b.String(), missing, nil
}

// fill puts the values into the body. A line that names a value which is not there is left out whole, and so is the
// gap it leaves, so no message ever shows a hole or a greeting to nobody.
//
// A value the kind requires is an error where it is missing: a message is better not sent than sent without it.
func fill(kind, body, button string, vals, links map[string]string) ([]line, error) {
	var lines []line
	for text := range strings.SplitSeq(body, "\n") {
		next, stays, err := fillLine(kind, strings.TrimSpace(text), button, vals, links)
		if err != nil {
			return nil, err
		}
		if !stays || next.Is == lineGap && (len(lines) == 0 || lines[len(lines)-1].Is == lineGap) {
			continue
		}
		lines = append(lines, next)
	}
	if last := len(lines) - 1; last >= 0 && lines[last].Is == lineGap {
		lines = lines[:last]
	}
	return lines, nil
}

// fillLine draws one line of a body and says whether it stays.
func fillLine(kind, text, button string, vals, links map[string]string) (next line, stays bool, err error) {
	switch text {
	case "":
		return line{Is: lineGap}, true, nil
	case "{report_link}": // It is drawn below the words, as the way to report.
		return line{}, false, nil
	case "{link}":
		if links["link"] != "" {
			return line{Is: lineButton, Text: button, Href: links["link"]}, true, nil
		}
	}
	filled, missing, err := put(text, vals)
	if err != nil {
		return line{}, false, err
	}
	for _, name := range missing {
		// The code stands in a message once, so a line that is left out would take it along.
		if slices.Contains(identity.Kinds[kind].Required, name) || strings.Contains(text, "{code}") {
			return line{}, false, fmt.Errorf("the words of a message of the kind %s need %s", kind, name)
		}
	}
	next = line{Is: lineText, Text: filled}
	if text == "{code}" {
		next.Is = lineCode
	}
	return next, len(missing) == 0, nil
}

// putWhole writes values into a text that cannot be left out, so that a value which is not there is an error.
func putWhole(kind, field, text string, vals map[string]string) (string, error) {
	filled, missing, err := put(text, vals)
	if err != nil {
		return "", err
	}
	if len(missing) > 0 {
		return "", fmt.Errorf("the %s of a message of the kind %s needs %s", field, kind, missing[0])
	}
	return filled, nil
}

// subjectOf writes the subject line: the subject of the words, with the code in front where the project wants it
// there, and with the mark of a test around both.
//
// It is one line, whatever is in a value, so that none can start a header of its own. A long one is cut, and never
// where the code stands.
func (l *Library) subjectOf(w identity.Words, vals map[string]string, codeFirst, test bool) (string, error) {
	subject, err := putWhole(w.Kind, "subject", w.Subject, vals)
	if err != nil {
		return "", err
	}
	subject = strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Cc, unicode.Zl, unicode.Zp) {
			return ' '
		}
		return r
	}, subject)

	whole := func(subject string) (string, error) {
		var err error
		if codeFirst && vals["code"] != "" {
			subject, err = l.phrase(w.Language, "subject.code", map[string]string{"code": vals["code"], "subject": subject})
			if err != nil {
				return "", err
			}
		}
		if test {
			return l.phrase(w.Language, "subject.test", map[string]string{"subject": subject})
		}
		return subject, nil
	}
	drawn, err := whole(subject)
	if over := utf8.RuneCountInString(drawn) - subjectShownMost; err == nil && over > 0 {
		drawn, err = whole(shortened(subject, max(utf8.RuneCountInString(subject)-over, 1)))
	}
	return drawn, err
}

// previewOf is what a mailbox shows beside the subject: the first words of the body, and never the code.
func previewOf(lines []line, code string) string {
	var preview string
	for _, l := range lines {
		if l.Is == lineGap {
			continue
		}
		if l.Is != lineText || code != "" && strings.Contains(l.Text, code) || utf8.RuneCountInString(preview) >= previewEnough {
			break
		}
		preview = strings.TrimSpace(preview + " " + l.Text)
	}
	return preview
}

// noticesOf returns what a message always says about its code or link, below the words. They are not part of the
// words, so no project can drop them, and a code read out over the phone still tells who hears it what it is for.
func (l *Library) noticesOf(kind, language string, vals map[string]string) ([]string, error) {
	var keys []string
	what := identity.Kinds[kind]
	switch {
	case what.Channel == "text":
		// One short sentence says all of it, as a text has no room for more.
		keys = []string{"text." + kind}
	case slices.Contains(what.Required, "code") || kind == "set_up_account" || kind == "reset_password":
		keys = []string{"notice." + kind}
		if vals["asked_from"] != "" && vals["asked_at"] != "" {
			keys = append(keys, "notice.asked")
		}
		keys = append(keys, "notice.never_pass_on", "notice.not_you")
	}
	notices := make([]string, len(keys))
	for i, key := range keys {
		var err error
		if notices[i], err = l.phrase(language, key, vals); err != nil {
			return nil, err
		}
	}
	return notices, nil
}

// showsCompany says whether a message has the company's box: an invitation, an account to set up, and news of a place
// or for the admins. A code does not advertise a company.
func showsCompany(kind string) bool {
	return asksToCome(kind) || slices.ContainsFunc(Groups, func(g Group) bool {
		return (g.ID == "places" || g.ID == "admins") && slices.Contains(g.Kinds, kind)
	})
}

// asksToCome says whether a message is one a person may get from a company they do not know yet, and may want to ask
// it about.
func asksToCome(kind string) bool { return kind == "invitation" || kind == "set_up_account" }

// boxOf draws the company a message is about, and the note of whoever invites, in a box that says whose words they
// are. It is nil where the message has none.
//
// t is the company as it is shown now, and nil for one that is gone: then the box has the name alone. Its domain is
// what tells two companies of one name apart, so the box also says where there is none. Whatever a company chose
// itself, its domain too, is kept from becoming a link.
func (l *Library) boxOf(kind, language string, vals map[string]string, t *identity.ShownTenant) (*box, error) {
	if vals["tenant"] == "" || !showsCompany(kind) {
		return nil, nil //nolint:nilnil // A message about no company has no box.
	}
	b := box{Name: vals["tenant"]}
	var err error
	if b.Label, err = l.phrase(language, "box.company", vals); err != nil {
		return nil, err
	}
	if note := vals["note"]; note != "" {
		inviter := map[string]string{"inviter": cmp.Or(vals["inviter"], vals["inviter_address"])}
		if b.NoteLabel, err = l.phrase(language, "box.note", inviter); err != nil {
			return nil, err
		}
		b.Note = strings.Split(note, "\n")
	}
	if t == nil {
		return &b, nil
	}
	b.LogoURL = t.LogoURL
	key, domain := "box.not_verified", map[string]string(nil)
	if t.Domain != "" {
		key, domain = "box.verified", map[string]string{"domain": unlinked(t.Domain)}
	}
	if b.Domain, err = l.phrase(language, key, domain); err != nil {
		return nil, err
	}
	if help := unlinked(plain(t.Help, helpMost, false)); help != "" && asksToCome(kind) {
		ask, err := l.phrase(language, "box.help", vals)
		if err != nil {
			return nil, err
		}
		b.Help = ask + " " + help
	}
	return &b, nil
}

// footOf is the foot of every mail: the product's name, who to ask, and its terms and privacy pages. Nothing stands
// for one that is not set. The server's own are in the look only where the project shows them.
func (l *Library) footOf(language string, look identity.ProjectLook) ([]anchor, error) {
	foot := []anchor{{Text: look.Name}}
	for _, a := range []struct{ key, to string }{
		{"foot.help", look.Support}, {"foot.terms", look.TermsURL}, {"foot.privacy", look.PrivacyURL},
	} {
		if a.to == "" {
			continue
		}
		text, err := l.phrase(language, a.key, map[string]string{"support": look.Support})
		if err != nil {
			return nil, err
		}
		href := a.to
		if lookMailbox(a.to) {
			href = "mailto:" + url.PathEscape(a.to)
		}
		foot = append(foot, anchor{Text: text, Href: href, Shown: a.to})
	}
	return foot, nil
}

// block is one thing that stands by itself in the body: the code, the button, or the lines of a paragraph.
type block struct {
	Code   string
	Button *anchor
	Lines  []string
}

// blocksOf puts the lines of a body together to what is laid out one below the other.
func blocksOf(lines []line) []block {
	var blocks []block
	within := false // Whether the next line of text belongs to the paragraph before it.
	for _, l := range lines {
		switch l.Is {
		case lineCode:
			blocks = append(blocks, block{Code: l.Text})
		case lineButton:
			blocks = append(blocks, block{Button: &anchor{Text: l.Text, Href: l.Href, Shown: shownLink(l.Href)}})
		case lineText:
			if !within {
				blocks = append(blocks, block{})
			}
			paragraph := &blocks[len(blocks)-1]
			paragraph.Lines = append(paragraph.Lines, l.Text)
		}
		within = l.Is == lineText
	}
	return blocks
}
