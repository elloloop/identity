package words

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// Characters that are not seen.
const (
	// nonJoiner and joiner say how the letters beside them are drawn. Some scripts cannot be written without them, and
	// neither can some emoji.
	nonJoiner = '\u200c'
	joiner    = '\u200d'
	// wordJoiner stands between two characters and says that they belong to one word.
	wordJoiner = '\u2060'
)

// schemes are the beginnings a mail program opens by itself, also without the two slashes of a page's address.
var schemes = []string{"http:", "https:", "javascript:", "data:", "mailto:", "tel:", "file:"}

// readsAsAddress says whether a text holds something a mail program or a person would take for the address of a page
// or of a mailbox. It is asked about words, about a company's name and help, and about notes.
//
// It is strict where it cannot know: "Dr.Smith" reads as an address, as it is written like one.
func readsAsAddress(text string) bool {
	text = folded(text)
	if strings.Contains(text, "://") {
		return true
	}
	before := ' '
	for at, r := range text {
		if !inWord(before) && opensPage(text[at:]) {
			return true
		}
		if r == '@' && inWord(before) {
			if after, _ := utf8.DecodeRuneInString(text[at+1:]); inWord(after) {
				return true
			}
		}
		before = r
	}
	for text != "" {
		start := strings.IndexFunc(text, inHost)
		if start < 0 {
			return false
		}
		text = text[start:]
		end := strings.IndexFunc(text, func(r rune) bool { return !inHost(r) })
		if end < 0 {
			end = len(text)
		}
		if isHost(text[:end], text[end:]) {
			return true
		}
		text = text[end:]
	}
	return false
}

// holdsMailbox says whether a name is read as a mailbox, once what is not seen in it is gone.
func holdsMailbox(name string) bool { return identity.ReadsAsMailbox(folded(name)) }

// opensPage says whether a word begins as only an address does. Something has to follow a scheme at once: nothing is
// opened in "Tel: 200".
func opensPage(word string) bool {
	return strings.HasPrefix(word, "www.") || slices.ContainsFunc(schemes, func(scheme string) bool {
		after, found := strings.CutPrefix(word, scheme)
		first, _ := utf8.DecodeRuneInString(after)
		return found && after != "" && !unicode.IsSpace(first)
	})
}

// isHost says whether a run of letters, digits, hyphens and dots is the name of a host: a part that can stand last in
// such a name, right behind another one. Four numbers are the address of a machine only where a path or a port follows
// them. They are the number of a version otherwise.
func isHost(run, after string) bool {
	parts := strings.Split(strings.Trim(run, "."), ".")
	for i, part := range parts[1:] {
		if parts[i] != "" && standsLast(part) {
			return true
		}
	}
	return len(parts) == 4 && !slices.ContainsFunc(parts, notNumber) &&
		(strings.HasPrefix(after, "/") || strings.HasPrefix(after, ":"))
}

// standsLast says whether a part of a host's name may be its last one: two letters or more, of any script, or the form
// in which such letters are sent. A hyphen ends it.
func standsLast(part string) bool {
	if strings.HasPrefix(part, "xn--") {
		return true
	}
	part, _, _ = strings.Cut(part, "-")
	letters := 0
	for _, r := range part {
		switch {
		case unicode.IsLetter(r):
			letters++
		case !unicode.IsMark(r):
			return false
		}
	}
	return letters >= 2
}

func notNumber(part string) bool {
	return part == "" || strings.ContainsFunc(part, func(r rune) bool { return r < '0' || r > '9' })
}

func inWord(r rune) bool { return unicode.In(r, unicode.L, unicode.M, unicode.N) }

func inHost(r rune) bool { return r == '.' || r == '-' || inWord(r) }

// folded returns a text as an address is read: in lower case, without anything that is not seen, and with the signs
// that look like a dot, a colon, a slash or an at sign as the plain ones.
func folded(text string) string {
	runes := slices.DeleteFunc([]rune(visible(text)), func(r rune) bool { return r == nonJoiner || r == joiner })
	signs := make([]rune, len(runes))
	for i := range runes {
		signs[i] = unicode.ToLower(signAt(runes, i))
	}
	return string(signs)
}

// signAt returns the character at a place, or the dot, colon, slash or at sign that it is read as.
//
// Browsers read the full stop of Chinese and Japanese as a dot. It also ends a sentence, and the next one begins with
// no space between them, so it counts as a dot only where neither side is written in such a script.
func signAt(runes []rune, i int) rune {
	switch r := runes[i]; r {
	case '\u2024', '\ufe52':
		return '.'
	case '\uff1a', '\ufe55':
		return ':'
	case '\uff0f':
		return '/'
	case '\uff20', '\ufe6b':
		return '@'
	case '\u3002', '\uff0e', '\uff61':
		if (i == 0 || !spaceless(runes[i-1])) && (i == len(runes)-1 || !spaceless(runes[i+1])) {
			return '.'
		}
	}
	return runes[i]
}

// spaceless says whether a character is of a script whose sentences follow one another without a space.
func spaceless(r rune) bool {
	return r == '\u30fc' || // The mark of a long vowel in Japanese, which belongs to no one script.
		unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Bopomofo, unicode.Hangul, unicode.Yi)
}

// visible returns a text without what is not seen in it: control characters, the marks that turn the direction of a
// text, and characters of no width. A joiner stays between two characters that it can join. Bytes that are no text go
// out too. Spaces and line breaks stay as they are.
func visible(text string) string {
	runes := []rune(strings.ToValidUTF8(text, ""))
	kept := make([]rune, 0, len(runes))
	for i, r := range runes {
		if r == nonJoiner || r == joiner {
			if len(kept) == 0 || !joins(kept[len(kept)-1]) || i == len(runes)-1 || !joins(runes[i+1]) {
				continue
			}
		} else if unseen(r) {
			continue
		}
		kept = append(kept, r)
	}
	return string(kept)
}

// joins says whether a joiner can stand beside a character: a letter, a mark on one, or an emoji.
func joins(r rune) bool { return unicode.In(r, unicode.L, unicode.M, unicode.S) && !unseen(r) }

// unseen says whether a character shows nothing and is no space either. A few signs of Arabic that stand before a
// number are listed among those, and do show.
func unseen(r rune) bool {
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Other_Default_Ignorable_Code_Point) &&
		!unicode.IsSpace(r) && !unicode.Is(unicode.Prepended_Concatenation_Mark, r)
}

// CheckTyped refuses a text that stands beside a product's name in front of other people and could pass for a place to
// go: a company's name, who it says to ask, an inviter's note. field names it in the refusal. A text on several lines
// is allowed only where lines says so, and spaces at the ends of such a line are let through, as nobody sees them.
func CheckTyped(field, text string, most int, lines bool) error {
	if strings.ContainsAny(folded(text), "@/") || readsAsAddress(text) {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.TypedAddress,
			field+": it may not hold the address of a page or of a mailbox, nor the signs @ and /")
	}
	if !lines {
		return checkLine(field, text, most)
	}
	if err := checkLength(field, text, most); err != nil {
		return err
	}
	for line := range strings.Lines(text) {
		if err := checkLine(field, strings.TrimSpace(line), most); err != nil {
			return err
		}
	}
	return nil
}

// newlines makes every character and pair that ends a line into the one line break that is written here.
var newlines = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\v", "\n", "\f", "\n", "\u0085", "\n", "\u2028", "\n",
	"\u2029", "\n")

// plain cleans what a person typed before it is shown: rows made before a rule, and names that come from a provider or
// a directory, passed no check.
//
// What is not seen goes out. A run of spaces and line breaks becomes one space, but where lines says so the line breaks
// stay, at most two in a row. A text longer than so many characters is cut, never between a letter and its marks, and
// ends in "…", which counts as one of them.
func plain(text string, longest int, lines bool) string {
	text = visible(text)
	if !lines {
		return shortened(strings.Join(strings.Fields(text), " "), longest)
	}
	var rows []string
	for row := range strings.SplitSeq(newlines.Replace(text), "\n") {
		row = strings.Join(strings.Fields(row), " ")
		if row == "" && (len(rows) == 0 || rows[len(rows)-1] == "") {
			continue
		}
		rows = append(rows, row)
	}
	return shortened(strings.TrimRight(strings.Join(rows, "\n"), "\n"), longest)
}

// shortened cuts a text that is longer than so many characters.
func shortened(text string, longest int) string {
	runes := []rune(text)
	if len(runes) <= longest {
		return text
	}
	end := longest - 1
	for end > 0 && belongs(runes[end-1], runes[end]) {
		end--
	}
	return strings.TrimRightFunc(string(runes[:end]), unicode.IsSpace) + "…"
}

// belongs says whether a character is drawn as one with the character before it.
func belongs(before, r rune) bool {
	return unicode.Is(unicode.M, r) || r == nonJoiner || r == joiner || before == nonJoiner || before == joiner
}

// unlinked breaks up what a mail program would turn into a link by itself, and leaves what a person sees the same. The
// text part of a mail has no other way to say that something is not a link.
//
// It is for what a person typed. An address this service wrote to, a code and what the project set are never changed.
func unlinked(text string) string {
	if !readsAsAddress(text) {
		return text
	}
	runes := []rune(text)
	apart := make([]rune, 0, len(runes)+8)
	for i, r := range runes {
		if i == 0 || i == len(runes)-1 || !strings.ContainsRune(".:/@", signAt(runes, i)) ||
			unicode.IsSpace(runes[i-1]) || unicode.IsSpace(runes[i+1]) {
			apart = append(apart, r)
			continue
		}
		if apart[len(apart)-1] != wordJoiner {
			apart = append(apart, wordJoiner)
		}
		apart = append(apart, r)
		if runes[i+1] != wordJoiner {
			apart = append(apart, wordJoiner)
		}
	}
	return string(apart)
}
