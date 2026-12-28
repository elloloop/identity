package identity

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/refusal"
)

// HumanName is the one rule for a person's name, whoever gives it: the person, an admin, an invitation or a
// directory. It returns the name as it is kept, without the spaces at its ends and with one space wherever there were
// more. Nothing typed, or only spaces, is an empty name and no error: whoever needs a name asks for one.
//
// It refuses a name over MostHumanName characters, one that is not valid UTF-8, one on more than one line, and one
// with a character in it that is not seen: another person reads the name, and must see all of it. The two joiners that
// some scripts are written with are kept where they follow a letter or a mark.
//
// The refusal is AccountFieldInvalid, and does not repeat the name. A caller whose request has a reason of its own for
// a bad name refuses with that one.
func HumanName(typed string) (string, error) {
	if !utf8.ValidString(typed) {
		return "", Refuse(connect.CodeInvalidArgument, refusal.AccountFieldInvalid, "name: it is not valid UTF-8")
	}
	typed = strings.TrimSpace(typed)
	before := ' '
	for _, r := range typed {
		joiner := r == zeroWidthNonJoiner || r == zeroWidthJoiner
		switch {
		case joiner && !unicode.In(before, unicode.L, unicode.M, unicode.S):
			return "", Refuse(connect.CodeInvalidArgument, refusal.AccountFieldInvalid,
				"name: a joiner stands only after a letter or a mark")
		case !joiner && unseen(r):
			return "", Refuse(connect.CodeInvalidArgument, refusal.AccountFieldInvalid,
				"name: one line, with no control or invisible characters")
		}
		before = r
	}
	name := strings.Join(strings.Fields(typed), " ")
	if utf8.RuneCountInString(name) > MostHumanName {
		return "", Refuse(connect.CodeInvalidArgument, refusal.AccountFieldInvalid,
			"name: at most "+strconv.Itoa(MostHumanName)+" characters")
	}
	return name, nil
}

// The joiners of Persian, the scripts of India and joined emoji. They are written, and are seen only in the shape of
// what is beside them.
const (
	zeroWidthNonJoiner = '\u200c'
	zeroWidthJoiner    = '\u200d'
)

// unseen says whether a character breaks the line or is not seen at all: a control character, a line or paragraph
// separator, one that only formats what is around it, or a filler that is drawn as nothing.
func unseen(r rune) bool {
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Other_Default_Ignorable_Code_Point)
}

// ReadsAsMailbox says whether a name holds an at sign of any width with something on both sides of it. Whoever reads
// such a name reads a mailbox, and so somebody else: a program, an app and an identity that is no human carry none.
// Spaces beside the sign change nothing in that. A name that only begins or ends with the sign, such as "@acme", is
// none.
func ReadsAsMailbox(name string) bool {
	return len(strings.FieldsFunc(name, func(r rune) bool { return r == '@' || r == '\uff20' || r == '\ufe6b' })) > 1
}

// middle stands for what Hidden leaves out. It is as long whatever it stands for, as the length would say something.
const middle = "•••"

// leastDigits is how many digits a number has before Hidden shows its last four.
const leastDigits = 8

// Hidden returns a name of an account as a page may show it to somebody who has not proved it yet: enough for its
// holder to know which one is meant, and not enough for anybody else to learn it. kind is one of the Kind words. value
// is what is typed for it: an address, a number with its country, or a username.
//
// An address keeps its first character and its domain, "a•••@acme.example", and only the domain where one character is
// all there is before it. A number keeps its last four digits, "•••• 0123". A username keeps its first character.
// Whatever else is given, such as the digest a project keeps in place of an address, is hidden whole.
func Hidden(kind, value string) string {
	switch kind {
	case KindPhone:
		return hiddenNumber(value)
	case KindEmail, KindUsername:
		if at := strings.LastIndexByte(value, '@'); at >= 0 {
			return hiddenFront(value[:at]) + value[at:]
		}
		if kind == KindUsername {
			return hiddenFront(value)
		}
	}
	return middle
}

// hiddenFront keeps the first character of a text, with the marks that belong to it, where more follows.
func hiddenFront(text string) string {
	for i, r := range text {
		if i > 0 && !unicode.Is(unicode.M, r) {
			return text[:i] + middle
		}
	}
	return middle
}

// hiddenNumber keeps the last four digits of a number in the form +15550123456.
func hiddenNumber(number string) string {
	digits, found := strings.CutPrefix(number, "+")
	if !found || len(digits) < leastDigits || strings.Trim(digits, "0123456789") != "" {
		return "••••"
	}
	return "•••• " + digits[len(digits)-4:]
}
