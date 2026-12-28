package family

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/elloloop/identity/internal/identity"
)

// noticeMost is how many characters the version of a notice has at most. It names the notice and is not its text.
const noticeMost = 200

// noticeShown reads which notice a grown-up was shown before they consented. A consent that does not say so proves
// nothing. It is kept for as long as the consent, which is never deleted, so it is held to a length.
func noticeShown(typed string) (string, error) {
	version := strings.TrimSpace(typed)
	switch {
	case version == "":
		return "", childRequestInvalid("policy_version is required")
	case !fitsLine(version, noticeMost):
		return "", childRequestInvalid("policy_version must be one line of at most " + strconv.Itoa(noticeMost) + " characters")
	default:
		return version, nil
	}
}

// reasonGiven reads why a guardian does something, which they may leave out. It goes to the audit list as it is typed.
func reasonGiven(typed string) (string, error) {
	if !fitsLine(typed, identity.MostReason) {
		return "", childRequestInvalid("reason must be one line of at most " + strconv.Itoa(identity.MostReason) + " characters")
	}
	return typed, nil
}

// fitsLine says whether a text is one line of at most so many characters, with nothing in it that ends the line or
// turns the text around it. The database would answer a NUL with a fault.
func fitsLine(text string, most int) bool {
	return utf8.ValidString(text) && utf8.RuneCountInString(text) <= most && !strings.ContainsFunc(text, func(r rune) bool {
		return unicode.IsControl(r) || unicode.In(r, unicode.Zl, unicode.Zp, unicode.Bidi_Control)
	})
}
