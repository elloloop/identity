package email

import (
	"net/mail"
	"regexp"
	"strings"
	"unicode/utf8"
)

// addressInText is an address in somebody else's words, with the angle brackets
// around it. The part before the "@" may be quoted, and the "@" may be written
// as it is in the address of a page.
var addressInText = regexp.MustCompile(`<?(?:"[^"]*"|[^\s<>()\[\]{}",;:]*)(?:@|%40)[^\s<>()\[\]{}",;:]*>?`)

// Redact returns a privacy-safe representation of an email address for use
// in logs and metrics labels: the first character of the local part,
// asterisks for the rest, and the domain. "alice@example.com" becomes
// "a***@example.com". An RFC 5322 form is reduced to its mailbox first, so a
// display name or a quoted local part containing "@" cannot carry the
// address through. Inputs without an "@" are returned unchanged.
//
// Logs at production scale store every "to" address indefinitely; raw
// emails in those streams put the service squarely on the GDPR fast-lane.
// Every code path that logs an email address MUST use Redact instead.
func Redact(s string) string {
	if addr, err := mail.ParseAddress(s); err == nil {
		s = addr.Address
	}
	at := strings.LastIndexByte(s, '@')
	if at <= 0 {
		return s
	}
	first, _ := utf8.DecodeRuneInString(s)
	return string(first) + "***" + s[at:]
}

// RedactText returns text with "<address>" in place of every email address in
// it. A mail server's reply often repeats the address it refuses, so its words
// go through RedactText before they are logged or kept.
func RedactText(text string) string {
	return addressInText.ReplaceAllString(text, "<address>")
}
