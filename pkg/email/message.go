package email

import (
	"fmt"
	"net/mail"
	"regexp"
	"strings"
	"unicode"
)

// What ID, Kind and Language may hold: they are written into headers.
var (
	headerName     = regexp.MustCompile(`^[A-Za-z0-9._-]{0,128}$`)
	headerLanguage = regexp.MustCompile(`^[A-Za-z0-9-]{0,35}$`)
)

// Message is a single outgoing email. Validate must be called (or NewMessage
// used) before passing to a Transport. Either HTML or Text (or both) must be
// non-empty.
type Message struct {
	// To is the recipient address (RFC 5322). Exactly one recipient is
	// supported; for multi-recipient sends, call Send once per recipient so
	// each delivery can be tracked and retried independently.
	To string

	// From is the sender address (RFC 5322). May be left empty when using a
	// transport that injects a default From (e.g. SMTPConfig.From).
	From string

	// Subject is the email subject line.
	Subject string

	// HTML is the HTML body. Optional if Text is set.
	HTML string

	// Text is the plain-text body. Optional if HTML is set.
	Text string

	// ReplyTo, when non-empty, is written as the Reply-To header (RFC 5322).
	// Used to route replies to a product support address while keeping the
	// transactional From address. Must parse as an address when set.
	ReplyTo string

	// ID, when set, is the sender's own name for this message. It is written
	// as the Message-ID and X-Message-ID headers, so that a report about the
	// message can be matched to it, and into the log lines of a send.
	ID string

	// Kind, when set, says what the message is for, such as "sign_in_code".
	// It is written as the X-Message-Kind header and into the log lines.
	Kind string

	// Language, when set, is the language the message is written in, as a tag
	// such as "pt-BR". It is written as the Content-Language header.
	Language string
}

// Validate checks the message is well-formed.
//
// Rules:
//   - To must parse as an RFC 5322 address, and so must From and ReplyTo where
//     they are not empty. A local part that can only be written in quotes is
//     refused, as it may hold an address of its own (mailboxOf).
//   - Subject must be non-empty.
//   - To, From, ReplyTo and Subject are written into the header as they are, so
//     none may carry a control character: a line break would start a header of
//     the caller's choosing, and NUL ends a line for some servers.
//   - ID and Kind hold only letters, digits, "-", "_" and ".", at most 128;
//     Language only letters, digits and "-", at most 35. Each may be empty.
//   - At least one of HTML or Text must be non-empty.
//
// No error repeats an address.
func (m Message) Validate() error {
	for _, h := range []struct{ name, value string }{
		{"to", m.To},
		{"from", m.From},
		{"reply-to", m.ReplyTo},
		{"subject", m.Subject},
	} {
		if strings.ContainsFunc(h.value, isHeaderControl) {
			return fmt.Errorf("%w: %s must be one line without control characters", ErrInvalidMessage, h.name)
		}
	}
	if !headerName.MatchString(m.ID) {
		return fmt.Errorf("%w: id must be at most 128 letters, digits, dashes, underscores and dots", ErrInvalidMessage)
	}
	if !headerName.MatchString(m.Kind) {
		return fmt.Errorf("%w: kind must be at most 128 letters, digits, dashes, underscores and dots", ErrInvalidMessage)
	}
	if !headerLanguage.MatchString(m.Language) {
		return fmt.Errorf("%w: language must be at most 35 letters, digits and dashes", ErrInvalidMessage)
	}
	if strings.TrimSpace(m.To) == "" {
		return fmt.Errorf("%w: to is required", ErrInvalidMessage)
	}
	for _, a := range []struct{ name, value string }{
		{"to", m.To},
		{"from", m.From},
		{"reply-to", m.ReplyTo},
	} {
		if strings.TrimSpace(a.value) == "" {
			continue
		}
		// The parser's own words quote the address, and this error reaches
		// log lines.
		if _, ok := mailboxOf(a.value); !ok {
			return fmt.Errorf("%w: %s is not an address", ErrInvalidMessage, a.name)
		}
	}
	if strings.TrimSpace(m.Subject) == "" {
		return fmt.Errorf("%w: subject is required", ErrInvalidMessage)
	}
	if strings.TrimSpace(m.HTML) == "" && strings.TrimSpace(m.Text) == "" {
		return fmt.Errorf("%w: at least one of html or text body must be non-empty", ErrInvalidMessage)
	}
	return nil
}

// mailboxOf returns the mailbox that a possibly-named address such as
// "Name <user@example.com>" is of, and whether it has one that a server cannot
// take for another. One in quotes may hold a second address, as
// `"<a@one.example>"@two.example` does: a mail that went to the one within would
// prove the other to its reader.
func mailboxOf(address string) (string, bool) {
	parsed, err := mail.ParseAddress(address)
	if err != nil {
		return "", false
	}
	bare, err := mail.ParseAddress(parsed.Address)
	if err != nil || bare.Address != parsed.Address {
		return "", false
	}
	return parsed.Address, true
}

// isHeaderControl reports whether r may not appear in a header value: any
// control character but the tab, which folded headers use. The line and
// paragraph separators are refused too, as some clients break a line on them.
func isHeaderControl(r rune) bool {
	return r != '\t' && (unicode.IsControl(r) || unicode.In(r, unicode.Zl, unicode.Zp))
}
