package email

import (
	"fmt"
	"net/mail"
	"strings"
	"unicode"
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

	// ListUnsubscribe, when non-empty, is written verbatim as the
	// List-Unsubscribe header (RFC 2369), e.g.
	// "<mailto:unsubscribe@example.com>" or an https URL in angle brackets.
	// Improves deliverability/compliance; auth mail stays deliverable when
	// unset.
	ListUnsubscribe string
}

// NewMessage constructs a Message and runs Validate. Returns a wrapped
// ErrInvalidMessage on failure.
func NewMessage(to, from, subject, html, text string) (Message, error) {
	m := Message{
		To:      to,
		From:    from,
		Subject: subject,
		HTML:    html,
		Text:    text,
	}
	if err := m.Validate(); err != nil {
		return Message{}, err
	}
	return m, nil
}

// Validate checks the message is well-formed.
//
// Rules:
//   - To must parse as an RFC 5322 address.
//   - From, if non-empty, must parse as an RFC 5322 address.
//   - Subject must be non-empty.
//   - To, From, ReplyTo, Subject and ListUnsubscribe are written into the
//     header as they are, so none may carry a control character: a line break
//     would start a header of the caller's choosing, and NUL ends a line for
//     some servers.
//   - At least one of HTML or Text must be non-empty.
func (m Message) Validate() error {
	for _, h := range []struct{ name, value string }{
		{"to", m.To},
		{"from", m.From},
		{"reply-to", m.ReplyTo},
		{"subject", m.Subject},
		{"list-unsubscribe", m.ListUnsubscribe},
	} {
		if strings.ContainsFunc(h.value, isHeaderControl) {
			return fmt.Errorf("%w: %s must be one line without control characters", ErrInvalidMessage, h.name)
		}
	}
	if strings.TrimSpace(m.To) == "" {
		return fmt.Errorf("%w: to is required", ErrInvalidMessage)
	}
	if _, err := mail.ParseAddress(m.To); err != nil {
		return fmt.Errorf("%w: invalid to address %q: %w", ErrInvalidMessage, m.To, err)
	}
	if strings.TrimSpace(m.From) != "" {
		if _, err := mail.ParseAddress(m.From); err != nil {
			return fmt.Errorf("%w: invalid from address %q: %w", ErrInvalidMessage, m.From, err)
		}
	}
	if strings.TrimSpace(m.ReplyTo) != "" {
		if _, err := mail.ParseAddress(m.ReplyTo); err != nil {
			return fmt.Errorf("%w: invalid reply-to address %q: %w", ErrInvalidMessage, m.ReplyTo, err)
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

// isHeaderControl reports whether r may not appear in a header value: any
// control character but the tab, which folded headers use. The line and
// paragraph separators are refused too, as some clients break a line on them.
func isHeaderControl(r rune) bool {
	return r != '\t' && (unicode.IsControl(r) || unicode.In(r, unicode.Zl, unicode.Zp))
}
