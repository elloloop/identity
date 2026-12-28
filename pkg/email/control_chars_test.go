package email

import (
	"errors"
	"maps"
	"testing"
)

// A header is written as it is, so a control character in any of them could
// start a header of the sender's choosing: each is refused, not written.
func TestMessageValidate_RefusesControlCharactersInHeaders(t *testing.T) {
	t.Parallel()
	valid := Message{To: "user@example.com", From: "noreply@example.com", Subject: "Hi", Text: "body", ReplyTo: "help@example.com"}
	if err := valid.Validate(); err != nil {
		t.Fatalf("baseline message: %v", err)
	}
	for _, control := range []string{"\r", "\n", "\x00", "\x1b", string(rune(0x2028)), string(rune(0x2029))} {
		for field, set := range map[string]func(*Message, string){
			"to":       func(m *Message, v string) { m.To = `"Ann` + v + `Bcc: x@example.test" <user@example.com>` },
			"from":     func(m *Message, v string) { m.From = `"Acme` + v + `Bcc: x@example.test" <noreply@example.com>` },
			"reply-to": func(m *Message, v string) { m.ReplyTo = "help@example.com" + v + "Bcc: x@example.test" },
			"subject":  func(m *Message, v string) { m.Subject = "Hi" + v + "Bcc: x@example.test" },
		} {
			m := valid
			set(&m, control)
			if err := m.Validate(); !errors.Is(err, ErrInvalidMessage) {
				t.Errorf("%s with %q: err = %v, want ErrInvalidMessage", field, control, err)
			}
		}
	}
}

// A tab is how a folded header continues, so it stays allowed.
func TestMessageValidate_AllowsATabInASubject(t *testing.T) {
	t.Parallel()
	m := Message{To: "user@example.com", Subject: "Hi\tthere", Text: "body"}
	if err := m.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

// A part that holds the boundary text cannot close its part: it is read as the text it is.
func TestBuildBody_BoundaryIsNotInAnyPart(t *testing.T) {
	t.Parallel()
	m := Message{
		To: "u@example.com", From: "no-reply@example.com", Subject: "Hi",
		Text: "body\r\n--" + partBoundary + "--\r\nforged",
		HTML: "<p>Eve\r\n--" + partBoundary + "\r\nContent-Type: text/plain\r\n\r\nforged\r\n</p>",
	}
	want := map[string]string{"text/plain": m.Text, "text/html": m.HTML}
	if got := readParts(t, m); !maps.Equal(got, want) {
		t.Errorf("the parts read\n%q, want\n%q", got, want)
	}
}
