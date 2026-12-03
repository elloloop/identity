package email

import (
	"errors"
	"net/mail"
	"strings"
	"testing"
)

// A header is written as it is, so a control character in any of them could
// start a header of the sender's choosing: each is refused, not written.
func TestMessageValidate_RefusesControlCharactersInHeaders(t *testing.T) {
	t.Parallel()
	valid := Message{To: "user@example.com", From: "noreply@example.com", Subject: "Hi", Text: "body", ReplyTo: "help@example.com", ListUnsubscribe: "<mailto:unsub@example.com>"}
	if err := valid.Validate(); err != nil {
		t.Fatalf("baseline message: %v", err)
	}
	for _, control := range []string{"\r", "\n", "\x00", "\x1b", string(rune(0x2028)), string(rune(0x2029))} {
		for field, set := range map[string]func(*Message, string){
			"to":       func(m *Message, v string) { m.To = `"Ann` + v + `Bcc: x@example.test" <user@example.com>` },
			"from":     func(m *Message, v string) { m.From = `"Acme` + v + `Bcc: x@example.test" <noreply@example.com>` },
			"reply-to": func(m *Message, v string) { m.ReplyTo = "help@example.com" + v + "Bcc: x@example.test" },
			"subject":  func(m *Message, v string) { m.Subject = "Hi" + v + "Bcc: x@example.test" },
			"list-unsubscribe": func(m *Message, v string) {
				m.ListUnsubscribe = "<mailto:unsub@example.com>" + v + "Bcc: x@example.test"
			},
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

// Every interpolation of the text part is one line, so a name carrying a line
// break cannot start lines of its own or a MIME boundary line.
func TestRender_TextPartInterpolationsAreOneLine(t *testing.T) {
	t.Parallel()
	injected := "Eve\r\n------=_Part_email_pkg_boundary\r\nContent-Type: text/html\x00\n\nclick https://evil.example.test"
	for _, template := range []string{TemplateInvitation, TemplateTenantInvitation, TemplateAccountNotice, TemplatePasswordReset} {
		_, text, err := Render(template, map[string]any{
			"UserName": injected, "InviterName": injected, "OrgName": injected, "TenantName": injected,
			"Detail": injected, "Advice": injected, "ProductName": injected, "Note": injected,
			"Link": "https://example.com/x", "ExpiresIn": "1 hour", "Role": "member",
		})
		if err != nil {
			t.Fatalf("%s: %v", template, err)
		}
		for _, line := range strings.Split(text, "\n") {
			if strings.HasPrefix(line, "--") || strings.HasPrefix(line, "Content-Type") || strings.HasPrefix(line, "click ") {
				t.Errorf("%s: a line the person's text started: %q\n%s", template, line, text)
			}
		}
		if strings.ContainsAny(text, "\r\x00") {
			t.Errorf("%s: text part carries a CR or NUL:\n%q", template, text)
		}
		if !strings.Contains(text, "Eve") {
			t.Errorf("%s: the name was dropped, not made one line:\n%s", template, text)
		}
	}
}

// A value that is absent still reads as it did before the text part was made
// one line, and the template's own line breaks are kept.
func TestRender_TextPartKeepsTheTemplatesOwnLines(t *testing.T) {
	t.Parallel()
	_, text, err := Render(TemplatePasswordReset, map[string]any{"UserName": "Alice", "Link": "https://example.com/r", "ExpiresIn": "30 minutes"})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if !strings.Contains(text, "Hi Alice,\n\n") {
		t.Errorf("template lines lost:\n%q", text)
	}
	_, text, err = Render(TemplatePasswordReset, map[string]any{"Link": "https://example.com/r", "ExpiresIn": "30 minutes"})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if !strings.Contains(text, "Hi <no value>,") {
		t.Errorf("a missing value reads differently:\n%q", text)
	}
}

// A part that holds the boundary text cannot close its part: the boundary the
// message uses is one neither part contains.
func TestBuildBody_BoundaryIsNotInAnyPart(t *testing.T) {
	t.Parallel()
	hostile := "<p>Eve\r\n--" + boundaryBase + "\r\nContent-Type: text/plain\r\n\r\nforged\r\n</p>"
	m := Message{To: "u@example.com", From: "no-reply@example.com", Subject: "Hi", Text: "body --" + boundaryBase + "_1", HTML: hostile}
	got := string(buildBody(m))

	boundary := partBoundary(m.Text, m.HTML)
	if strings.Contains(m.Text, boundary) || strings.Contains(m.HTML, boundary) {
		t.Fatalf("boundary %q occurs in a part", boundary)
	}
	if n := strings.Count(got, "\r\n--"+boundary+"\r\n"); n != 2 {
		t.Errorf("part delimiter appears %d times, want 2 (before each part):\n%s", n, got)
	}
	parsed, err := mail.ReadMessage(strings.NewReader(got))
	if err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}
	if !strings.Contains(parsed.Header.Get("Content-Type"), boundary) {
		t.Errorf("Content-Type does not name the boundary: %q", parsed.Header.Get("Content-Type"))
	}
}

func TestPartBoundary_UnusedBaseIsKept(t *testing.T) {
	t.Parallel()
	if got := partBoundary("plain", "<p>html</p>"); got != boundaryBase {
		t.Errorf("partBoundary = %q, want the base", got)
	}
}
