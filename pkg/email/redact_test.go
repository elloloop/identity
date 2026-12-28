package email

import "testing"

func TestRedact(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"alice@example.com", "a***@example.com"},
		{"a@example.com", "a***@example.com"},
		{"", ""},
		{"no-at-sign", "no-at-sign"},
		{"@nodomain", "@nodomain"},
		{"bob.smith+tag@sub.example.co.uk", "b***@sub.example.co.uk"},
		// RFC 5322 forms Message.Validate accepts: only the mailbox survives.
		{"Alice <alice@example.com>", "a***@example.com"},
		{`"Support @ Example" <alice@example.com>`, "a***@example.com"},
		{`"x@y" <victim@example.com>`, "v***@example.com"},
		// It refuses this one, which is hidden all the same.
		{`"a@b"@example.com`, "a***@example.com"},
		// The first character is a whole rune, never half of one.
		{"émile@example.com", "é***@example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			if got := Redact(tt.in); got != tt.want {
				t.Errorf("Redact(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestRedactText(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"550 5.1.1 <alice@acme.example>: no such user":     "550 5.1.1 <address>: no such user",
		"alice@acme.example, bob+x@beta.example refused":   "<address>, <address> refused",
		`no "alice smith"@acme.example here`:               "no <address> here",
		"GET /check?to=alice%40acme.example":               "GET <address>",
		"dial tcp: lookup mail.acme.example: no such host": "dial tcp: lookup mail.acme.example: no such host",
		"": "",
	} {
		if got := RedactText(text); got != want {
			t.Errorf("RedactText(%q) = %q, want %q", text, got, want)
		}
	}
}
