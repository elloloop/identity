package email

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMessageValidate(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		msg     Message
		wantErr bool
	}{
		{
			name: "valid html only",
			msg: Message{
				To:      "user@example.com",
				From:    "noreply@example.com",
				Subject: "Hi",
				HTML:    "<p>hi</p>",
			},
		},
		{
			name: "valid text only",
			msg: Message{
				To:      "user@example.com",
				Subject: "Hi",
				Text:    "hi",
			},
		},
		{
			name: "valid named address",
			msg: Message{
				To:      "Alice <alice@example.com>",
				Subject: "Hello",
				Text:    "hi",
			},
		},
		{
			name: "valid both bodies",
			msg: Message{
				To:      "u@example.com",
				Subject: "S",
				HTML:    "<p>x</p>",
				Text:    "x",
			},
		},
		{
			name:    "missing to",
			msg:     Message{Subject: "x", Text: "x"},
			wantErr: true,
		},
		{
			name:    "subject with a line break",
			msg:     Message{To: "u@example.com", Subject: "Hi\r\nBcc: x@example.com", Text: "x"},
			wantErr: true,
		},
		{
			name:    "blank to",
			msg:     Message{To: "   ", Subject: "x", Text: "x"},
			wantErr: true,
		},
		{
			name:    "bad to",
			msg:     Message{To: "not-an-email", Subject: "x", Text: "x"},
			wantErr: true,
		},
		{
			name:    "bad from",
			msg:     Message{To: "user@example.com", From: "garbage@@", Subject: "x", Text: "x"},
			wantErr: true,
		},
		{
			name:    "missing subject",
			msg:     Message{To: "user@example.com", Text: "x"},
			wantErr: true,
		},
		{
			name:    "blank subject",
			msg:     Message{To: "user@example.com", Subject: "  ", Text: "x"},
			wantErr: true,
		},
		{
			name:    "no body",
			msg:     Message{To: "user@example.com", Subject: "x"},
			wantErr: true,
		},
		{
			name:    "whitespace body",
			msg:     Message{To: "user@example.com", Subject: "x", HTML: "  ", Text: "  "},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := tc.msg.Validate()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				if !errors.Is(err, ErrInvalidMessage) {
					t.Fatalf("expected ErrInvalidMessage, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestMessageValidateNamesOfTheMessage(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		id, kind, language string
		valid              bool
	}{
		"all three":                    {"0190c2f0-7d1e_a.b", "sign_in_code", "pt-BR", true},
		"none":                         {"", "", "", true},
		"as long as they may be":       {strings.Repeat("a", 128), strings.Repeat("b", 128), strings.Repeat("c", 35), true},
		"an ID with a line break":      {"message-1\r\nBcc: x@example.com", "", "", false},
		"an ID that ends in one":       {"message-1\n", "", "", false},
		"an ID with an angle bracket":  {"message-1>", "", "", false},
		"an ID of 129 letters":         {strings.Repeat("a", 129), "", "", false},
		"a Kind with a space":          {"", "sign in code", "", false},
		"a Kind of 129 letters":        {"", strings.Repeat("a", 129), "", false},
		"a Language of 40 letters":     {"", "", strings.Repeat("a", 40), false},
		"a Language with an underline": {"", "", "pt_BR", false},
		"letters outside ASCII":        {"nachricht-ä", "", "", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := validMsg()
			m.ID, m.Kind, m.Language = tc.id, tc.kind, tc.language
			err := m.Validate()
			if tc.valid {
				assert.NoError(t, err)
				return
			}
			assert.ErrorIs(t, err, ErrInvalidMessage)
		})
	}
}

// The errors of Validate reach log lines, so they name the field and never
// repeat what was in it.
func TestMessageValidateSaysNoAddress(t *testing.T) {
	t.Parallel()
	for field, set := range map[string]func(m *Message, address string){
		"to":       func(m *Message, address string) { m.To = address },
		"from":     func(m *Message, address string) { m.From = address },
		"reply-to": func(m *Message, address string) { m.ReplyTo = address },
	} {
		t.Run(field, func(t *testing.T) {
			t.Parallel()
			for _, broken := range []string{"alice.acme.example", `"<alice@acme.example>"@beta.example`} {
				m := validMsg()
				set(&m, broken)
				err := m.Validate()
				require.ErrorIs(t, err, ErrInvalidMessage, broken)
				assert.Contains(t, err.Error(), ": "+field+" is not an address")
				assert.NotContains(t, err.Error(), "alice")
				assert.NotContains(t, err.Error(), "acme")
			}
		})
	}
}
