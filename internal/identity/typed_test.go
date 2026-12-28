package identity

import (
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/refusal"
)

func TestHumanNameIsKept(t *testing.T) {
	t.Parallel()
	hundred := strings.Repeat("é", MostHumanName)
	for name, tc := range map[string]struct{ typed, want string }{
		"nothing typed":                       {"", ""},
		"only spaces":                         {" \t ", ""},
		"as it is":                            {"Alice Smith", "Alice Smith"},
		"spaces at its ends":                  {"  Alice Smith ", "Alice Smith"},
		"a line break at its end":             {"Alice Smith\r\n", "Alice Smith"},
		"more than one space inside":          {"Alice   Smith", "Alice Smith"},
		"a space that does not break":         {"Alice\u00a0Smith", "Alice Smith"},
		"marks of its own":                    {"Zoe\u0308 O'Brien-Smith", "Zoe\u0308 O'Brien-Smith"},
		"a joiner between two letters":        {"نیک\u200cفر", "نیک\u200cفر"},
		"a joiner after a mark":               {"श्री क्\u200dष", "श्री क्\u200dष"},
		"a picture made of two":               {"Alice 👩\u200d💻", "Alice 👩\u200d💻"},
		"as long as a name may be":            {hundred, hundred},
		"only its spaces make it longer":      {"Alice" + strings.Repeat(" ", 200) + "Smith", "Alice Smith"},
		"text that markup would read as code": {"<b>Alice</b>", "<b>Alice</b>"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := HumanName(tc.typed)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			again, err := HumanName(got)
			require.NoError(t, err)
			assert.Equal(t, got, again, "a name that is kept is a name that may be typed")
		})
	}
}

func TestHumanNameIsRefused(t *testing.T) {
	t.Parallel()
	for name, typed := range map[string]string{
		"one character too many":           strings.Repeat("é", MostHumanName+1),
		"two lines":                        "Alice\nSmith",
		"a tab":                            "Alice\tSmith",
		"a control character at its end":   "Alice\x00",
		"a line separator":                 "Alice\u2028Smith",
		"a paragraph separator":            "Alice\u2029Smith",
		"text turned around":               "Alice \u202ehtimS",
		"text turned around and back":      "Alice \u2066Smith\u2069",
		"a space of no width":              "Ali\u200bce",
		"a byte order mark":                "Ali\ufeffce",
		"a soft hyphen":                    "Ali\u00adce",
		"a filler that looks like nothing": "\u3164",
		"a joiner at its start":            "\u200dAlice",
		"a joiner after a space":           "Alice \u200cSmith",
		"two joiners":                      "Ali\u200d\u200dce",
		"a joiner after a digit":           "Alice 2\u200c0",
		"bytes that are no text":           "Ali\xffce",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := HumanName(typed)
			assert.Empty(t, got)
			var refused *Refusal
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, connect.CodeInvalidArgument, refused.Code)
			assert.Equal(t, refusal.AccountFieldInvalid, refused.Reason)
			assert.NotContains(t, refused.Say, "Ali", "a refusal does not repeat the name")
		})
	}
}

func TestReadsAsMailbox(t *testing.T) {
	t.Parallel()
	for name, reads := range map[string]bool{
		"boss@acme.example":           true,
		"boss @ acme.example":         true,
		"Mail from boss@acme.example": true,
		"boss\uff20acme.example":      true, // The wide sign.
		"boss\ufe6bacme.example":      true, // The small one.
		"\u7b14@\u8bb0":               true,
		"":                            false,
		"Notes Helper":                false,
		"@acme":                       false,
		"acme@":                       false,
		"@":                           false,
		"@@":                          false,
		"Notes at Acme":               false,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, reads, ReadsAsMailbox(name))
		})
	}
}

func TestHidden(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ kind, value, want string }{
		"an address":                        {KindEmail, "alice@acme.example", "a•••@acme.example"},
		"an address of two characters":      {KindEmail, "al@acme.example", "a•••@acme.example"},
		"an address of one character":       {KindEmail, "a@acme.example", "•••@acme.example"},
		"an address with nothing in front":  {KindEmail, "@acme.example", "•••@acme.example"},
		"an address that quotes another":    {KindEmail, `"a@b"@acme.example`, `"•••@acme.example`},
		"an address whose first has a mark": {KindEmail, "e\u0301lise@acme.example", "e\u0301•••@acme.example"},
		"one character and its mark":        {KindEmail, "e\u0301@acme.example", "•••@acme.example"},
		"the digest of an address":          {KindEmail, "5f2c9a", "•••"},
		"a number":                          {KindPhone, "+15550100123", "•••• 0123"},
		"a short number":                    {KindPhone, "+15550100", "•••• 0100"},
		"a number its end would give away":  {KindPhone, "+1555010", "••••"},
		"the digest of a number":            {KindPhone, "5f2c9a5f2c9a", "••••"},
		"something else after a plus":       {KindPhone, "+1555010x123", "••••"},
		"no number":                         {KindPhone, "", "••••"},
		"a username":                        {KindUsername, "alice.smith", "a•••"},
		"a username of one character":       {KindUsername, "a", "•••"},
		"a username in the form of an address": {
			KindUsername, "alice@acme.example", "a•••@acme.example",
		},
		"no username":                   {KindUsername, "", "•••"},
		"what a provider knows them by": {KindProvider, "alice@acme.example", "•••"},
		"what a company knows them by":  {KindCompany, "1234", "•••"},
		"a kind that is none":           {"", "alice", "•••"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, Hidden(tc.kind, tc.value))
		})
	}
}

// What stands for the hidden part never says how long it was.
func TestHiddenSaysNoLength(t *testing.T) {
	t.Parallel()
	assert.Equal(t, Hidden(KindEmail, "al@acme.example"), Hidden(KindEmail, "alexandria.smith@acme.example"))
	assert.Equal(t, Hidden(KindUsername, "al"), Hidden(KindUsername, "alexandria.smith"))
	assert.Equal(t, Hidden(KindPhone, "+15550123"), Hidden(KindPhone, "+445550990123"))
}
