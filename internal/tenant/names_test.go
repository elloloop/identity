package tenant

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// makingNames refuses what is longer than it may be and what looks like a page.
type makingNames struct{ t *testing.T }

func (n makingNames) CheckTyped(field, text string, most int, lines bool) error {
	assert.Equal(n.t, "name", field)
	assert.False(n.t, lines, "a name is one line")
	if utf8.RuneCountInString(text) > most || strings.Contains(text, "/") {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.TypedAddress, "not this one")
	}
	return nil
}

func TestServiceTidyName(t *testing.T) {
	t.Parallel()
	s := New(Deps{Names: makingNames{t}})
	longest := strings.Repeat("é", identity.MostTenantName)
	for name, test := range map[string]struct {
		typed, want string
		refused     refusal.Reason
	}{
		"a name":                  {typed: "Acme", want: "Acme"},
		"blanks around":           {typed: " \tAcme Ltd \n", want: "Acme Ltd"},
		"the longest":             {typed: longest, want: longest},
		"one character more":      {typed: longest + "é", refused: refusal.TypedAddress},
		"nothing":                 {typed: "", refused: refusal.TenantNameInvalid},
		"only blanks":             {typed: " \t\u00a0", refused: refusal.TenantNameInvalid},
		"no UTF-8":                {typed: "Ac\xffme", refused: refusal.TenantNameInvalid},
		"what CheckTyped refuses": {typed: "acme.example/pay", refused: refusal.TypedAddress},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := s.tidyName(test.typed)
			if test.refused != "" {
				makingRefused(t, err, connect.CodeInvalidArgument, test.refused)
				assert.Empty(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestTidyDomain(t *testing.T) {
	t.Parallel()
	label := strings.Repeat("a", 63)
	for name, test := range map[string]struct{ typed, want string }{
		"upper case":                   {"Acme.Example", "acme.example"},
		"blanks around":                {" acme.example ", "acme.example"},
		"a last dot":                   {"acme.example.", "acme.example"},
		"another script":               {"Пример.example", "xn--e1afmkfd.example"},
		"its written form":             {"xn--e1afmkfd.example", "xn--e1afmkfd.example"},
		"a hyphen inside":              {"acme-one.example", "acme-one.example"},
		"a label of 63":                {label + ".example", label + ".example"},
		"nothing":                      {"", ""},
		"only a dot":                   {".", ""},
		"two last dots":                {"acme.example..", ""},
		"a dot in front":               {".acme.example", ""},
		"an empty label":               {"acme..example", ""},
		"no dot":                       {"localhost", ""},
		"a wildcard":                   {"*.acme.example", ""},
		"a page":                       {"https://acme.example", ""},
		"a page without a scheme":      {"acme.example/pay", ""},
		"a port":                       {"acme.example:443", ""},
		"an address":                   {"alice@acme.example", ""},
		"a blank inside":               {"acme one.example", ""},
		"an underscore":                {"_dmarc.acme.example", ""},
		"a hyphen at the end":          {"acme-.example", ""},
		"an IP address":                {"192.0.2.1", ""},
		"an IP address of version 6":   {"2001:db8::1", ""},
		"a label of 64":                {label + "a.example", ""},
		"more than 253 in all":         {strings.Repeat("abcdefg.", 31) + "example", ""},
		"a character DNS has none for": {"acme\u2028.example", ""},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := tidyDomain(test.typed)
			if test.want == "" {
				makingRefused(t, err, connect.CodeInvalidArgument, refusal.DomainInvalid)
				assert.Empty(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestWhyGiven(t *testing.T) {
	t.Parallel()
	why, err := whyGiven(identity.Caller{Reason: "Asked for by its owner."})
	require.NoError(t, err)
	assert.Equal(t, "Asked for by its owner.", why)

	_, err = whyGiven(identity.Caller{Credential: "console"})
	makingRefused(t, err, connect.CodeInvalidArgument, refusal.TenantReasonInvalid)
}

func TestStaffChange(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		caller identity.Caller
		want   string
	}{
		"a person of the staff": {
			identity.Caller{UserID: "sam", Staff: true, SID: "sams-session", Network: "192.0.2.1", Reason: `Asked for by "Acme".`},
			`{"what": "tenant_suspended", "reason": "Asked for by \"Acme\"."}`,
		},
		"a credential with no reason": {identity.Caller{Credential: "console"}, `{"what": "tenant_suspended"}`},
	} {
		t.Run(name, func(t *testing.T) {
			line, err := staffChange(test.caller, "acme", "acme", "tenant_suspended")
			require.NoError(t, err)
			assert.Equal(t, "staff_change", line.EventType)
			assert.Equal(t, "acme", line.TenantID)
			assert.Equal(t, "acme", line.Target)
			assert.True(t, line.Success)
			assert.JSONEq(t, test.want, string(line.Details))

			whole, err := json.Marshal(line)
			require.NoError(t, err)
			for _, who := range []string{"sam", "192.0.2.1", "console"} {
				assert.NotContains(t, string(whole), who, "who it was stays out")
			}
		})
	}
}
