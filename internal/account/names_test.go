package account

import (
	"context"
	"errors"
	"strings"
	"testing"
	"unicode"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// namesBrokenRules cannot say whose a domain is.
type namesBrokenRules struct {
	identity.Rules
	err error
}

func (r namesBrokenRules) Controller(context.Context, string) (*identity.Controller, error) {
	return nil, r.err
}

func TestTyped(t *testing.T) {
	t.Parallel()
	acme := &identity.Controller{TenantID: "tenant-acme", DomainID: "domain-1", Domain: "acme.example"}
	rules := &profileRules{by: map[string]*identity.Controller{"acme.example": acme, "acme.test": acme}}
	s := New(Deps{Rules: rules})

	for _, tc := range []struct {
		name, kind, typed string
		want              identity.Name
	}{
		{
			"an address on another name of a company's domain", identity.KindEmail, " Alice@Acme.test ",
			identity.Name{Kind: identity.KindEmail, Value: "alice@acme.example", Address: "alice@acme.test", Domain: "acme.test"},
		},
		{
			"an address on its main domain", identity.KindEmail, "alice@acme.example",
			identity.Name{Kind: identity.KindEmail, Value: "alice@acme.example", Address: "alice@acme.example", Domain: "acme.example"},
		},
		{
			"an address on a domain nobody controls", identity.KindEmail, "alice@beta.example",
			identity.Name{Kind: identity.KindEmail, Value: "alice@beta.example", Address: "alice@beta.example", Domain: "beta.example"},
		},
		{
			"a phone", identity.KindPhone, "+1 555 0100",
			identity.Name{Kind: identity.KindPhone, Value: "+15550100", Address: "+15550100"},
		},
		{
			"a username", identity.KindUsername, "Alice",
			identity.Name{Kind: identity.KindUsername, Value: "alice"},
		},
		{
			"a username with a domain", identity.KindUsername, "alice@acme.test",
			identity.Name{Kind: identity.KindUsername, Value: "alice@acme.example", Address: "alice@acme.test", Domain: "acme.test"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s.Typed(t.Context(), tc.kind, tc.typed)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
	t.Run("what cannot be read is refused", func(t *testing.T) {
		for kind, reason := range map[string]refusal.Reason{
			identity.KindEmail: refusal.IdentifierInvalid, identity.KindPhone: refusal.IdentifierInvalid,
			identity.KindUsername: refusal.UsernameInvalid,
		} {
			_, err := s.Typed(t.Context(), kind, "?")
			requireProfileRefusal(t, err, connect.CodeInvalidArgument, reason)
		}
	})
	t.Run("nobody types an account at a provider", func(t *testing.T) {
		for _, kind := range []string{identity.KindProvider, identity.KindCompany, ""} {
			_, err := s.Typed(t.Context(), kind, "1001")
			requireProfileFault(t, err)
		}
	})
	t.Run("whose the domain is cannot be read", func(t *testing.T) {
		broken := errors.New("the settings are away")
		_, err := New(Deps{Rules: namesBrokenRules{err: broken}}).Typed(t.Context(), identity.KindEmail, "alice@acme.example")
		require.ErrorIs(t, err, broken)
		requireProfileFault(t, err)
		assert.NotContains(t, err.Error(), "alice")
	})
}

func TestEmailName(t *testing.T) {
	t.Parallel()
	const accented = "bücher.example"
	const inASCII = "xn--bcher-kva.example"
	longest := strings.Repeat("a", 64) + "@" + strings.Repeat("ａ", 63) + "." + strings.Repeat("ｂ", 20) + "c.com"
	require.Len(t, longest, 320)

	for _, tc := range []struct{ name, typed, value, address, domain string }{
		{"as it is", "alice@acme.example", "alice@acme.example", "alice@acme.example", "acme.example"},
		{"capitals and blanks around", " Alice.Doe@Acme.EXAMPLE\t", "alice.doe@acme.example", "alice.doe@acme.example", "acme.example"},
		{"a tag at Google", "a.lice+news@gmail.com", "alice@gmail.com", "a.lice+news@gmail.com", "gmail.com"},
		{"Google's other domain", "a.lice@googlemail.com", "alice@gmail.com", "a.lice@gmail.com", "gmail.com"},
		{"a tag and dots elsewhere", "a.lice+news@acme.example", "a.lice@acme.example", "a.lice+news@acme.example", "acme.example"},
		{"a domain in another script", "alice@" + accented, "alice@" + inASCII, "alice@" + inASCII, inASCII},
		{"the same domain in ASCII", "alice@" + inASCII, "alice@" + inASCII, "alice@" + inASCII, inASCII},
		{"the dot that ends a domain", "alice@acme.example.", "alice@acme.example", "alice@acme.example", "acme.example"},
		{"a domain that is only for tests", "alice@acme.test", "alice@acme.test", "alice@acme.test", "acme.test"},
		{
			"64 bytes before the @", strings.Repeat("a", 64) + "@acme.example", strings.Repeat("a", 64) + "@acme.example",
			strings.Repeat("a", 64) + "@acme.example", "acme.example",
		},
		{
			"320 bytes", longest, strings.Repeat("a", 64) + "@" + strings.Repeat("a", 63) + "." + strings.Repeat("b", 20) + "c.com",
			strings.Repeat("a", 64) + "@" + strings.Repeat("a", 63) + "." + strings.Repeat("b", 20) + "c.com",
			strings.Repeat("a", 63) + "." + strings.Repeat("b", 20) + "c.com",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := emailName(tc.typed)
			require.NoError(t, err)
			assert.Equal(t, identity.Name{Kind: identity.KindEmail, Value: tc.value, Address: tc.address, Domain: tc.domain}, got)
		})
	}
	for name, typed := range map[string]string{
		"nothing":                 "",
		"no @":                    "alice.acme.example",
		"two @":                   "alice@acme@acme.example",
		"nothing before the @":    "@acme.example",
		"only a tag before the @": "+news@acme.example",
		"no domain":               "alice@",
		"a domain of one word":    "alice@acme",
		"65 bytes before the @":   strings.Repeat("a", 65) + "@acme.example",
		"321 bytes":               longest + "m",
		"somebody's own network":  "alice@mail.internal",
		"a machine's own name":    "alice@mail.localhost",
		"a domain that never is":  "alice@acme.invalid",
		"a display name":          "Alice <alice@acme.example>",
		"brackets":                "<alice@acme.example>",
		"quotes":                  `"alice doe"@acme.example`,
		"a comment":               "alice(work)@acme.example",
		"two addresses":           "alice@acme.example,bob@acme.example",
		"a line break":            "alice@acme.example\nBcc: bob@acme.example",
		"a line break inside":     "ali\r\nce@acme.example",
		"a blank inside":          "ali ce@acme.example",
		"a letter nobody sees":    "ali\u200bce@acme.example",
		"a zero byte":             "alice\x00@acme.example",
		"no text":                 "alice\xff@acme.example",
		"an address of a machine": "alice@[192.0.2.1]",
		"two dots":                "alice..doe@acme.example",
		"a dot in front":          ".alice@acme.example",
		"a tab in the domain":     "alice@acme\texample.com",
		"a space in the domain":   "alice@acme example.com",
		"a backspace":             "alice\x08@acme.example",
		"a delete":                "alice\x7f@acme.example",
		"a throwaway mailbox":     "alice@mailinator.com",
		"one under its own name":  "alice@box.mailinator.com",
	} {
		t.Run(name, func(t *testing.T) {
			got, err := emailName(typed)
			requireProfileRefusal(t, err, connect.CodeInvalidArgument, refusal.IdentifierInvalid)
			assert.Empty(t, got)
			assert.NotContains(t, err.Error(), "alice")
		})
	}
}

func FuzzEmailName(f *testing.F) {
	for _, seed := range []string{
		"alice@acme.example", "A.Lice+news@GoogleMail.com", "alice@bücher.example", "alice@acme.example\nBcc: x", "@", "a@b.c.",
		"ａlice@acme.example", "\"a\"@acme.example", "alice@acme.example..",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, typed string) {
		first, err := emailName(typed)
		if err != nil {
			return
		}
		again, err := emailName(first.Value)
		require.NoError(t, err)
		assert.Equal(t, first.Value, again.Value, "reading a value again gives the same")
		assert.Equal(t, first.Domain, again.Domain)
		for _, text := range []string{first.Value, first.Address, first.Domain} {
			assert.False(t, strings.ContainsFunc(text, unicode.IsControl), "%q", text)
			assert.Equal(t, strings.ToLower(text), text)
		}
		assert.True(t, strings.HasSuffix(first.Address, "@"+first.Domain))
		assert.True(t, strings.HasSuffix(first.Value, "@"+first.Domain))
	})
}

func TestMailDomain(t *testing.T) {
	t.Parallel()
	for typed, want := range map[string]string{
		"acme.example":                          "acme.example",
		"Mail.Acme.Example.":                    "mail.acme.example",
		"googlemail.com":                        "gmail.com",
		"bücher.example":                        "xn--bcher-kva.example",
		strings.Repeat("a", 63) + ".example":    strings.Repeat("a", 63) + ".example",
		strings.Repeat("a.", 122) + "example":   strings.Repeat("a.", 122) + "example",
		strings.Repeat("a", 64) + ".example":    "",
		strings.Repeat("ab.", 82) + "example.x": "",
		"":                                      "",
		".":                                     "",
		"example":                               "",
		"acme..example":                         "",
		".acme.example":                         "",
		"-acme.example":                         "",
		"acme-.example":                         "",
		"ac_me.example":                         "",
		"acme.localdomain":                      "",
		"printer.local":                         "",
		"local":                                 "",
	} {
		got, ok := mailDomain(typed)
		assert.Equal(t, want, got, "%q", typed)
		assert.Equal(t, want != "", ok, "%q", typed)
	}
}

func TestPhoneName(t *testing.T) {
	t.Parallel()
	for name, typed := range map[string]string{
		"as it is":               "+15550100",
		"blanks and brackets":    " +1 (555) 01-00 ",
		"dots":                   "+1.555.0100",
		"other blanks and lines": "+1\u00a0555\u20130100",
		"00 for +":               "0015550100",
		"00 with blanks":         " 00 1 555 0100 ",
		"00 with dashes":         "00-1-555-0100",
		"00 with brackets":       "00 1 (555) 01-00",
		"00 in brackets":         "(00) [1] 555.0100",
		"a blank within the 00":  "0 0 1 555 0100",
	} {
		t.Run(name, func(t *testing.T) {
			got, err := phoneName(typed)
			require.NoError(t, err)
			assert.Equal(t, identity.Name{Kind: identity.KindPhone, Value: "+15550100", Address: "+15550100"}, got)
		})
	}
	t.Run("fifteen digits", func(t *testing.T) {
		got, err := phoneName("+155501001234567")
		require.NoError(t, err)
		assert.Equal(t, "+155501001234567", got.Value)
	})
	for name, typed := range map[string]string{
		"nothing":                  "",
		"00 alone":                 "00",
		"+ alone":                  "+",
		"00 and a +":               "00+15550100",
		"a + and 00":               "+0015550100",
		"000":                      "00015550100",
		"00 and seven digits":      "001555010",
		"00 and sixteen digits":    "001555010012345678",
		"one 0":                    "015550100",
		"no country":               "5550100",
		"a country that begins 0":  "+05550100",
		"seven digits":             "+1555010",
		"sixteen digits":           "+1555010012345678",
		"letters":                  "+1555CALLNOW",
		"an extension":             "+15550100x12",
		"digits of another script": "+1555\u0660\u0661\u0660\u0660",
		"two +":                    "++15550100",
		"a line break":             "+1555\n0100",
		"far too long":             "+15550100" + strings.Repeat(" ", typedMost),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := phoneName(typed)
			requireProfileRefusal(t, err, connect.CodeInvalidArgument, refusal.IdentifierInvalid)
			assert.Empty(t, got)
			assert.NotContains(t, err.Error(), "555")
		})
	}
}

func TestUsernameName(t *testing.T) {
	t.Parallel()
	for typed, want := range map[string]string{
		"bob":                   "bob",
		" Alice_Doe-1 ":         "alice_doe-1", //nolint:gocritic // The blanks are what is tested.
		"a.b.c":                 "a.b.c",
		strings.Repeat("a", 32): strings.Repeat("a", 32),
		"admins":                "admins",
		"alice-at":              "alice-at",
		// Nobody is given one of these today, and whoever has it signs in.
		"Support": "support", ".alice": ".alice", "ali..ce": "ali..ce", "alice-at-acme.example": "alice-at-acme.example",
	} {
		got, err := usernameName(typed)
		require.NoError(t, err, "%q", typed)
		assert.Equal(t, identity.Name{Kind: identity.KindUsername, Value: want}, got, "%q", typed)
	}
	for typed, want := range map[string]string{
		"Alice@Acme.example":   "acme.example",
		"alice@bücher.example": "xn--bcher-kva.example",
	} {
		got, err := usernameName(typed)
		require.NoError(t, err, "%q", typed)
		assert.Equal(t, identity.Name{
			Kind: identity.KindUsername, Value: "alice@" + want, Address: "alice@" + want, Domain: want,
		}, got, "%q", typed)
	}

	wrong := []string{
		"", "al", strings.Repeat("a", 33), "ali ce", "alice!", "älice", "ali\nce", "alice@", "alice@acme", "alice@acme.example@acme.example", "al@acme.example",
		"@acme.example", "alice@printer.local", "alice" + strings.Repeat(" ", typedMost), "alice\xff",
	}
	for _, typed := range wrong {
		got, err := usernameName(typed)
		requireProfileRefusal(t, err, connect.CodeInvalidArgument, refusal.UsernameInvalid)
		assert.Empty(t, got, "%q", typed)
	}
}

func TestMayBeGiven(t *testing.T) {
	t.Parallel()
	s := &Service{}
	for _, typed := range []string{"bob", "a.b.c", "admins", "alice-at", "alice@acme.example", "alice@support.example"} {
		n, err := usernameName(typed)
		require.NoError(t, err, "%q", typed)
		require.NoError(t, s.MayBeGiven(n), "%q", typed)
	}
	require.NoError(t, s.MayBeGiven(identity.Name{Kind: identity.KindEmail, Value: "support@acme.example"}), "an address is no username")

	never := []string{".alice", "alice.", "ali..ce", "alice-at-acme.example", ".alice@acme.example"}
	for _, word := range []string{"support", "admin", "postmaster", "no-reply", "help.desk", "team"} {
		never = append(never, word, strings.ToUpper(word), word+"@acme.example")
	}
	for _, typed := range never {
		n, err := usernameName(typed)
		require.NoError(t, err, "%q", typed)
		requireProfileRefusal(t, s.MayBeGiven(n), connect.CodeInvalidArgument, refusal.UsernameInvalid)
	}
}

func TestCurrent(t *testing.T) {
	t.Parallel()
	acme := &identity.Controller{TenantID: "tenant-acme", Domain: "acme.example"}
	s := New(Deps{
		Rules:      &profileRules{by: map[string]*identity.Controller{"acme.example": acme, "acme.test": acme}},
		PublicMail: namesPublicMail{},
	})
	at := func(kind, value, domain string) identity.Name {
		return identity.Name{Kind: kind, Value: value, Address: "Alice+news@" + domain, Domain: domain}
	}
	digest := at(identity.KindEmail, "a1b2", "acme.test")
	digest.KeyVersion = 1
	phone := identity.Name{Kind: identity.KindPhone, Value: "+15550100", Address: "+15550100"}

	for _, tc := range []struct {
		name     string
		was, now identity.Name
	}{
		{
			"on a domain that became another name of the main one",
			at(identity.KindEmail, "alice@acme.test", "acme.test"), at(identity.KindEmail, "alice@acme.example", "acme.test"),
		},
		{
			"on a domain that became the main one",
			at(identity.KindEmail, "alice@acme.test", "acme.example"), at(identity.KindEmail, "alice@acme.example", "acme.example"),
		},
		{
			"on a domain that is nobody's any more",
			at(identity.KindEmail, "alice@acme.example", "beta.example"), at(identity.KindEmail, "alice@beta.example", "beta.example"),
		},
		{
			"a username",
			at(identity.KindUsername, "alice@acme.test", "acme.test"), at(identity.KindUsername, "alice@acme.example", "acme.test"),
		},
		{"a digest stays under what it was made of", digest, digest},
		{"a phone", phone, phone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := s.Current(t.Context(), tc.was)
			require.NoError(t, err)
			assert.Equal(t, tc.now, got)
		})
	}

	t.Run("whose the domain is cannot be read", func(t *testing.T) {
		t.Parallel()
		broken := errors.New("broken")
		s := New(Deps{Rules: namesBrokenRules{err: broken}, PublicMail: namesPublicMail{}})
		_, err := s.Current(t.Context(), at(identity.KindEmail, "alice@acme.test", "acme.test"))
		assert.ErrorIs(t, err, broken)
	})
}

func TestUnderMain(t *testing.T) {
	t.Parallel()
	acme := &identity.Controller{TenantID: "tenant-acme", Domain: "acme.example"}
	at := func(kind, domain string) identity.Name {
		return identity.Name{Kind: kind, Value: "alice@" + domain, Address: "alice+news@" + domain, Domain: domain}
	}
	moved := func(kind string) identity.Name {
		n := at(kind, "acme.test")
		n.Value = "alice@acme.example"
		return n
	}
	phone := identity.Name{Kind: identity.KindPhone, Value: "+15550100", Address: "+15550100"}

	assert.Equal(t, at(identity.KindEmail, "acme.test"), underMain(at(identity.KindEmail, "acme.test"), nil), "nobody controls it")
	assert.Equal(t, at(identity.KindEmail, "acme.example"), underMain(at(identity.KindEmail, "acme.example"), acme), "the main domain")
	assert.Equal(t, moved(identity.KindEmail), underMain(at(identity.KindEmail, "acme.test"), acme), "another name of it")
	assert.Equal(t, moved(identity.KindUsername), underMain(at(identity.KindUsername, "acme.test"), acme), "a username")
	assert.Equal(t, phone, underMain(phone, acme), "a phone")
}

func TestNameOf(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		row  identity.Identifier
		want identity.Name
	}{
		"an address": {
			profileEmail("alice@acme.example"),
			identity.Name{Kind: identity.KindEmail, Value: "alice@acme.example", Address: "alice@acme.example", Domain: "acme.example"},
		},
		"a digest": {
			identity.Identifier{Kind: identity.KindEmail, Value: "digest", Domain: "acme.example", ValueKeyVersion: 2},
			identity.Name{Kind: identity.KindEmail, Value: "digest", Domain: "acme.example", KeyVersion: 2},
		},
		"an account at a provider": {
			identity.Identifier{
				Kind: identity.KindProvider, Source: "google", Value: "1001", Address: "alice@acme.example", Domain: "acme.example",
			},
			namesAtGoogle("1001", "alice@acme.example"),
		},
	} {
		assert.Equal(t, tc.want, tc.row.Name(), name)
	}
}
