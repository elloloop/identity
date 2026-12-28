package ways

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

func TestNewCode(t *testing.T) {
	t.Parallel()

	const runs = 10_000
	seen, small := map[string]bool{}, 0
	for range runs {
		code, err := newCode()
		require.NoError(t, err)
		require.Regexp(t, `^[0-9]{6}$`, code)
		seen[code] = true
		if code[0] == '0' {
			small++
		}
	}

	assert.Positive(t, small, "a code below 100,000 keeps its zeros")
	assert.Greater(t, len(seen), runs*9/10, "codes do not repeat")
}

func TestNewSecret(t *testing.T) {
	t.Parallel()

	one, err := newSecret()
	require.NoError(t, err)
	other, err := newSecret()
	require.NoError(t, err)

	assert.Len(t, one, 43)
	assert.Equal(t, one, url.QueryEscape(one), "it goes into an address as it is")
	assert.NotEqual(t, one, other)

	raw, err := base64.RawURLEncoding.DecodeString(one)
	require.NoError(t, err)
	assert.Len(t, raw, 32)
}

func TestReadCode(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct{ typed, want string }{
		"plain":                       {"012345", "012345"},
		"a space in the middle":       {"123 456", "123456"},
		"a space no line breaks at":   {"123\u00a0456", "123456"},
		"spaces and a line around it": {"  123456\r\n", "123456"},
		"a hyphen":                    {"123-456", "123456"},
		"a dash":                      {"123–456", "123456"},
		"marks for direction":         {"\u200e123456\u200f", "123456"},
		"Arabic digits":               {"٠١٢٣٤٥", "012345"},
		"Persian digits":              {"۱۲۳۷۸۹", "123789"},
		"Devanagari digits":           {"०१२७८९", "012789"},
		"wide digits":                 {"１２３４５６", "123456"},
		"bold digits":                 {"𝟎𝟏𝟐𝟕𝟖𝟗", "012789"},
		"five":                        {"12345", ""},
		"seven":                       {"1234567", ""},
		"letters":                     {"12345a", ""},
		"letters after a code":        {"123456 is it", ""},
		"a sign":                      {"+123456", ""},
		"empty":                       {"", ""},
		"only spaces":                 {"      ", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, readCode(c.typed))
		})
	}
}

func TestDigest(t *testing.T) {
	t.Parallel()

	s := New(Deps{Pepper: []byte("a key of thirty-two bytes, or so.")})
	code := s.digest(ofCode, "attempt-1", "123456")

	assert.Len(t, code, 32)
	assert.Equal(t, code, s.digest(ofCode, "attempt-1", "123456"), "the same twice")
	assert.NotEqual(t, code, s.digest(ofCode, "attempt-2", "123456"), "another attempt")
	assert.NotEqual(t, code, s.digest(ofLink, "attempt-1", "123456"), "a link with the text of a code")
	assert.NotEqual(t, code, s.digest(ofCode, "attempt-1", "123457"), "another code")
	assert.NotEqual(t, code, s.digest(ofCode, "attempt-11", "23456"), "fields that would run together")

	other := New(Deps{Pepper: []byte("another key of thirty-two bytes..")})
	assert.NotEqual(t, code, other.digest(ofCode, "attempt-1", "123456"), "another key")
}

func TestMatches(t *testing.T) {
	t.Parallel()

	s := New(Deps{Pepper: []byte("a key of thirty-two bytes, or so.")})
	right := s.digest(ofCode, "attempt-1", "123456")

	for name, c := range map[string]struct {
		kept   []byte
		secret string
		want   bool
	}{
		"right":                         {right, "123456", true},
		"wrong":                         {right, "123457", false},
		"no digest":                     {nil, "123456", false},
		"no secret":                     {right, "", false},
		"no secret, and its own digest": {s.digest(ofCode, "attempt-1", ""), "", false},
		"neither":                       {nil, "", false},
		"a digest of another length":    {right[:16], "123456", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, s.matches(c.kept, ofCode, "attempt-1", c.secret))
		})
	}
}

// TestACodeProvesTheWholeName fails where a name has a part that an attempt does not keep: whoever holds the name would
// then not be found by a right code.
func TestACodeProvesTheWholeName(t *testing.T) {
	t.Parallel()

	want := identity.Name{
		Kind: identity.KindEmail, Value: codesDigest("new key", "alice@acme.example"), Address: "alice@acme.example",
		Domain: "acme.example", KeyVersion: 2, Before: codesDigest("old key", "alice@acme.example"),
	}
	parts := reflect.ValueOf(want)
	for i := range parts.NumField() {
		if part := parts.Type().Field(i).Name; part != "Source" { // No code goes to a provider's account.
			require.False(t, parts.Field(i).IsZero(), "this test says nothing of %s", part)
		}
	}

	challenge, err := keep(challengeFor(want))
	require.NoError(t, err)
	attempt := identity.ProofAttempt{Kind: want.Kind, Value: want.Value, Challenge: challenge}
	read, err := kept[codeChallenge](attempt)
	require.NoError(t, err)

	assert.Equal(t, want, read.provedBy(identity.KindEmail, attempt))
}

func TestKept(t *testing.T) {
	t.Parallel()

	of := func(challenge string) identity.ProofAttempt {
		return identity.ProofAttempt{ID: "attempt-1", Challenge: json.RawMessage(challenge)}
	}

	t.Run("what was kept comes back", func(t *testing.T) {
		t.Parallel()
		for _, want := range []codeChallenge{
			{Address: "alice@acme.example", Domain: "acme.example", Link: []byte{1, 2, 3}},
			{Domain: "acme.example", KeyVersion: 2},
			{Domain: "acme.example", KeyVersion: 2, Before: "a digest"},
			{Address: codesNumber},
			{},
		} {
			challenge, err := keep(want)
			require.NoError(t, err)

			got, err := kept[codeChallenge](identity.ProofAttempt{Challenge: challenge})
			require.NoError(t, err)
			assert.Equal(t, want, got)
		}
	})

	t.Run("a question that was never sent", func(t *testing.T) {
		t.Parallel()
		for _, challenge := range []string{"", "{}", " {} ", "null"} {
			got, err := kept[codeChallenge](of(challenge))
			require.NoError(t, err, "%q", challenge)
			assert.Zero(t, got, "%q", challenge)
		}
	})

	t.Run("what nobody kept there", func(t *testing.T) {
		t.Parallel()
		for name, challenge := range map[string]string{
			"an unknown field":  `{"address":"alice@acme.example","alice":1}`,
			"another type":      `{"address":["alice@acme.example"]}`,
			"no JSON":           `alice@acme.example`,
			"cut off":           `{"address":"alice@acme.example`,
			"a list":            `["alice@acme.example"]`,
			"a digest is wrong": `{"link":"alice@acme.example"}`,
		} {
			got, err := kept[codeChallenge](of(challenge))
			require.Error(t, err, name)
			assert.Zero(t, got, name)
			assert.Contains(t, err.Error(), "attempt-1", name)
			assert.NotContains(t, err.Error(), "alice", name)
		}
	})
}

func TestSent(t *testing.T) {
	t.Parallel()

	mail := identity.Name{Kind: identity.KindEmail, Value: "alice@acme.example", Address: "alice+news@acme.example", Domain: "acme.example"}
	number := identity.Name{Kind: identity.KindPhone, Value: codesNumber, Address: codesNumber}
	typed := "Alice+News@Acme.example"
	hidden := identity.Hidden(identity.KindEmail, mail.Address)

	for name, c := range map[string]struct {
		st       identity.Start
		n        identity.Name
		signedIn bool
		want     string
	}{
		"typed by nobody we know":       {identity.Start{Address: typed}, mail, false, typed},
		"typed in a session":            {identity.Start{Address: typed}, mail, true, hidden},
		"picked in a session":           {identity.Start{Address: mail.Address, IdentifierID: "identifier-1"}, mail, true, hidden},
		"picked as a second step":       {identity.Start{Address: mail.Address, IdentifierID: "identifier-1", AfterProofID: "attempt-0"}, mail, false, hidden},
		"a number":                      {identity.Start{Address: "+1 555 0100"}, number, false, "+1 555 0100"},
		"a number picked in a session":  {identity.Start{Address: codesNumber, IdentifierID: "identifier-2"}, number, true, identity.Hidden(identity.KindPhone, codesNumber)},
		"a number typed as second step": {identity.Start{Address: "+1 555 0100", AfterProofID: "attempt-0"}, number, false, "+1 555 0100"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, identity.CodeSent{Shown: c.want, Digits: 6, From: codesFrom}, sent(c.st, c.n, codesFrom, c.signedIn))
		})
	}
	assert.NotContains(t, hidden, "alice")
}

func TestCodeFields(t *testing.T) {
	t.Parallel()

	w := newCodesWorld()
	w.names.held["account-alice"] = []identity.Identifier{{
		ID: "work", Kind: identity.KindEmail, Address: "alice@acme.example", State: identity.IdentifierActive,
	}}
	w.proved.of["by-mail"] = []identity.SessionProof{{Way: identity.WayEmailCode, IdentifierID: "work"}}
	w.proved.of["by-passkey"] = []identity.SessionProof{{Way: identity.WayPasskey, CredentialID: "passkey-1"}}
	a := identity.ProofAttempt{ExpiresAtMs: codesNow + 600_000}

	for kind, want := range map[string]map[string]string{
		"sign_in_code":        {"expires_in": "600"},
		"add_address_code":    {"expires_in": "600", "account": "a•••@acme.example"},
		"merge_code":          {"expires_in": "600", "account": "a•••@acme.example"},
		"add_phone_code_text": {"expires_in": "600"},
	} {
		fields, err := w.codeFields(codesContext(t, identity.Caller{UserID: "account-alice", SID: "by-mail"}), a, kind)
		require.NoError(t, err, kind)
		assert.Equal(t, want, fields, kind)

		delete(want, "account")
		fields, err = w.codeFields(codesContext(t, identity.Caller{UserID: "account-alice", SID: "by-passkey"}), a, kind)
		require.NoError(t, err, kind)
		assert.Equal(t, want, fields, "%s: no address to name", kind)
	}

	// A kind that names nobody does not ask who it is.
	w.proved.err = errCodesDown
	ctx := codesContext(t, identity.Caller{UserID: "account-alice", SID: "by-mail"})
	_, err := w.codeFields(ctx, a, "add_phone_code_text")
	require.NoError(t, err)
	_, err = w.codeFields(ctx, a, "add_address_code")
	require.ErrorIs(t, err, errCodesDown)
}
