package service

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRefuseAmbiguousKeys(t *testing.T) {
	t.Parallel()
	refused := map[string]string{
		"a case variant":           `{"a": 1, "A": 2}`,
		"the same key":             `{"a": 1, "a": 2}`,
		"nested":                   `{"x": {"y": {"k": 1, "K": 2}}}`,
		"in a list":                `[{"k": 1, "K": 2}]`,
		"under a list in a config": `{"cors": {"allowed_origins": [{"k": 1, "K": 2}]}}`,
		"a non-ASCII fold":         `{"\u212a": 1, "k": 2}`,
		"the long s":               `{"\u017f": 1, "S": 2}`,
		// A number no float holds is not a reason to stop reading.
		"after an overflowing number":           `{"n": 1e999, "a": 1, "A": 2}`,
		"after a negative overflowing number":   `{"n": -1e999, "k": 1, "K": 2}`,
		"after an overflowing number in a list": `[1e400, {"k": 1, "K": 2}]`,
		"after a number of many digits":         `{"n": 1` + strings.Repeat("0", 400) + `, "a": 1, "A": 2}`,
		// What cannot be read to its end is refused, not waved through.
		"not JSON":             `{"a": `,
		"a truncated list":     `[{"a": 1`,
		"a stray token":        `{"a": 1, "A": 2 x}`,
		"data after the value": `{} {"a": 1, "A": 2}`,
		"a second value":       `{"a": 1} 2`,
		"a missing value":      `{"a": }`,
	}
	for name, text := range refused {
		err := refuseAmbiguousKeys(text)
		require.ErrorIs(t, err, ErrInvalidArgument, name)
	}
	allowed := map[string]string{
		"empty":                  `{}`,
		"distinct keys":          `{"a": 1, "b": {"a": 2}}`,
		"the same key apart":     `{"a": {"k": 1}, "b": {"K": 2}}`,
		"in separate list items": `[{"k": 1}, {"K": 2}]`,
		"scalars":                `"text"`,
		"blank":                  ``,
		"a number alone":         `1e999`,
		"overflow, no repeats":   `{"n": 1e999, "a": 1, "b": 2}`,
	}
	for name, text := range allowed {
		assert.NoError(t, refuseAmbiguousKeys(text), name)
	}
}

func TestRefuseAmbiguousKeys_NamesTheKeyAndNeverAValue(t *testing.T) {
	t.Parallel()
	err := refuseAmbiguousKeys(`{"phone": {"whatsapp": {"access_token_enc": "secret-value", "Access_Token_Enc": "other-value"}}}`)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "access_token_enc")
	assert.NotContains(t, err.Error(), "secret-value")
	assert.NotContains(t, err.Error(), "other-value")
}

func TestFoldKey_AgreesWithEqualFold(t *testing.T) {
	t.Parallel()
	keys := []string{"", "a", "A", "k", "K", "\u212a", "s", "S", "\u017f", "ss", "\u00df", "access_token_enc", "ACCESS_TOKEN_ENC", "\u0130", "i", "\u0131"}
	for _, a := range keys {
		for _, b := range keys {
			assert.Equal(t, strings.EqualFold(a, b), foldKey(a) == foldKey(b), "%q vs %q", a, b)
		}
	}
}
