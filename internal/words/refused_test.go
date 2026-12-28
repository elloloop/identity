package words

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// TestBadWordsAreRefusedForEveryKind starts from the words that ship and spoils them in one way at a time. Each is
// refused with a sentence that names the text and what is wrong with it.
func TestBadWordsAreRefusedForEveryKind(t *testing.T) {
	t.Parallel()
	l, err := Load()
	require.NoError(t, err)
	for _, kind := range testKinds() {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			good, ok := l.builtIn(kind, English)
			require.True(t, ok)
			require.NoError(t, Check(kind, good))
			isMail, hasButton := identity.Kinds[kind].Channel == "mail", good.Button != ""

			body := func(text, rule string) {
				w := good
				w.Body = text
				checkedRefused(t, Check(kind, w), "body", rule)
			}
			subject := func(text, rule string) {
				if !isMail {
					rule = "none" // A text to a phone has no subject, whatever it says.
				}
				w := good
				w.Subject = text
				checkedRefused(t, Check(kind, w), "subject", rule)
			}
			button := func(text, rule string) {
				if !hasButton {
					rule = "no line"
				}
				w := good
				w.Button = text
				checkedRefused(t, Check(kind, w), "button", rule)
			}

			for _, name := range testNamed(kind) {
				body(strings.ReplaceAll(good.Body, "{"+name+"}", "it"), "{"+name+"}")
			}
			for _, text := range []string{"see https://example.com", "see example.com"} {
				body(good.Body+"\n"+text, "address")
				subject(text, "address")
				button(text, "address")
			}
			body(good.Body+"\n{nobody}", "{nobody}")
			subject("To {nobody}", "{nobody}")
			button("To {nobody}", "{nobody}")
			for _, v := range slices.DeleteFunc(ValuesOf(kind), func(v Value) bool { return !v.secret() }) {
				subject("It is {"+v.Name+"}", "{"+v.Name+"}")
			}
			assert.NoError(t, Check(kind, good), "the words that ship are as they were")
		})
	}
}
