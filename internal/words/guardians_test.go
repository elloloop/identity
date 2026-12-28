package words

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// guardiansDrawn draws the built-in English words of a kind, with the example's values and what is changed of them.
func guardiansDrawn(t *testing.T, kind string, change map[string]string) (sheet, string) {
	t.Helper()
	fields, secret := exampleOf(kind, "Acme", englishNow)
	for name, given := range change {
		if given == "" {
			delete(fields, name)
			continue
		}
		fields[name] = given
	}
	require.NoError(t, CheckFields(kind, fields, secret))
	sh, err := testShipped(t).sheetOf(kind, englishWords(t, kind), fields, secret, englishLook(), nil, false)
	require.NoError(t, err)
	return sh, englishText(sh)
}

// TestAnInvitationToLookAfterAChild holds it to what an adult has to know before they say yes. The names are what
// somebody typed, so each stands by itself, and nothing says who has the address.
func TestAnInvitationToLookAfterAChild(t *testing.T) {
	t.Parallel()
	sh, said := guardiansDrawn(t, "guardian_invitation", map[string]string{"name": "Alice Smith", "asked_from": values["asked_from"].Example})
	assert.Contains(t, said, "Who asks: Dana Jones\n")
	assert.Contains(t, said, "The child: Sam Smith")
	assert.Contains(t, said, "Say yes only if you know both of them.")
	assert.Contains(t, said, "The invitation works for 7 days.")
	assert.NotContains(t, said, "Alice", "whoever has the address may not be who is meant")
	assert.NotContains(t, said, "Chrome", "which browser whoever asks uses is nobody's news")
	assert.NotContains(t, sh.Subject, "Dana")
	assert.NotContains(t, sh.Subject, "Sam")

	var opens []string
	for _, row := range sh.Lines {
		if row.Is == lineButton {
			opens = append(opens, row.Href)
		}
	}
	assert.Equal(t, []string{"https://app.example.com/guardian-invitation?token=example"}, opens)
}

// TestWhoLooksAfterAChildChanged holds the news to telling every guardian who came or went, and never to take the
// reader's own name for theirs. No name can keep it from being sent.
func TestWhoLooksAfterAChildChanged(t *testing.T) {
	t.Parallel()
	for what, says := range map[string]string{
		"guardian_added":   "What changed: this person looks after the child now\nWho: Bob Jones\nThe child: Sam Smith\n",
		"guardian_removed": "What changed: this person does not look after the child any more\nWho: Bob Jones\nThe child: Sam Smith\n",
	} {
		_, said := guardiansDrawn(t, "guardian_changed", map[string]string{"what": what, "name": "Alice Smith"})
		assert.Contains(t, said, "Hello Alice Smith,", what)
		assert.Contains(t, said, says, what)
		assert.Contains(t, said, "You can take away anybody who came after you.", what)
	}

	_, said := guardiansDrawn(t, "guardian_changed", map[string]string{"guardian": "\u200b", "child": "\u200b", "name": ""})
	assert.Contains(t, said, "Who: a name that cannot be read\nThe child: a name that cannot be read\n")
	assert.True(t, strings.HasPrefix(said, "The people who look after a child in Example have changed."), "what happened is said first")
}

// TestAChildsAccountChanged holds the news to saying what one guardian did, who it was and to which child, and to telling
// the other what they can do about it.
func TestAChildsAccountChanged(t *testing.T) {
	t.Parallel()
	for what, says := range map[string]string{
		"child_password_set":     "the child has a new password",
		"child_username_changed": "the child signs in with another username",
		"child_passkeys_reset":   "the child's passkeys were taken away",
		"child_switched_off":     "the child's account is switched off",
		"child_switched_on":      "the child's account is switched on again",
		"child_deleted":          "the child's account is deleted, with everything in it",
	} {
		_, said := guardiansDrawn(t, "child_changed", map[string]string{"what": what, "name": "Alice Smith"})
		assert.Contains(t, said, "Hello Alice Smith,", what)
		assert.Contains(t, said, "What changed: "+says+"\nWho: Bob Jones\nThe child: Sam Smith\n", what)
		assert.Contains(t, said, "you can take away anybody who came to look after the child after you.", what)
	}

	_, said := guardiansDrawn(t, "child_changed", map[string]string{"guardian": "\u200b", "child": "\u200b", "name": ""})
	assert.Contains(t, said, "Who: a name that cannot be read\nThe child: a name that cannot be read\n")
	assert.True(t, strings.HasPrefix(said, "Somebody who looks after a child with you changed the child's account in Example."),
		"what happened is said first")
}

// TestSomebodyAskedForARelease holds it to what the holder has to do where a stranger is in their account.
func TestSomebodyAskedForARelease(t *testing.T) {
	t.Parallel()
	_, said := guardiansDrawn(t, "account_release_asked", map[string]string{"address": "eve@example.com", "name": ""})
	assert.True(t, strings.HasPrefix(said, "Somebody who is signed in to your account in Example asked “Acme” to let go of it, "+
		"so that eve@example.com opens it"), said)
	assert.Contains(t, said, "Nothing changes until an admin of “Acme” says yes.")
	assert.Contains(t, said, "sign out everywhere. If eve@example.com is not yours, remove it from your account")
	assert.Contains(t, said, "Device: ")

	_, said = guardiansDrawn(t, "account_release_asked", map[string]string{"asked_from": ""})
	assert.NotContains(t, said, "Device")
}

// TestAnAddressKeptForNobody holds the mail to a shared mailbox to telling nobody there anything of an account, and to
// carrying nothing that opens one.
func TestAnAddressKeptForNobody(t *testing.T) {
	t.Parallel()
	sh, said := guardiansDrawn(t, "address_kept", map[string]string{"name": "Alice Smith"})
	assert.Contains(t, said, "“Acme” keeps for nobody")
	assert.Contains(t, said, "it opens no account, and no code is sent to it")
	assert.NotContains(t, said, "Alice")
	assert.NotContains(t, sh.Subject, "Acme")
	assert.Empty(t, sh.Notices)
	for _, name := range []string{"code", "link"} {
		assert.ErrorContains(t, CheckFields("address_kept", map[string]string{"tenant": "Acme"}, map[string]string{name: "1"}),
			"has no "+name)
	}
}

func TestAPlaceThatEndsSoon(t *testing.T) {
	t.Parallel()
	_, said := guardiansDrawn(t, "place_ends_soon", map[string]string{"count": "7", "until": "1767880800000"})
	assert.Contains(t, said, "Days left: 7\nIt ends on: 8 January 2026 at 14:00 UTC\n")
	assert.Contains(t, said, "ask an admin of “Acme” before then")

	_, said = guardiansDrawn(t, "place_ends_soon", map[string]string{"until": ""})
	assert.Contains(t, said, "Days left: 3\n")
	assert.NotContains(t, said, "It ends on")
}
