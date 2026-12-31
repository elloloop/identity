package words

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// TestSurfacesFollowTheSettings sets one setting after the other, as whoever makes a project ready does, and holds
// the list to change where a person would see it and nowhere else, until nothing in it is the server's or missing.
func TestSurfacesFollowTheSettings(t *testing.T) {
	t.Parallel()
	w := projectWordsIn(t)
	table := &surfacesTable{own: map[string]string{}, host: surfacesHost(), showsHost: true}
	ways := surfacesWays()
	list := func() []identity.Surface {
		t.Helper()
		rows, err := surfacesList(w, table, ways)
		require.NoError(t, err)
		require.Len(t, rows, len(identity.SurfaceIDs)+2)
		return rows
	}

	// The project set nothing, and people see the server's values. Phones are off, so nobody gets a text.
	ways.Allowed = []string{identity.WayEmailCode, identity.WayAuthenticator, identity.WayPasskey}
	want := surfacesAll(stateHost, stateHost)
	want["text_from"] = stateOK
	assert.Equal(t, want, surfacesStates(list()))
	ways = surfacesWays()
	assert.Equal(t, surfacesAll(stateHost, stateHost), surfacesStates(list()))

	// It shows nothing of the server's. A provider still shows whoever registered the client.
	table.showsHost = false
	now := list()
	assert.Equal(t, surfacesAll(stateMissing, stateHost), surfacesStates(now))

	left := surfacesOwn()
	for _, step := range []struct {
		setting string
		changes []string
	}{
		// The name stands wherever no other is set for the place. A text has it too, and no account to leave from.
		{"look.name", []string{"text_from", "authenticator", "own_pages"}},
		// With no address for answers, they go where the mail came from.
		{"look.sender_address", []string{"mail_from", "mail_reply_to"}},
		{"look.reply_to", []string{"mail_reply_to"}},
		{"look.link_base", []string{"mail_links", "invitation_page"}},
		{"phone.sms.source", []string{"text_from"}},
		{"look.text_name", []string{"text_from"}},
		{"look.authenticator_name", []string{"authenticator"}},
		{"passkey.rp_id", []string{"passkey_prompt"}},
		// One page of two is not enough.
		{"look.terms_url", []string{"legal_links"}},
		{"look.privacy_url", []string{"legal_links"}},
		{"look.default_language", []string{"languages"}},
		{"oauth.google.client_id", []string{"provider:google"}},
		{"oauth.github.client_id", []string{"provider:github"}},
	} {
		table.own[step.setting] = left[step.setting]
		delete(left, step.setting)
		before := now
		now = list()
		var changed []string
		for i, row := range now {
			if row != before[i] {
				changed = append(changed, row.ID)
			}
			if row.State != stateOK {
				assert.Contains(t, left, row.Setting, "%s names a setting that is set already, after %s", row.ID, step.setting)
			}
		}
		assert.Equal(t, step.changes, changed, step.setting)
	}
	assert.Equal(t, surfacesAll(stateOK, stateOK), surfacesStates(now))

	// The name in front of the address is the project's own until it sets another for its mail.
	table.own["look.sender_name"] = "Acme Mail"
	assert.Equal(t, `Acme Mail <hello@mail.example.com>`, list()[0].Shows)

	// The records of its sender go. Its mail leaves from the server's address meanwhile, and answers still go to the
	// address it set for them.
	table.notReady = true
	want = surfacesAll(stateOK, stateOK)
	want["mail_from"] = stateHost
	assert.Equal(t, want, surfacesStates(list()))
}
