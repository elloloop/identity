package words

import (
	"encoding/json"
	"html"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// TestAnAdminRewordsTheCode is somebody who is signed in to one project and words the sign-in code of another: tried,
// saved, seen in a real message, taken away and written again.
func TestAnAdminRewordsTheCode(t *testing.T) {
	t.Parallel()
	w := projectWordsIn(t)

	// drawn is a real code as a person of the project named gets it.
	drawn := func() identity.Drawn {
		t.Helper()
		fields, _ := exampleOf("sign_in_code", "", projectWordsNow)
		raw, err := json.Marshal(fields)
		require.NoError(t, err)
		ctx := identity.WithProject(w.ctx, identity.Project{ID: w.other, Look: projectWordsLook()})
		message, err := w.Draw(ctx, identity.Outgoing{
			ID: identity.NewID(), ProjectID: w.other, Kind: "sign_in_code", Channel: "mail", ToAddress: "bob@acme.example",
			Language: English, Fields: raw,
		}, map[string]string{"code": "908172"})
		require.NoError(t, err)
		return message
	}
	own := func() []identity.Words {
		t.Helper()
		listed, err := w.ListKinds(w.ctx, w.other)
		require.NoError(t, err)
		assert.Len(t, listed.Kinds, len(identity.Kinds))
		assert.Equal(t, w.kept(t, w.other), listed.Own)
		return listed.Own
	}
	assert.Empty(t, own())
	builtIn := drawn()
	assert.Contains(t, builtIn.Text, "908172")

	_, err := w.SetWords(w.ctx, w.other, projectWordsOf("Come in with your code."))
	refused := projectWordsRefused(t, err, connect.CodeInvalidArgument, refusal.WordsRefused)
	assert.Contains(t, refused.Say, "{code}", "it says what to put right")
	assert.Empty(t, own())

	reworded := projectWordsOf("Come in with {code}.")
	preview, err := w.Preview(w.ctx, PreviewOf{ProjectID: w.other, Kind: "sign_in_code", Language: English, Words: &reworded})
	require.NoError(t, err)
	assert.Contains(t, preview.Text, "Come in with 123456.")
	assert.Empty(t, own(), "to try words keeps none")
	assert.Equal(t, builtIn, drawn())

	first, err := w.SetWords(w.ctx, w.other, reworded)
	require.NoError(t, err)
	assert.Equal(t, []identity.Words{first}, own())
	assert.Empty(t, w.kept(t, w.home))
	lines := w.lines(t, w.other)
	require.Len(t, lines, 1)
	assert.Equal(t, "words_changed", lines[0].EventType)
	assert.Equal(t, "alice", lines[0].Actor)
	assert.Empty(t, w.lines(t, w.home), "the change is of the project named, and not of the caller's")

	message := drawn()
	assert.Contains(t, message.Text, "Come in with 908172.")
	assert.Contains(t, message.HTML, "Come in with 908172.")
	assert.Equal(t, "Come in to Acme Shop", message.Subject)

	_, err = w.SetWords(w.ctx, w.other, projectWordsOf("Somebody else's {code}."))
	projectWordsRefused(t, err, connect.CodeAborted, refusal.WordsChangedSince)
	assert.Equal(t, []identity.Words{first}, own())

	w.later(time.Minute)
	_, err = w.SetWords(w.ctx, w.other, identity.Words{Kind: "sign_in_code", Language: English, Version: first.Version})
	require.NoError(t, err)
	assert.Empty(t, own())
	assert.Equal(t, builtIn, drawn(), "the built-in words serve again")

	w.later(time.Minute)
	again, err := w.SetWords(w.ctx, w.other, reworded)
	require.NoError(t, err)
	assert.Greater(t, again.Version, first.Version)
	old := projectWordsOf("Over words nobody read: {code}.")
	old.Version = first.Version
	_, err = w.SetWords(w.ctx, w.other, old)
	projectWordsRefused(t, err, connect.CodeAborted, refusal.WordsChangedSince)
	assert.Equal(t, []identity.Words{again}, own())
	assert.Len(t, w.lines(t, w.other), 3, "saved, taken away and saved")
	assert.Empty(t, w.outbox.sent)
}

// TestATestMessageGoesOnlyToOneself is a test message to every address somebody may name, and as often as they may.
func TestATestMessageGoesOnlyToOneself(t *testing.T) {
	t.Parallel()
	w := projectWordsIn(t)
	unproved := projectWordsAddress(w.home, "alice", "unproved", identity.KindEmail, "alice@beta.example")
	unproved.ProvedAtMs, unproved.State = 0, identity.IdentifierUnproved
	takenBack := projectWordsAddress(w.home, "alice", "taken-back", identity.KindEmail, "alice@gamma.example")
	takenBack.State = identity.IdentifierTakenBack
	w.mine.rows = append(w.mine.rows, unproved, takenBack)
	code := PreviewOf{Kind: "sign_in_code", Language: English}

	shown, err := w.SendTest(w.ctx, code, "of-alice")
	require.NoError(t, err)
	assert.Equal(t, "a•••@acme.example", shown)
	require.Len(t, w.outbox.sent, 1)
	sent := w.outbox.sent[0]
	assert.Equal(t, "alice@acme.example", sent.Message.ToAddress)
	assert.Equal(t, "alice", sent.Message.UserID)
	mark, err := w.library.phrase(English, "test.mark", nil)
	require.NoError(t, err)
	assert.Contains(t, sent.Drawn.Text, mark)
	assert.Contains(t, sent.Drawn.Text, "123456")
	assert.Contains(t, sent.Drawn.HTML, html.EscapeString(mark))
	assert.Contains(t, sent.Drawn.HTML, "123456")
	unmarked, err := w.Preview(w.ctx, code)
	require.NoError(t, err)
	assert.NotEqual(t, unmarked.Subject, sent.Drawn.Subject)
	assert.Contains(t, sent.Drawn.Subject, unmarked.Subject)

	// Nobody learns whether an id is somebody's, and none of it counts.
	var alike []identity.Refusal
	for _, id := range []string{"of-bob", "unproved", "taken-back", "of nobody"} {
		_, err := w.SendTest(w.ctx, code, id)
		alike = append(alike, projectWordsRefused(t, err, connect.CodeFailedPrecondition, refusal.TestAddressNotOwn))
		assert.Equal(t, alike[0], alike[len(alike)-1], id)
	}
	assert.Len(t, w.outbox.sent, 1)

	// What the relay refuses was asked of it, so it counts.
	w.outbox.fails = identity.Refuse(connect.CodeUnavailable, refusal.RelayRefused, "The relay did not take the message.")
	_, err = w.SendTest(w.ctx, code, "of-alice")
	require.ErrorIs(t, err, w.outbox.fails)
	w.outbox.fails = nil

	for range testsAnHour - 2 {
		_, err = w.SendTest(w.ctx, code, "of-alice")
		require.NoError(t, err)
	}
	_, err = w.SendTest(w.ctx, code, "of-alice")
	projectWordsRefused(t, err, connect.CodeResourceExhausted, refusal.TestsTooMany)
	assert.Len(t, w.outbox.sent, testsAnHour-1)

	code.ProjectID = w.other
	_, err = w.SendTest(w.ctx, code, "of-alice")
	require.NoError(t, err, "each project has its own count")
	there := w.outbox.sent[testsAnHour-1].Message
	assert.Equal(t, w.other, there.ProjectID)
	assert.Empty(t, there.UserID, "a project learns of no account of another one")
}
