package message

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store/storetest"
)

// A relay repeats its reports, and sends them to any server.
func TestReportsCountOnceEach(t *testing.T) {
	t.Parallel()
	w, ctx := newReportsWorld(t)
	other := w.second()
	elsewhere := w.project(storetest.Project(t, w.DB))

	sent := make([]string, 3)
	for i := range sent {
		sent[i] = bounceSent(ctx, t, w, bounceAddress, func(m *identity.Outgoing) { m.UserID = "alice" }).ID
	}
	reports := make([]func() error, 10)
	for i := range reports {
		server, id := w.Service, sent[i%len(sent)]
		if i%2 == 1 {
			server = other
		}
		reports[i] = func() error { return server.Undelivered(ctx, "", id, Bounced, "550 5.1.1 no such user") }
	}
	for _, err := range reportsAtOnce(reports...) {
		require.NoError(t, err)
	}
	known := bounceKnown(ctx, t, w, bounceAddress)
	require.NotNil(t, known)
	assert.EqualValues(t, 3, known.Times)
	assert.Equal(t, w.now()+30*reportsDay, known.UntilMs)
	assert.Len(t, w.events.of("address.unreachable"), 3)

	w.clock.Add(1000)
	theirs := bounceSent(elsewhere, t, w, bounceAddress).ID
	for name, id := range map[string]string{
		"another project's message": theirs, "a message nobody sent": identity.NewID(), "one that was reported": sent[0],
	} {
		require.NoError(t, w.Undelivered(ctx, "", id, Bounced, ""), name)
		assert.Equal(t, known, bounceKnown(ctx, t, w, bounceAddress), name)
	}
	assert.Nil(t, bounceKnown(elsewhere, t, w, bounceAddress))
	assert.Len(t, w.events.of("address.unreachable"), 3)

	// The project keeps digests only, and changes the key they are made with between the mail and its report.
	const kept = "bob@acme.example"
	w.digests.use("the first key")
	before := bounceSent(ctx, t, w, kept).ID
	w.digests.use("the second key", "the first key")
	require.NoError(t, w.Undelivered(ctx, "", before, Bounced, ""))
	untilMs, err := w.Unreachable(ctx, kept)
	require.NoError(t, err)
	assert.Equal(t, w.now()+reportsDay, untilMs)
}
