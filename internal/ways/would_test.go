package ways

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

func TestWouldSaysWhatAskSays(t *testing.T) {
	t.Parallel()

	mail := identity.Start{Way: identity.WayEmailCode, Address: "Alice+News@Acme.example"}
	text := identity.Start{Way: identity.WayPhoneCode, Address: "+1 555 0100"}
	with := func(st identity.Start, change func(*identity.Start)) identity.Start {
		change(&st)
		return st
	}

	for name, c := range map[string]struct {
		st      identity.Start
		sid     string
		change  func(*codesWorld)
		refused bool
	}{
		"mail, typed": {st: mail},
		"mail, picked": {
			st: with(mail, func(st *identity.Start) { st.IdentifierID = "identifier-1" }),
		},
		"mail, in a session": {st: mail, sid: "session-1"},
		"mail, with an address to come back to": {
			st: with(mail, func(st *identity.Start) { st.RedirectURI = codesReturn }),
		},
		"mail, to come back to an address that is not allowed": {
			st:      with(mail, func(st *identity.Start) { st.RedirectURI = "https://elsewhere.example.com" }),
			refused: true,
		},
		"mail, in a project that sends none": {
			st: mail, change: func(w *codesWorld) { w.mail.address = "" }, refused: true,
		},
		"text, typed": {st: text},
		"text, picked": {
			st: with(text, func(st *identity.Start) { st.IdentifierID = "identifier-2" }),
		},
		"text, in a session": {st: text, sid: "session-1"},
		"text, to a country the project does not text": {
			st: text, change: func(w *codesWorld) { w.senders.codes = []string{"+44"} }, refused: true,
		},
		"text, in a project that sends none": {
			st: text, change: func(w *codesWorld) { w.senders.channels = nil }, refused: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newCodesWorld()
			if c.change != nil {
				c.change(w)
			}
			ctx := codesContext(t, identity.Caller{SID: c.sid})
			n, err := w.names.Typed(ctx, codesKind(c.st.Way), c.st.Address)
			require.NoError(t, err)

			would, wouldErr := w.Would(ctx, c.st, n)
			asked, askErr := w.ask(ctx, t, "attempt-1", identity.ProofSignIn, c.st)

			if c.refused {
				assert.Equal(t, codesRefusal(t, askErr), codesRefusal(t, wouldErr))
				assert.Zero(t, would)
				assert.Empty(t, w.teller.made)
				return
			}
			require.NoError(t, wouldErr)
			require.NoError(t, askErr)
			require.NotNil(t, asked.Sent)
			assert.Equal(t, *asked.Sent, would)
			assert.NotEmpty(t, would.Shown)
			assert.NotEmpty(t, would.From)
			assert.Equal(t, int32(6), would.Digits)
		})
	}
}

func TestWouldSendsNothing(t *testing.T) {
	t.Parallel()

	w := newCodesWorld()
	ctx := codesContext(t, identity.Caller{})

	for way, address := range map[string]string{
		identity.WayEmailCode: "alice@acme.example",
		identity.WayPhoneCode: codesNumber,
	} {
		n, err := w.names.Typed(ctx, codesKind(way), address)
		require.NoError(t, err)
		_, err = w.Would(ctx, identity.Start{Way: way, Address: address}, n)
		require.NoError(t, err)
	}

	assert.Empty(t, w.teller.made)
	assert.Empty(t, w.senders.carrier.texts)
	assert.Zero(t, w.accounts.asked, "it does not look for a holder")
}

func TestWouldOfAWayWithoutACode(t *testing.T) {
	t.Parallel()

	would, err := newCodesWorld().Would(codesContext(t, identity.Caller{}), identity.Start{Way: identity.WayPassword}, identity.Name{})

	require.NoError(t, err)
	assert.Zero(t, would)
}
