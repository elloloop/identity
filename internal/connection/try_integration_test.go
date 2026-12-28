package connection

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// provingChanged is the event of a connection that was changed.
const provingChanged = "sign_in.changed"

// tries is somebody who tries a draft from their session and comes back to the app, after the provider named them by an
// address.
func (b *provingBench) tries(
	ctx context.Context, t *testing.T, draft identity.SignInConnection, userID string, p *provingProvider, address string,
) (identity.ProofAttempt, identity.Answer) {
	t.Helper()
	asked := b.asks(ctx, t, draft, userID)
	return asked.Attempt, b.answers(ctx, t, asked, p, address)
}

func TestADraftIsTriedAndTurnsOn(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t)
	provider := newProvingProvider(t, b.clock)
	acme := b.company(ctx, t, "acme.example")
	b.places.set(acme.TenantID, "bob", identity.RoleOwner, identity.PlaceActive)
	b.accounts.set(ctx, "bob", "bob@acme.example")
	bob := provingBy(ctx, "bob")

	draft := b.connection(ctx, t, acme.TenantID, provider.settings(), provingDraft(""))
	require.Nil(t, b.pickedFor(ctx, t, "acme.example"), "a draft is nobody's way in")
	attempt, answer := b.tries(bob, t, draft, "bob", provider, "bob@acme.example")
	proven, err := b.Check(bob, attempt, answer)
	require.NoError(t, err)
	assert.Equal(t, "bob@acme.example", proven.Names[len(proven.Names)-1].Value)
	assert.Equal(t, draft, b.row(ctx, t, draft.ID), "it is a draft until the proof is finished")
	assert.Empty(t, b.events.written())
	require.Nil(t, b.pickedFor(ctx, t, "acme.example"))

	b.pass(1000)
	require.NoError(t, b.db.InTx(bob, proven.Spend))
	on := b.row(ctx, t, draft.ID)
	assert.Equal(t, []any{StateOn, "bob", provingNow + 1000}, []any{on.State, on.TriedBy, on.TriedAtMs})
	assert.Len(t, b.events.told(acme.TenantID, provingChanged), 1)
	assert.Equal(t, &on, b.pickedFor(ctx, t, "acme.example"))
	provingRefused(t, b.db.InTx(bob, proven.Spend), connect.CodeAborted, refusal.ConnectionChanged)
	assert.Len(t, b.events.written(), 1)

	next := b.connection(ctx, t, acme.TenantID,
		provider.settings(func(o *OIDCSettings) { o.ClientID = "another-client" }), provingDraft(on.ID))
	attempt, answer = b.tries(bob, t, next, "bob", provider, "bob@acme.example")
	proven, err = b.Check(bob, attempt, answer)
	require.NoError(t, err)
	assert.Equal(t, on.ID, proven.Source, "the proof is of the connection that stays")
	assert.Equal(t, on, b.row(ctx, t, on.ID), "the one that is on serves until then")

	require.NoError(t, b.db.InTx(bob, proven.Spend))
	rows, err := b.rows.Of(ctx, acme.TenantID)
	require.NoError(t, err)
	require.Len(t, rows, 1, "the draft's row is gone")
	assert.Equal(t, []any{on.ID, StateOn}, []any{rows[0].ID, rows[0].State})
	now, err := b.open(rows[0])
	require.NoError(t, err)
	assert.Equal(t, "another-client", now.settings.OIDC.ClientID)
	assert.Equal(t, provingSecretOf+"another-client", now.secret)
	assert.Len(t, b.events.told(acme.TenantID, provingChanged), 2)
	provingRefused(t, b.db.InTx(bob, proven.Spend), connect.CodeAborted, refusal.ConnectionChanged)
	assert.Equal(t, rows[0], b.row(ctx, t, on.ID))

	// Somebody without a session comes in through it now.
	asked := b.asks(ctx, t, rows[0], "")
	proven, err = b.Check(ctx, asked.Attempt, b.answers(ctx, t, asked, provider, "alice@acme.example"))
	require.NoError(t, err)
	require.NoError(t, b.db.InTx(ctx, proven.Spend))
}

// pickedFor is the connection that speaks for a domain now, or nil.
func (b *provingBench) pickedFor(ctx context.Context, t *testing.T, domain string) *identity.SignInConnection {
	t.Helper()
	conn, err := b.For(ctx, domain)
	require.NoError(t, err)
	return conn
}

func TestADraftSignsNobodyIn(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t)
	provider := newProvingProvider(t, b.clock)
	beta := b.company(ctx, t, "beta.example")
	b.places.set(beta.TenantID, "mallory", identity.RoleMember, identity.PlaceActive)
	// drafted is a draft of a company with a domain: Bob owns the company, Carol was named to try it, and Dave is an admin.
	drafted := func(t *testing.T, domain string) identity.SignInConnection {
		t.Helper()
		acme := b.company(ctx, t, domain)
		b.places.set(acme.TenantID, "bob", identity.RoleOwner, identity.PlaceActive)
		b.places.set(acme.TenantID, "erin", identity.RoleOwner, identity.PlacePaused)
		b.places.set(acme.TenantID, "dave", identity.RoleAdmin, identity.PlaceActive)
		b.places.set(acme.TenantID, "carol", identity.RoleMember, identity.PlaceActive)
		for _, userID := range []string{"alice", "bob", "carol"} {
			b.accounts.set(ctx, userID, userID+"@"+domain)
		}
		return b.connection(ctx, t, acme.TenantID, provider.settings(), provingDraft(""),
			func(row *identity.SignInConnection) { row.TrierUserID = "carol" })
	}

	t.Run("nobody but who may try it", func(t *testing.T) {
		draft := drafted(t, "one.example")
		says := map[string]bool{}
		for _, tc := range []struct{ name, use, userID string }{
			{"for a sign-in", identity.ProofSignIn, ""},
			{"for a sign-in, by its owner", identity.ProofSignIn, "bob"},
			{"for one call, by its owner", identity.ProofOneCall, "bob"},
			{"by an admin", identity.ProofSession, "dave"},
			{"by a member of another company", identity.ProofSession, "mallory"},
			{"by an owner whose place is paused", identity.ProofSession, "erin"},
		} {
			_, err := b.Ask(ctx, b.attempt(ctx, tc.use, tc.userID), provingStart(draft.ID))
			require.Error(t, err, tc.name)
			says[provingRefusal(t, err, connect.CodeFailedPrecondition, refusal.ConnectionOnlyTried).Say] = true
		}
		assert.Len(t, says, 1, "a stranger learns nothing from it")
		assert.Equal(t, draft, b.row(ctx, t, draft.ID))
	})

	t.Run("the provider names somebody else", func(t *testing.T) {
		draft := drafted(t, "two.example")
		attempt, answer := b.tries(ctx, t, draft, "bob", provider, "alice@two.example")
		_, err := b.Check(ctx, attempt, answer)
		provingRefused(t, err, connect.CodeFailedPrecondition, refusal.ConnectionNotTheirAddress)
		assert.Equal(t, draft, b.row(ctx, t, draft.ID))
	})

	t.Run("a member who was named", func(t *testing.T) {
		draft := drafted(t, "three.example")
		attempt, answer := b.tries(ctx, t, draft, "carol", provider, "carol@three.example")
		proven, err := b.Check(ctx, attempt, answer)
		require.NoError(t, err)
		require.NoError(t, b.db.InTx(provingBy(ctx, "carol"), proven.Spend))
		on := b.row(ctx, t, draft.ID)
		assert.Equal(t, []any{StateOn, "carol"}, []any{on.State, on.TriedBy})
	})

	renamed := func(row *identity.SignInConnection) { row.Name = "Another name" }
	t.Run("changed before the answer is read", func(t *testing.T) {
		draft := drafted(t, "four.example")
		attempt, answer := b.tries(ctx, t, draft, "bob", provider, "bob@four.example")
		b.changed(ctx, t, draft.ID, renamed)
		before := provider.asked.Load()
		_, err := b.Check(ctx, attempt, answer)
		provingRefused(t, err, connect.CodeAborted, refusal.ConnectionChanged)
		assert.Equal(t, before, provider.asked.Load())
		assert.Equal(t, StateDraft, b.row(ctx, t, draft.ID).State)
	})

	t.Run("changed before the proof is finished", func(t *testing.T) {
		draft := drafted(t, "five.example")
		attempt, answer := b.tries(ctx, t, draft, "bob", provider, "bob@five.example")
		proven, err := b.Check(ctx, attempt, answer)
		require.NoError(t, err)
		b.changed(ctx, t, draft.ID, renamed)
		provingRefused(t, b.db.InTx(provingBy(ctx, "bob"), proven.Spend), connect.CodeAborted, refusal.ConnectionChanged)
		assert.Equal(t, StateDraft, b.row(ctx, t, draft.ID).State)
		assert.Empty(t, b.events.told(draft.TenantID, provingChanged))
	})

	t.Run("put out of the company before the proof is finished", func(t *testing.T) {
		draft := drafted(t, "six.example")
		attempt, answer := b.tries(ctx, t, draft, "carol", provider, "carol@six.example")
		proven, err := b.Check(ctx, attempt, answer)
		require.NoError(t, err)
		b.places.leaves(draft.TenantID, "carol")
		provingRefused(t, b.db.InTx(provingBy(ctx, "carol"), proven.Spend),
			connect.CodeFailedPrecondition, refusal.ConnectionOnlyTried)
		assert.Equal(t, draft, b.row(ctx, t, draft.ID))
		assert.Empty(t, b.events.told(draft.TenantID, provingChanged))
	})
}
