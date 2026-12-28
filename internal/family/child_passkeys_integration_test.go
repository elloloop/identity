package family

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// carried reads a ticket for a child's passkeys as whoever adds one does, and returns what it carries.
func (b *secondBench) carried(ticket, childID string) json.RawMessage {
	b.t.Helper()
	of, carried, ok, err := b.Tickets.Read(b.ctx, ticketEnrolment, ticket)
	require.NoError(b.t, err)
	require.True(b.t, ok)
	require.Equal(b.t, childID, of)
	return carried
}

// enrols says whether a ticket still puts a passkey on a child's account.
func (b *secondBench) enrols(ticket, childID string) bool {
	b.t.Helper()
	still, err := b.Enrols(b.ctx, childID, b.carried(ticket, childID))
	require.NoError(b.t, err)
	return still
}

// tablet adds a child of Pat's who has a password, two passkeys, a session and a question that waits for a passkey.
func (b *secondBench) tablet(name string) string {
	b.t.Helper()
	childID := b.child(b.pat, name)
	b.passkey(childID)
	b.passkey(childID)
	b.session(childID)
	b.asks(childID)
	return childID
}

// asks leaves a question that waits for an answer of a new passkey of somebody's.
func (b *secondBench) asks(userID string) {
	b.t.Helper()
	require.NoError(b.t, store.NewPasskeyChallenges(b.DB).Insert(b.ctx, store.PasskeyChallenge{
		ID: identity.NewID(), ProjectID: b.project, Challenge: identity.NewID(), UserID: userID, Type: "registration",
		ExpiresAtMs: guardNow + guardDay, CreatedAtMs: guardNow,
	}))
}

// asked is how many questions wait for an answer of somebody's passkey.
func (b *secondBench) asked(userID string) (many int) {
	b.t.Helper()
	require.NoError(b.t, b.DB.QueryRow(b.ctx,
		`SELECT count(*) FROM passkey_challenges WHERE project_id = $1 AND user_id = $2`, b.project, userID).Scan(&many))
	return many
}

func TestResetPasskeys(t *testing.T) {
	t.Parallel()

	t.Run("whoever has the lost tablet is out", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		alex, sasha := b.tablet("alex"), b.tablet("sasha")
		b.passkey(b.pat)
		password := b.user(alex).PasswordHash
		b.clear()

		ticket, removed, err := b.ResetPasskeys(b.as(b.pat), " "+alex+" ", guardRight)
		require.NoError(t, err)
		assert.Equal(t, 2, removed)
		assert.Zero(t, b.passkeys(alex))
		assert.Zero(t, b.live(alex))
		assert.Zero(t, b.asked(alex), "a passkey that was being added at that moment is not")
		assert.Equal(t, password, b.user(alex).PasswordHash, "a password they know stays")
		assert.True(t, b.enrols(ticket, alex))
		assert.Contains(t, b.took(), childrenDid(resetPasskeys, b.pat, alex, map[string]any{"passkeys": float64(2), "sessions": float64(1)}))
		assert.Equal(t, []string{alex}, b.said("child_passkeys_reset"))

		assert.Equal(t, 1, b.passkeys(b.pat), "nobody else loses one")
		assert.Equal(t, []int{2, 1, 1}, []int{b.passkeys(sasha), b.live(sasha), b.asked(sasha)})
	})

	t.Run("a child that has none gets a ticket as well", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		ticket, removed, err := b.ResetPasskeys(b.as(b.pat), b.robin, b.answers.ask(b.pat, resetPasskeys, b.robin))
		require.NoError(t, err)
		assert.Zero(t, removed)
		assert.True(t, b.enrols(ticket, b.robin))
	})

	t.Run("a ticket from before is over", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		lee := b.guardian("lee")
		b.tie(lee, b.robin)
		before, _, err := b.ResetPasskeys(b.as(b.pat), b.robin, guardRight)
		require.NoError(t, err)
		after, _, err := b.ResetPasskeys(b.as(lee), b.robin, guardRight)
		require.NoError(t, err)
		assert.False(t, b.enrols(before, b.robin))
		assert.True(t, b.enrols(after, b.robin))
	})

	t.Run("no ticket can be signed, and the passkeys are gone all the same", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		alex := b.tablet("alex")
		b.key.fault = errGuard
		ticket, _, err := b.ResetPasskeys(b.as(b.pat), alex, guardRight)
		guardFault(t, err)
		require.ErrorIs(t, err, errGuard)
		assert.Empty(t, ticket)
		assert.Zero(t, b.passkeys(alex))
		assert.Zero(t, b.live(alex))

		b.key.fault = nil
		ticket, removed, err := b.ResetPasskeys(b.as(b.pat), alex, guardRight)
		require.NoError(t, err)
		assert.Zero(t, removed)
		assert.True(t, b.enrols(ticket, alex))
	})

	t.Run("nothing is gone where the line of it cannot be written", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		alex := b.tablet("alex")
		before, _, err := b.ResetPasskeys(b.as(b.pat), alex, guardRight)
		require.NoError(t, err)
		b.passkey(alex)
		b.session(alex)
		b.audits.fails = errGuard
		_, _, err = b.ResetPasskeys(b.as(b.pat), alex, guardRight)
		require.ErrorIs(t, err, errGuard)
		b.audits.fails = nil
		assert.Equal(t, 1, b.passkeys(alex))
		assert.Equal(t, 1, b.live(alex))
		assert.True(t, b.enrols(before, alex))
	})

	t.Run("who may not", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		alex, stranger := b.tablet("alex"), b.guardian("stranger")
		b.clear()
		for _, tt := range []struct {
			by    string
			given StepUp
			want  error
			step  string
		}{
			{stranger, guardRight, errNotGuardian, refusedAtTie},
			{alex, guardRight, errNotGuardian, refusedAtTie},
			{b.pat, StepUp{Password: "a guess"}, errStepUpFailed, refusedAtStepUp},
			{b.pat, b.answers.ask(b.pat, resetPasskeys, b.robin), errStepUpFailed, refusedAtStepUp},
		} {
			_, _, err := b.ResetPasskeys(b.as(tt.by), alex, tt.given)
			assert.Equal(t, tt.want, err)
			assert.Equal(t, []guardLine{secondNo(resetPasskeys, tt.by, alex, tt.step)}, b.took())
		}
		b.settings.rules = AgeRules{Bands: true, Otherwise: Thresholds{ChildMaxAge: 5, AdultAge: 9}}
		_, _, err := b.ResetPasskeys(b.as(b.pat), alex, guardRight)
		assert.Equal(t, errRightsOver, err)
		assert.Equal(t, 2, b.passkeys(alex))
		assert.Equal(t, 1, b.live(alex))
	})
}

func TestEnrols(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(b *secondBench){
		"the guardian looks after the child no more": func(b *secondBench) {
			b.comes(b.guardian("lee"), b.robin)
			require.NoError(b.t, b.RemoveGuardian(b.as(b.pat), b.robin, b.pat, guardRight))
		},
		"the guardian's account is off":     func(b *secondBench) { b.turn(b.pat, identity.StatusSuspended) },
		"the guardian is gone":              func(b *secondBench) { b.gone(b.pat) },
		"the child is gone":                 func(b *secondBench) { b.gone(b.robin) },
		"the child is an adult by now":      func(b *secondBench) { b.settings.rules.Otherwise = Thresholds{ChildMaxAge: 5, AdultAge: 9} },
		"the passkeys were reset meanwhile": func(b *secondBench) { b.reset(b.pat, b.robin) },
	} {
		t.Run("not once "+name, func(t *testing.T) {
			t.Parallel()
			b := newSecondBench(t)
			ticket := b.reset(b.pat, b.robin)
			require.True(t, b.enrols(ticket, b.robin))
			change(b)
			assert.False(t, b.enrols(ticket, b.robin))
		})
	}

	t.Run("not by what is no such ticket", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		for _, carried := range []string{"", "null", "{", `"text"`, `{}`, `{"epoch":0}`, `{"epoch":0,"by":""}`, `{"epoch":0,"by":"nobody"}`} {
			still, err := b.Enrols(b.ctx, b.robin, json.RawMessage(carried))
			require.NoError(t, err, carried)
			assert.False(t, still, carried)
		}
		still, err := b.Enrols(b.ctx, b.robin, json.RawMessage(`{"epoch":0,"by":"`+b.pat+`"}`))
		require.NoError(t, err)
		assert.True(t, still, "the ticket of a new account")
	})

	t.Run("a fault is no answer", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		carried := b.carried(b.reset(b.pat, b.robin), b.robin)
		b.settings.fails = errGuard
		still, err := b.Enrols(b.ctx, b.robin, carried)
		require.ErrorIs(t, err, errGuard)
		assert.False(t, still)
	})
}

// reset takes a child's passkeys away and returns the ticket for a new one.
func (b *secondBench) reset(guardianID, childID string) string {
	b.t.Helper()
	ticket, _, err := b.ResetPasskeys(b.as(guardianID), childID, guardRight)
	require.NoError(b.t, err)
	return ticket
}
