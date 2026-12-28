package older

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func ownText(ctx context.Context, s *Service) error { return s.AskPhone(ctx, ownNumber) }

func TestAskPhone(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		number string
		names  []identity.Identifier
		others []identity.Identifier
	}{
		"asked":                     {number: ownNumber, names: []identity.Identifier{ownEmail(ownAlice)}},
		"typed with spaces":         {number: "+1 555 0100", names: []identity.Identifier{ownEmail(ownAlice)}},
		"another than the own":      {number: ownNumber, names: []identity.Identifier{ownPhone(ownAnother)}},
		"one's own, not proved yet": {number: ownNumber, names: []identity.Identifier{ownPhone(ownNumber, ownUnproved)}},
		"one's own that went quiet": {number: ownNumber, names: []identity.Identifier{ownPhone(ownNumber, ownState(identity.IdentifierSuspended))}},
		"somebody's, answered alike": {
			number: ownNumber, names: []identity.Identifier{ownEmail(ownAlice)}, others: []identity.Identifier{ownPhone(ownNumber)},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newOwnWorld(t)
			alice := w.session(ctx, w.person(ctx, t, tt.names...))
			w.person(ctx, t, tt.others...)
			require.NoError(t, w.s.AskPhone(alice, tt.number))
			sent := w.last(t)
			assert.Equal(t, ownMail{
				ProofID: sent.ProofID, To: ownNumber, Use: identity.ProofOneCall, Way: identity.WayPhoneCode, Language: "de",
			}, sent)
		})
	}

	for name, tt := range map[string]struct {
		number  string
		refuses *identity.Refusal
		code    connect.Code
		reason  refusal.Reason
		say     string
	}{
		"one's own": {
			number: ownAnother,
			code:   connect.CodeAlreadyExists, reason: refusal.IdentifierHeld, say: sayPhoneHas,
		},
		"malformed": {
			number: "0100",
			code:   connect.CodeInvalidArgument, reason: refusal.IdentifierInvalid, say: "a sentence of the newer calls",
		},
		"a country the project does not take": {
			number: ownNumber, refuses: signinNo(connect.CodeFailedPrecondition, refusal.PhoneCountryNotAllowed),
			code: connect.CodeInvalidArgument, reason: refusal.PhoneCountryNotAllowed, say: sayPhoneCountry,
		},
		"a child": {
			number: ownNumber, refuses: signinNo(connect.CodePermissionDenied, refusal.ProofPhoneOfChild),
			code: connect.CodePermissionDenied, reason: refusal.ProofPhoneOfChild, say: "a sentence of the newer calls",
		},
		"phones are off": {
			number: ownNumber, refuses: signinNo(connect.CodeFailedPrecondition, refusal.ProofWayNotAllowed),
			code: connect.CodeUnavailable, reason: refusal.ProofWayNotAllowed, say: sayNoPhones,
		},
		"a session in a recovery hold": {
			number: ownNumber, refuses: signinNo(connect.CodeFailedPrecondition, refusal.ProofSessionHeld),
			code: connect.CodeFailedPrecondition, reason: refusal.ProofSessionHeld, say: sayHold,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newOwnWorld(t)
			if tt.refuses != nil {
				w.refuses[identity.WayPhoneCode] = tt.refuses
			}
			alice := w.session(ctx, w.person(ctx, t, ownPhone(ownAnother)))
			signinRefused(t, w.s.AskPhone(alice, tt.number), tt.code, tt.reason, tt.say)
			assert.Empty(t, w.mails)
		})
	}

	t.Run("an account without a name", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		visitor := ownNameless(w.session(ctx, w.person(ctx, t)))
		signinRefused(t, w.s.AskPhone(visitor, ownNumber), connect.CodeFailedPrecondition, refusal.ProofAnonymousFirst, sayAnonymous)
		assert.Empty(t, w.mails)
	})

	t.Run("twice within the wait", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownText, ownEmail(ownAlice))
		require.NoError(t, w.s.AskPhone(alice, ownNumber))
		assert.Len(t, w.mails, 1)
	})

	t.Run("the names cannot be read", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		w.down = errSigninDown
		require.ErrorIs(t, w.s.AskPhone(w.session(ctx, "alice"), ownNumber), errSigninDown)
	})
}

func TestVerifyPhone(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		names []identity.Identifier
		want  []string
	}{
		"the first number": {
			names: []identity.Identifier{ownEmail(ownAlice)},
			want:  []string{"email " + ownAlice + " main", "phone " + ownNumber},
		},
		"another in its place": {
			names: []identity.Identifier{ownEmail(ownAlice), ownPhone(ownAnother)},
			want:  []string{"email " + ownAlice + " main", "phone " + ownNumber},
		},
		"the number is the only way of the account and is replaced": {
			names: []identity.Identifier{ownPhone(ownAnother)},
			want:  []string{"phone " + ownNumber + " main"},
		},
		"the own one was not proved yet": {
			names: []identity.Identifier{ownEmail(ownAlice), ownPhone(ownNumber, ownUnproved)},
			want:  []string{"email " + ownAlice + " main", "phone " + ownNumber},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, _, alice := ownAsked(t, ownText, tt.names...)
			u, err := w.s.VerifyPhone(alice, "+1 555 0100", w.last(t).code())
			require.NoError(t, err)
			assert.Equal(t, ownNumber, u.PhoneNumber)
			assert.True(t, u.PhoneVerified)
			assert.Equal(t, tt.want, w.has(alice, t, u.ID))
		})
	}

	t.Run("a code asked for in another session of the account", func(t *testing.T) {
		t.Parallel()
		w, ctx, alice := ownAsked(t, ownText, ownEmail(ownAlice))
		u, err := w.s.VerifyPhone(w.session(ctx, identity.CallerOf(alice).UserID), ownNumber, w.last(t).code())
		require.NoError(t, err)
		assert.Equal(t, ownNumber, u.PhoneNumber)
	})

	t.Run("wrong, and then right", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownText, ownEmail(ownAlice))
		_, err := w.s.VerifyPhone(alice, ownNumber, "000000")
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong, sayPhoneCode)
		assert.Equal(t, []string{"email " + ownAlice + " main"}, w.has(alice, t, identity.CallerOf(alice).UserID))
		_, err = w.s.VerifyPhone(alice, ownNumber, w.last(t).code())
		require.NoError(t, err)
	})

	t.Run("right after too many wrong ones", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownText, ownEmail(ownAlice))
		for range ownTries {
			_, err := w.s.VerifyPhone(alice, ownNumber, "000000")
			signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong, sayPhoneCode)
		}
		_, err := w.s.VerifyPhone(alice, ownNumber, w.last(t).code())
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofNotFound, sayPhoneCode)
	})

	t.Run("over", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownText, ownEmail(ownAlice))
		w.passes(ownOpen)
		_, err := w.s.VerifyPhone(alice, ownNumber, w.last(t).code())
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofNotFound, sayPhoneCode)
	})

	t.Run("used", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownText, ownEmail(ownAlice))
		_, err := w.s.VerifyPhone(alice, ownNumber, w.last(t).code())
		require.NoError(t, err)
		_, err = w.s.VerifyPhone(alice, ownNumber, w.last(t).code())
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofNotFound, sayPhoneCode)
	})

	t.Run("the code of another number", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownText, ownEmail(ownAlice))
		_, err := w.s.VerifyPhone(alice, ownAnother, w.last(t).code())
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofNotFound, sayPhoneCode)
	})

	t.Run("another account's code", func(t *testing.T) {
		t.Parallel()
		w, ctx, alice := ownAsked(t, ownText, ownEmail(ownAlice))
		bob := w.session(ctx, w.person(ctx, t, ownEmail("bob@acme.example")))
		_, err := w.s.VerifyPhone(bob, ownNumber, w.last(t).code())
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofNotFound, sayPhoneCode)
		assert.Equal(t, []string{"email bob@acme.example main"}, w.has(bob, t, identity.CallerOf(bob).UserID))
		// It still serves the one it was sent for.
		_, err = w.s.VerifyPhone(alice, ownNumber, w.last(t).code())
		require.NoError(t, err)
	})

	t.Run("held by somebody", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		alice := w.session(ctx, w.person(ctx, t, ownEmail(ownAlice), ownPhone(ownAnother)))
		bob := w.person(ctx, t, ownPhone(ownNumber))
		require.NoError(t, w.s.AskPhone(alice, ownNumber))
		_, err := w.s.VerifyPhone(alice, ownNumber, w.last(t).code())
		signinRefused(t, err, connect.CodeAlreadyExists, refusal.IdentifierHeld, sayPhoneTaken)
		assert.Equal(t, []string{"email " + ownAlice + " main", "phone " + ownAnother},
			w.has(alice, t, identity.CallerOf(alice).UserID))
		assert.Equal(t, []string{"phone " + ownNumber + " main"}, w.has(ctx, t, bob))
	})

	for name, tt := range map[string]struct {
		number, code string
		reason       refusal.Reason
		say          string
	}{
		"no number": {code: "000000", reason: refusal.ProofRequestInvalid, say: "phone number is required"},
		"no code":   {number: ownNumber, reason: refusal.ProofRequestInvalid, say: "code is required"},
		"malformed": {number: "0100", code: "000000", reason: refusal.IdentifierInvalid, say: "a sentence of the newer calls"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newOwnWorld(t)
			_, err := w.s.VerifyPhone(w.session(ctx, "alice"), tt.number, tt.code)
			signinRefused(t, err, connect.CodeInvalidArgument, tt.reason, tt.say)
		})
	}
}

func TestRemovePhone(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		names []identity.Identifier
		off   bool
		shows string
		want  []string
	}{
		"one": {
			names: []identity.Identifier{ownEmail(ownAlice), ownPhone(ownNumber)},
			want:  []string{"email " + ownAlice + " main"},
		},
		"none": {
			names: []identity.Identifier{ownEmail(ownAlice)},
			want:  []string{"email " + ownAlice + " main"},
		},
		"two, and the other is shown from then on": {
			names: []identity.Identifier{ownEmail(ownAlice), ownPhone(ownNumber), ownPhone(ownAnother)},
			shows: ownAnother,
			want:  []string{"email " + ownAlice + " main", "phone " + ownAnother},
		},
		"one that was never proved": {
			names: []identity.Identifier{ownEmail(ownAlice), ownPhone(ownNumber, ownUnproved)},
			want:  []string{"email " + ownAlice + " main"},
		},
		"phones are off": {
			names: []identity.Identifier{ownEmail(ownAlice), ownPhone(ownNumber)}, off: true,
			want: []string{"email " + ownAlice + " main"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newOwnWorld(t)
			if tt.off {
				w.refuses[identity.WayPhoneCode] = signinNo(connect.CodeFailedPrecondition, refusal.ProofWayNotAllowed)
			}
			alice := w.session(ctx, w.person(ctx, t, tt.names...))
			u, err := w.s.RemovePhone(alice)
			require.NoError(t, err)
			assert.Equal(t, tt.shows, u.PhoneNumber)
			assert.Equal(t, tt.want, w.has(alice, t, u.ID))
		})
	}

	t.Run("the only way in", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		alice := w.session(ctx, w.person(ctx, t, ownPhone(ownNumber)))
		_, err := w.s.RemovePhone(alice)
		signinRefused(t, err, connect.CodeFailedPrecondition, refusal.IdentifierLastWay, sayLast)
		assert.Equal(t, []string{"phone " + ownNumber + " main"}, w.has(alice, t, identity.CallerOf(alice).UserID))
	})

	t.Run("a place hangs on it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		w.places["number"] = true
		alice := w.session(ctx, w.person(ctx, t, ownEmail(ownAlice), ownPhone(ownNumber, ownID("number"))))
		_, err := w.s.RemovePhone(alice)
		signinRefused(t, err, connect.CodeFailedPrecondition, refusal.IdentifierHoldsPlace, sayHoldsPlace)
	})

	t.Run("a session opened by it ends", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		w.opened["by the number"], w.opened["by the address"] = "number", "address"
		alice := w.session(ctx, w.person(ctx, t, ownEmail(ownAlice, ownID("address")), ownPhone(ownNumber, ownID("number"))))
		_, err := w.s.RemovePhone(alice)
		require.NoError(t, err)
		assert.Equal(t, []string{"by the number"}, w.ended)
	})

	t.Run("a session in a recovery hold is refused by the gate", func(t *testing.T) {
		t.Parallel()
		assert.False(t, identity.Asks["RemovePhone"].Held)
	})

	t.Run("the names cannot be read", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		w.down = errSigninDown
		_, err := w.s.RemovePhone(w.session(ctx, "alice"))
		require.ErrorIs(t, err, errSigninDown)
	})
}
