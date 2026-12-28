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

const ownBackup = "backup@mail.example"

func ownBackupAsked(ctx context.Context, s *Service) error { return s.AskRecovery(ctx, ownBackup) }

// ownAddresses are the recovery addresses an older app is shown.
func ownAddresses(r Recovery) []string {
	addresses := []string{}
	for _, id := range r.Emails {
		addresses = append(addresses, id.Address)
	}
	return addresses
}

func TestAskRecovery(t *testing.T) {
	t.Parallel()

	t.Run("asked", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownBackupAsked, ownEmail(ownAlice))
		sent := w.last(t)
		assert.Equal(t, ownMail{
			ProofID: sent.ProofID, To: ownBackup, Use: identity.ProofOneCall, Way: identity.WayEmailCode, Language: "de",
		}, sent)
		assert.Equal(t, []string{"email " + ownAlice + " main"}, w.has(alice, t, identity.CallerOf(alice).UserID))
	})

	t.Run("somebody's is answered alike", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		alice := w.session(ctx, w.person(ctx, t, ownEmail(ownAlice)))
		w.person(ctx, t, ownEmail(ownBackup))
		require.NoError(t, w.s.AskRecovery(alice, ownBackup))
		assert.Equal(t, ownBackup, w.last(t).To)
	})

	for name, tt := range map[string]struct {
		address string
		refuses *identity.Refusal
		code    connect.Code
		reason  refusal.Reason
		say     string
	}{
		"one's own address to sign in with": {
			address: "Alice@Acme.example",
			code:    connect.CodeAlreadyExists, reason: refusal.IdentifierHeld, say: sayRecoveryTaken,
		},
		"one's own recovery address": {
			address: "second@mail.example",
			code:    connect.CodeAlreadyExists, reason: refusal.IdentifierHeld, say: sayRecoveryTaken,
		},
		"malformed": {
			address: "backup",
			code:    connect.CodeInvalidArgument, reason: refusal.IdentifierInvalid, say: "a sentence of the newer calls",
		},
		"a session in a recovery hold": {
			address: ownBackup, refuses: signinNo(connect.CodeFailedPrecondition, refusal.ProofSessionHeld),
			code: connect.CodeFailedPrecondition, reason: refusal.ProofSessionHeld, say: sayHold,
		},
		"proved too long ago": {
			address: ownBackup,
			refuses: signinNo(connect.CodeFailedPrecondition, refusal.MoreProofNeeded).
				Until(identity.Missing{{{Way: identity.WayPassword}}}),
			code: connect.CodeFailedPrecondition, reason: refusal.MoreProofNeeded, say: sayAgain,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newOwnWorld(t)
			if tt.refuses != nil {
				w.refuses[identity.WayEmailCode] = tt.refuses
			}
			alice := w.session(ctx, w.person(ctx, t, ownEmail(ownAlice), ownEmail("second@mail.example", ownRecovery)))
			signinRefused(t, w.s.AskRecovery(alice, tt.address), tt.code, tt.reason, tt.say)
			assert.Empty(t, w.mails)
		})
	}

	t.Run("an account without a name", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		visitor := ownNameless(w.session(ctx, w.person(ctx, t)))
		signinRefused(t, w.s.AskRecovery(visitor, ownBackup), connect.CodeFailedPrecondition, refusal.ProofAnonymousFirst, sayAnonymous)
		assert.Empty(t, w.mails)
	})

	t.Run("twice within the wait", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownBackupAsked, ownEmail(ownAlice))
		require.NoError(t, w.s.AskRecovery(alice, ownBackup))
		assert.Len(t, w.mails, 1)
	})

	t.Run("the names cannot be read", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		w.down = errSigninDown
		require.ErrorIs(t, w.s.AskRecovery(w.session(ctx, "alice"), ownBackup), errSigninDown)
	})
}

func TestVerifyRecovery(t *testing.T) {
	t.Parallel()
	const before = "email " + ownAlice + " main"

	t.Run("added", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownBackupAsked, ownEmail(ownAlice), ownEmail("second@mail.example", ownRecovery))
		r, err := w.s.VerifyRecovery(alice, "Backup@Mail.example", w.last(t).code())
		require.NoError(t, err)
		assert.Equal(t, []string{"second@mail.example", ownBackup}, ownAddresses(r))
		assert.Equal(t, []string{before, "email second@mail.example recovery", "email " + ownBackup + " recovery"},
			w.has(alice, t, identity.CallerOf(alice).UserID))
	})

	t.Run("wrong", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownBackupAsked, ownEmail(ownAlice))
		_, err := w.s.VerifyRecovery(alice, ownBackup, "000000")
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong, sayRecoveryCode)
		assert.Equal(t, []string{before}, w.has(alice, t, identity.CallerOf(alice).UserID))
	})

	t.Run("over", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownBackupAsked, ownEmail(ownAlice))
		w.passes(ownOpen)
		_, err := w.s.VerifyRecovery(alice, ownBackup, w.last(t).code())
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofNotFound, sayRecoveryCode)
	})

	t.Run("used", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownBackupAsked, ownEmail(ownAlice))
		_, err := w.s.VerifyRecovery(alice, ownBackup, w.last(t).code())
		require.NoError(t, err)
		_, err = w.s.VerifyRecovery(alice, ownBackup, w.last(t).code())
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofNotFound, sayRecoveryCode)
	})

	t.Run("the code of an address change", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownChange, ownEmail(ownAlice))
		_, err := w.s.VerifyRecovery(alice, ownNew, w.last(t).code())
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofNotFound, sayRecoveryCode)
		assert.Equal(t, []string{before}, w.has(alice, t, identity.CallerOf(alice).UserID))
	})

	t.Run("another account's code", func(t *testing.T) {
		t.Parallel()
		w, ctx, _ := ownAsked(t, ownBackupAsked, ownEmail(ownAlice))
		bob := w.session(ctx, w.person(ctx, t, ownEmail("bob@acme.example")))
		_, err := w.s.VerifyRecovery(bob, ownBackup, w.last(t).code())
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofNotFound, sayRecoveryCode)
	})

	t.Run("held by somebody", func(t *testing.T) {
		t.Parallel()
		w, ctx, alice := ownAsked(t, ownBackupAsked, ownEmail(ownAlice))
		w.person(ctx, t, ownEmail(ownBackup))
		_, err := w.s.VerifyRecovery(alice, ownBackup, w.last(t).code())
		signinRefused(t, err, connect.CodeAlreadyExists, refusal.IdentifierHeld, sayRecoveryTaken)
		assert.Equal(t, []string{before}, w.has(alice, t, identity.CallerOf(alice).UserID))
	})

	t.Run("one's own meanwhile", func(t *testing.T) {
		t.Parallel()
		w, ctx, alice := ownAsked(t, ownBackupAsked, ownEmail(ownAlice))
		w.gives(ctx, t, identity.CallerOf(alice).UserID, ownEmail(ownBackup))
		_, err := w.s.VerifyRecovery(alice, ownBackup, w.last(t).code())
		signinRefused(t, err, connect.CodeAlreadyExists, refusal.IdentifierHeld, sayRecoveryTaken)
		assert.False(t, w.used(alice, t, w.last(t).ProofID))
	})

	t.Run("one too many", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownBackupAsked, ownEmail(ownAlice))
		w.most = 1
		_, err := w.s.VerifyRecovery(alice, ownBackup, w.last(t).code())
		signinRefused(t, err, connect.CodeResourceExhausted, refusal.IdentifierTooMany, sayRecoveryMost)
		assert.Equal(t, []string{before}, w.has(alice, t, identity.CallerOf(alice).UserID))
	})

	t.Run("the same twice at once adds one", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownBackupAsked, ownEmail(ownAlice))
		code := w.last(t).code()
		verify := func() error {
			_, err := w.s.VerifyRecovery(alice, ownBackup, code)
			return err
		}
		var no *identity.Refusal
		require.ErrorAs(t, ownOneOf(t, ownAtOnce(verify, verify)), &no)
		assert.Equal(t, connect.CodeUnauthenticated, no.Code)
		assert.Equal(t, sayRecoveryCode, no.Say)
		assert.Equal(t, []string{before, "email " + ownBackup + " recovery"}, w.has(alice, t, identity.CallerOf(alice).UserID))
	})

	for name, tt := range map[string]struct {
		address, code string
		reason        refusal.Reason
		say           string
	}{
		"no address": {code: "000000", reason: refusal.ProofRequestInvalid, say: "email is required"},
		"no code":    {address: ownBackup, reason: refusal.ProofRequestInvalid, say: "code is required"},
		"malformed":  {address: "backup", code: "000000", reason: refusal.IdentifierInvalid, say: "a sentence of the newer calls"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newOwnWorld(t)
			_, err := w.s.VerifyRecovery(w.session(ctx, "alice"), tt.address, tt.code)
			signinRefused(t, err, connect.CodeInvalidArgument, tt.reason, tt.say)
		})
	}
}

func TestRecovery(t *testing.T) {
	t.Parallel()
	later := func(name *identity.Identifier) { name.AddedAtMs += ownDay }

	for name, tt := range map[string]struct {
		names     []identity.Identifier
		heldUntil int64
		want      []string
	}{
		"none": {names: []identity.Identifier{ownEmail(ownAlice)}, want: []string{}},
		"two in order": {
			names: []identity.Identifier{
				ownEmail(ownAlice), ownEmail("a@mail.example", ownRecovery, later), ownEmail("b@mail.example", ownRecovery),
			},
			want: []string{"b@mail.example", "a@mail.example"},
		},
		"an address to sign in with is not one": {
			names: []identity.Identifier{ownEmail(ownAlice), ownEmail(ownNew), ownEmail(ownBackup, ownRecovery)},
			want:  []string{ownBackup},
		},
		"one that was never proved is not one": {
			names: []identity.Identifier{ownEmail(ownAlice), ownEmail(ownBackup, ownRecovery, ownUnproved)},
			want:  []string{},
		},
		"while the account is held": {
			names: []identity.Identifier{ownEmail(ownAlice), ownEmail(ownBackup, ownRecovery)}, heldUntil: ownNow + ownDay,
			want: []string{ownBackup},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newOwnWorld(t)
			w.heldUntil = tt.heldUntil
			r, err := w.s.Recovery(w.session(ctx, w.person(ctx, t, tt.names...)))
			require.NoError(t, err)
			assert.Equal(t, tt.want, ownAddresses(r))
			assert.Equal(t, tt.heldUntil, r.HoldUntilMs)
		})
	}

	t.Run("the names cannot be read", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		w.down = errSigninDown
		_, err := w.s.Recovery(w.session(ctx, "alice"))
		require.ErrorIs(t, err, errSigninDown)
	})
}

func TestRemoveRecovery(t *testing.T) {
	t.Parallel()
	names := func() []identity.Identifier {
		return []identity.Identifier{
			ownEmail(ownAlice, ownID("alice")), ownEmail(ownBackup, ownRecovery, ownID("backup")),
			ownEmail("second@mail.example", ownRecovery, ownID("second")),
		}
	}

	for name, address := range map[string]string{"one of two": ownBackup, "in capitals": "BACKUP@Mail.example"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newOwnWorld(t)
			w.opened["by the backup"], w.opened["by the second"] = "backup", "second"
			alice := w.session(ctx, w.person(ctx, t, names()...))
			r, err := w.s.RemoveRecovery(alice, address)
			require.NoError(t, err)
			assert.Equal(t, []string{"second@mail.example"}, ownAddresses(r))
			assert.Equal(t, []string{"by the backup"}, w.ended)
		})
	}

	t.Run("kept in the form from before", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		w.kept = func(n identity.Name) []identity.Name {
			return []identity.Name{{Kind: n.Kind, Value: "a newer digest"}, {Kind: n.Kind, Value: "an older digest"}}
		}
		digest := func(name *identity.Identifier) { name.Value = "an older digest" }
		alice := w.session(ctx, w.person(ctx, t, ownEmail(ownAlice), ownEmail(ownBackup, ownRecovery, digest)))
		r, err := w.s.RemoveRecovery(alice, ownBackup)
		require.NoError(t, err)
		assert.Empty(t, r.Emails)
	})

	for name, tt := range map[string]struct {
		address string
		code    connect.Code
		reason  refusal.Reason
		say     string
	}{
		"unknown": {
			address: "third@mail.example", code: connect.CodeNotFound, reason: refusal.IdentifierUnknown, say: sayNotFound,
		},
		"an address to sign in with": {
			address: ownAlice, code: connect.CodeNotFound, reason: refusal.IdentifierUnknown, say: sayNotFound,
		},
		"malformed": {
			address: "backup", code: connect.CodeInvalidArgument, reason: refusal.IdentifierInvalid, say: "a sentence of the newer calls",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newOwnWorld(t)
			alice := w.session(ctx, w.person(ctx, t, names()...))
			_, err := w.s.RemoveRecovery(alice, tt.address)
			signinRefused(t, err, tt.code, tt.reason, tt.say)
			assert.Len(t, w.has(alice, t, identity.CallerOf(alice).UserID), 3)
		})
	}

	t.Run("while the account is held the gate refuses", func(t *testing.T) {
		t.Parallel()
		assert.False(t, identity.Asks["RemoveRecoveryEmail"].Held)
	})

	t.Run("twice", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		alice := w.session(ctx, w.person(ctx, t, names()...))
		_, err := w.s.RemoveRecovery(alice, ownBackup)
		require.NoError(t, err)
		_, err = w.s.RemoveRecovery(alice, ownBackup)
		signinRefused(t, err, connect.CodeNotFound, refusal.IdentifierUnknown, sayNotFound)
	})

	t.Run("the names cannot be read", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		w.down = errSigninDown
		_, err := w.s.RemoveRecovery(w.session(ctx, "alice"), ownBackup)
		require.ErrorIs(t, err, errSigninDown)
	})
}
