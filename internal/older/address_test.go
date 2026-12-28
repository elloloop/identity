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

// ownAsked returns the world after somebody asked for the link of the call under test, and the context of their
// session.
func ownAsked(t *testing.T, ask func(ctx context.Context, s *Service) error, names ...identity.Identifier) (w *ownWorld, signedOut, alice context.Context) {
	t.Helper()
	w, signedOut = newOwnWorld(t)
	alice = w.session(signedOut, w.person(signedOut, t, names...))
	require.NoError(t, ask(alice, w.s))
	return w, signedOut, alice
}

func ownVerification(ctx context.Context, s *Service) error { return s.SendVerification(ctx, "") }

func ownChange(ctx context.Context, s *Service) error { return s.AskChange(ctx, ownNew, ownPassword) }

func TestSendVerification(t *testing.T) {
	t.Parallel()

	t.Run("unproved", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		alice := w.session(ctx, w.person(ctx, t, ownEmail(ownAlice, ownUnproved)))
		require.NoError(t, w.s.SendVerification(alice, ownPage))
		sent := w.last(t)
		assert.Equal(t, ownMail{
			ProofID: sent.ProofID, To: ownAlice, Use: identity.ProofSession, Way: identity.WayEmailCode, Page: "verify-email",
			ReturnTo: ownPage, Language: "de",
		}, sent)
	})

	for name, names := range map[string][]identity.Identifier{
		"proved already":             {ownEmail(ownAlice)},
		"an account without address": {ownUsername("alice")},
		"another address is main":    {ownEmail(ownAlice), ownEmail(ownNew, ownUnproved)},
		"only a recovery address":    {ownUsername("alice"), ownEmail(ownAlice, ownRecovery)},
	} {
		t.Run(name+" sends nothing", func(t *testing.T) {
			t.Parallel()
			w, ctx := newOwnWorld(t)
			alice := w.session(ctx, w.person(ctx, t, names...))
			require.NoError(t, w.s.SendVerification(alice, ownPage))
			assert.Empty(t, w.mails)
		})
	}

	t.Run("twice within the wait", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownVerification, ownEmail(ownAlice, ownUnproved))
		require.NoError(t, w.s.SendVerification(alice, ""))
		assert.Len(t, w.mails, 1)
		w.passes(ownWait)
		require.NoError(t, w.s.SendVerification(alice, ""))
		assert.Len(t, w.mails, 2)
	})

	t.Run("an address to return to that is not on the list", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		// Nothing of the account is read before, so the refusal is the same whatever its address is.
		w.down = errSigninDown
		err := w.s.SendVerification(w.session(ctx, "alice"), "https://elsewhere.example")
		assert.True(t, refusedFor(err, refusal.ReturnNotAllowed))
	})

	t.Run("no mail", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		w.refuses[identity.WayEmailCode] = signinNo(connect.CodeUnavailable, refusal.ProofMailNotSetUp)
		alice := w.session(ctx, w.person(ctx, t, ownEmail(ownAlice, ownUnproved)))
		signinRefused(t, w.s.SendVerification(alice, ""), connect.CodeFailedPrecondition, refusal.ProofMailNotSetUp, sayNoMail)
	})

	t.Run("the names cannot be read", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		w.down = errSigninDown
		require.ErrorIs(t, w.s.SendVerification(w.session(ctx, "alice"), ""), errSigninDown)
	})
}

func TestVerifyAfterSignUp(t *testing.T) {
	t.Parallel()

	t.Run("with a session the link proves the address", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		userID := w.person(ctx, t, ownEmail(ownAlice, ownUnproved))
		alice := w.session(ctx, userID)
		// The sign-up itself was called by nobody who is signed in.
		require.NoError(t, w.s.Verify(ctx, userID, identity.CallerOf(alice).SID, ownPage))
		sent := w.last(t)
		assert.Equal(t, identity.ProofSession, sent.Use)
		assert.Equal(t, ownPage, sent.ReturnTo)
		u, err := w.s.VerifyAddress(alice, sent.link())
		require.NoError(t, err)
		assert.True(t, u.EmailVerified)
	})

	t.Run("a moment after another mail the refusal comes back", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		userID := w.person(ctx, t, ownEmail(ownAlice, ownUnproved))
		alice := w.session(ctx, userID)
		require.NoError(t, w.s.SendVerification(alice, ""))
		err := w.s.Verify(ctx, userID, identity.CallerOf(alice).SID, ownPage)
		assert.True(t, refusedFor(err, refusal.ProofAskedTooSoon))
		assert.Len(t, w.mails, 1)
	})

	t.Run("without one the code finishes the first sign-in", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		userID := w.person(ctx, t, ownEmail(ownAlice, ownUnproved))
		require.NoError(t, w.s.Verify(ctx, userID, "", ownPage))
		sent := w.last(t)
		assert.Equal(t, identity.ProofSignIn, sent.Use)
		assert.Empty(t, sent.ReturnTo)

		_, err := w.s.VerifyAddress(w.session(ctx, userID), sent.link())
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofNotFound, sayLink)

		signed, err := w.s.Code(ctx, ownAlice, sent.code())
		require.NoError(t, err)
		signinSession(t, signed, userID)
		assert.True(t, signed.User.EmailVerified)
	})

	t.Run("an account without an address", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		userID := w.person(ctx, t, ownUsername("alice"))
		require.NoError(t, w.s.Verify(ctx, userID, "", ""))
		require.NoError(t, w.s.Verify(ctx, userID, "sid", ""))
		assert.Empty(t, w.mails)
	})

	t.Run("the mail fails", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		no := signinNo(connect.CodeUnavailable, refusal.ProofMailNotSetUp)
		w.refuses[identity.WayEmailCode] = no
		userID := w.person(ctx, t, ownEmail(ownAlice, ownUnproved))
		// Whoever made the account logs why, so the reason and the sentence are the newer ones.
		require.ErrorIs(t, w.s.Verify(ctx, userID, "", ""), no)
		require.ErrorIs(t, w.s.Verify(ctx, userID, "sid", ""), no)
	})

	t.Run("the names cannot be read", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		w.down = errSigninDown
		require.ErrorIs(t, w.s.Verify(ctx, "alice", "", ""), errSigninDown)
	})
}

func TestVerifyAddress(t *testing.T) {
	t.Parallel()
	const unproved = "email " + ownAlice + " main unproved"

	t.Run("the session that asked", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownVerification, ownEmail(ownAlice, ownUnproved))
		u, err := w.s.VerifyAddress(alice, w.last(t).link())
		require.NoError(t, err)
		assert.True(t, u.EmailVerified)
		assert.Equal(t, []string{"email " + ownAlice + " main"}, w.has(alice, t, u.ID))
	})

	t.Run("another session of the account", func(t *testing.T) {
		t.Parallel()
		w, ctx, alice := ownAsked(t, ownVerification, ownEmail(ownAlice, ownUnproved))
		u, err := w.s.VerifyAddress(w.session(ctx, identity.CallerOf(alice).UserID), w.last(t).link())
		require.NoError(t, err)
		assert.True(t, u.EmailVerified)
	})

	for name, tt := range map[string]struct {
		asks   bool
		reason refusal.Reason
	}{
		"another account":                {reason: refusal.ProofNotFound},
		"another account that asked too": {asks: true, reason: refusal.ProofAnswerWrong},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx, alice := ownAsked(t, ownVerification, ownEmail(ownAlice, ownUnproved))
			link := w.last(t).link()
			bob := w.session(ctx, w.person(ctx, t, ownEmail("bob@acme.example", ownUnproved)))
			if tt.asks {
				require.NoError(t, w.s.SendVerification(bob, ""))
			}
			_, err := w.s.VerifyAddress(bob, link)
			signinRefused(t, err, connect.CodeUnauthenticated, tt.reason, sayLink)
			assert.Equal(t, []string{"email bob@acme.example main unproved"}, w.has(bob, t, identity.CallerOf(bob).UserID))
			assert.Equal(t, []string{unproved}, w.has(alice, t, identity.CallerOf(alice).UserID))
		})
	}

	t.Run("opened twice", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownVerification, ownEmail(ownAlice, ownUnproved))
		for range 2 {
			u, err := w.s.VerifyAddress(alice, w.last(t).link())
			require.NoError(t, err)
			assert.True(t, u.EmailVerified)
		}
	})

	t.Run("the mail before the newest", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownVerification, ownEmail(ownAlice, ownUnproved))
		w.passes(ownWait)
		require.NoError(t, w.s.SendVerification(alice, ""))
		require.Len(t, w.mails, 2)
		_, err := w.s.VerifyAddress(alice, w.mails[0].link())
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong, sayLink)
		u, err := w.s.VerifyAddress(alice, w.mails[1].link())
		require.NoError(t, err)
		assert.True(t, u.EmailVerified)
	})

	t.Run("over", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownVerification, ownEmail(ownAlice, ownUnproved))
		w.passes(ownOpen)
		_, err := w.s.VerifyAddress(alice, w.last(t).link())
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofNotFound, sayLink)
		assert.Equal(t, []string{unproved}, w.has(alice, t, identity.CallerOf(alice).UserID))
	})

	t.Run("after the address was changed", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownVerification, ownEmail(ownAlice, ownUnproved))
		link := w.last(t).link()
		require.NoError(t, w.s.AskChange(alice, ownNew, ownPassword))
		_, err := w.s.ConfirmChange(alice, w.last(t).link())
		require.NoError(t, err)
		// The link proves nothing any more. The address the account has is proved, and that is what it says.
		u, err := w.s.VerifyAddress(alice, link)
		require.NoError(t, err)
		assert.Equal(t, ownNew, u.Email)
		assert.Equal(t, []string{"email " + ownNew + " main"}, w.has(alice, t, u.ID))
	})

	t.Run("a link of the newer call", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		alice := w.session(ctx, w.person(ctx, t, ownEmail(ownAlice, ownUnproved)))
		asked, err := w.StartProof(alice, identity.Start{Use: identity.ProofSession, Way: identity.WayEmailCode, Address: ownAlice})
		require.NoError(t, err)
		_, err = w.s.VerifyAddress(alice, w.last(t).link())
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofNotFound, sayLink)
		assert.False(t, w.used(alice, t, asked.Attempt.ID))
	})

	t.Run("a link that puts another address on the account", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownChange, ownEmail(ownAlice, ownUnproved))
		_, err := w.s.VerifyAddress(alice, w.last(t).link())
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofNotFound, sayLink)
	})

	t.Run("empty", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		_, err := w.s.VerifyAddress(w.session(ctx, "alice"), "")
		signinRefused(t, err, connect.CodeInvalidArgument, refusal.ProofRequestInvalid, "token is required")
	})

	t.Run("the names cannot be read", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		w.down = errSigninDown
		_, err := w.s.VerifyAddress(w.session(ctx, "alice"), "a link")
		require.ErrorIs(t, err, errSigninDown)
	})
}

func TestFitsNothing(t *testing.T) {
	t.Parallel()
	assert.True(t, fitsNothing(signinNo(connect.CodeUnauthenticated, refusal.ProofUsed)))
	assert.False(t, fitsNothing(signinNo(connect.CodeFailedPrecondition, refusal.ProofSessionHeld)))
	assert.False(t, fitsNothing(errSigninDown))
	assert.False(t, fitsNothing(nil))
}

func TestAskChange(t *testing.T) {
	t.Parallel()

	t.Run("asked", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownChange, ownEmail(ownAlice))
		sent := w.last(t)
		assert.Equal(t, ownMail{
			ProofID: sent.ProofID, To: ownNew, Use: identity.ProofOneCall, Way: identity.WayEmailCode,
			Page: "auth/confirm-email-change", Language: "de",
		}, sent)
		assert.Equal(t, []string{"email " + ownAlice + " main"}, w.has(alice, t, identity.CallerOf(alice).UserID))
	})

	t.Run("too many wrong passwords", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		alice := w.session(ctx, w.person(ctx, t, ownEmail(ownAlice)))
		for range ownTries {
			err := w.s.AskChange(alice, ownNew, "a guess")
			signinRefused(t, err, connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, saySignIn)
		}
		// The right one tells nothing more than the wrong ones did.
		err := w.s.AskChange(alice, ownNew, ownPassword)
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofTooManyGuesses, saySignIn)
		assert.Empty(t, w.mails)
	})

	for name, tt := range map[string]struct {
		user     identity.User
		refuses  map[string]error
		address  string
		password string
		code     connect.Code
		reason   refusal.Reason
		say      string
	}{
		"a wrong password": {
			address: ownNew, password: "a guess",
			code: connect.CodeUnauthenticated, reason: refusal.PasswordAnswerWrong, say: saySignIn,
		},
		"the account is locked": {
			refuses: map[string]error{identity.WayPassword: signinNo(connect.CodePermissionDenied, refusal.AccountLocked)},
			address: ownNew, password: ownPassword,
			code: connect.CodePermissionDenied, reason: refusal.AccountLocked, say: sayLocked,
		},
		"the same address": {
			address: ownAlice, password: ownPassword,
			code: connect.CodeInvalidArgument, reason: refusal.ProofRequestInvalid, say: "new email matches current email",
		},
		"the same address in capitals": {
			address: "ALICE@Acme.example", password: ownPassword,
			code: connect.CodeInvalidArgument, reason: refusal.ProofRequestInvalid, say: "new email matches current email",
		},
		"the same address with a wrong password": {
			address: ownAlice, password: "a guess",
			code: connect.CodeUnauthenticated, reason: refusal.PasswordAnswerWrong, say: saySignIn,
		},
		"malformed": {
			address: "alice", password: ownPassword,
			code: connect.CodeInvalidArgument, reason: refusal.IdentifierInvalid, say: "a sentence of the newer calls",
		},
		"no address": {
			password: ownPassword,
			code:     connect.CodeInvalidArgument, reason: refusal.ProofRequestInvalid, say: "new email is required",
		},
		"no password": {
			address: ownNew,
			code:    connect.CodeInvalidArgument, reason: refusal.ProofRequestInvalid, say: "current password is required",
		},
		"an account a company made": {
			user:    identity.User{ManagedByTenantID: "acme"},
			address: ownNew, password: ownPassword,
			code: connect.CodePermissionDenied, reason: refusal.ProofAccountOfCompany, say: sayManaged,
		},
		"a session in a recovery hold": {
			refuses: map[string]error{identity.WayEmailCode: signinNo(connect.CodeFailedPrecondition, refusal.ProofSessionHeld)},
			address: ownNew, password: ownPassword,
			code: connect.CodeFailedPrecondition, reason: refusal.ProofSessionHeld, say: sayHold,
		},
		"no mail": {
			refuses: map[string]error{identity.WayEmailCode: signinNo(connect.CodeUnavailable, refusal.ProofMailNotSetUp)},
			address: ownNew, password: ownPassword,
			code: connect.CodeFailedPrecondition, reason: refusal.ProofMailNotSetUp, say: sayNoMail,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newOwnWorld(t)
			for way, no := range tt.refuses {
				w.refuses[way] = no
			}
			alice := w.session(ctx, w.humanOf(ctx, t, tt.user, ownEmail(ownAlice)))
			signinRefused(t, w.s.AskChange(alice, tt.address, tt.password), tt.code, tt.reason, tt.say)
			assert.Empty(t, w.mails)
		})
	}

	t.Run("a child", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		robin := w.session(ctx, w.person(ctx, t, ownEmail(ownAlice)))
		caller := identity.CallerOf(robin)
		caller.Claims.Kind = identity.ClaimChild
		signinRefused(t, w.s.AskChange(identity.WithCaller(robin, caller), ownNew, ownPassword),
			connect.CodePermissionDenied, refusal.CallerIsChild, sayManaged)
		assert.Empty(t, w.mails)
	})

	t.Run("an address somebody has answers alike", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		alice := w.session(ctx, w.person(ctx, t, ownEmail(ownAlice)))
		w.person(ctx, t, ownEmail("bob@acme.example"))
		require.NoError(t, w.s.AskChange(alice, "bob@acme.example", ownPassword))
		assert.Equal(t, "bob@acme.example", w.last(t).To)
	})

	t.Run("an account without an address", func(t *testing.T) {
		t.Parallel()
		w, _, _ := ownAsked(t, ownChange, ownUsername("alice"))
		assert.Equal(t, ownNew, w.last(t).To)
	})

	t.Run("twice within the wait", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownChange, ownEmail(ownAlice))
		require.NoError(t, ownChange(alice, w.s))
		assert.Len(t, w.mails, 1)
	})

	t.Run("the account cannot be read", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		w.down = errSigninDown
		require.ErrorIs(t, ownChange(w.session(ctx, "alice"), w.s), errSigninDown)
	})
}

func TestConfirmChange(t *testing.T) {
	t.Parallel()
	const before, after = "email " + ownAlice + " main", "email " + ownNew + " main"

	t.Run("made", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownChange, ownEmail(ownAlice))
		u, err := w.s.ConfirmChange(alice, w.last(t).link())
		require.NoError(t, err)
		assert.Equal(t, ownNew, u.Email)
		assert.True(t, u.EmailVerified)
		assert.Equal(t, []string{after}, w.has(alice, t, u.ID))
	})

	t.Run("another session of the account", func(t *testing.T) {
		t.Parallel()
		w, ctx, alice := ownAsked(t, ownChange, ownEmail(ownAlice))
		u, err := w.s.ConfirmChange(w.session(ctx, identity.CallerOf(alice).UserID), w.last(t).link())
		require.NoError(t, err)
		assert.Equal(t, ownNew, u.Email)
	})

	t.Run("signed out is refused by the gate", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, identity.AskOwnSpace, identity.Asks["ConfirmEmailChange"].Ask)
	})

	t.Run("another account's link", func(t *testing.T) {
		t.Parallel()
		w, ctx, alice := ownAsked(t, ownChange, ownEmail(ownAlice))
		bob := w.session(ctx, w.person(ctx, t, ownEmail("bob@acme.example")))
		_, err := w.s.ConfirmChange(bob, w.last(t).link())
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofNotFound, sayLink)
		assert.Equal(t, []string{"email bob@acme.example main"}, w.has(bob, t, identity.CallerOf(bob).UserID))
		assert.Equal(t, []string{before}, w.has(alice, t, identity.CallerOf(alice).UserID))
	})

	t.Run("twice", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownChange, ownEmail(ownAlice))
		_, err := w.s.ConfirmChange(alice, w.last(t).link())
		require.NoError(t, err)
		_, err = w.s.ConfirmChange(alice, w.last(t).link())
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofNotFound, sayLink)
	})

	t.Run("a wrong link, and then the right one", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownChange, ownEmail(ownAlice))
		_, err := w.s.ConfirmChange(alice, "another link")
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong, sayLink)
		_, err = w.s.ConfirmChange(alice, w.last(t).link())
		require.NoError(t, err)
	})

	t.Run("over", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownChange, ownEmail(ownAlice))
		w.passes(ownOpen)
		_, err := w.s.ConfirmChange(alice, w.last(t).link())
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofNotFound, sayLink)
		assert.Equal(t, []string{before}, w.has(alice, t, identity.CallerOf(alice).UserID))
	})

	t.Run("held meanwhile", func(t *testing.T) {
		t.Parallel()
		w, ctx, alice := ownAsked(t, ownChange, ownEmail(ownAlice))
		w.person(ctx, t, ownEmail(ownNew))
		_, err := w.s.ConfirmChange(alice, w.last(t).link())
		signinRefused(t, err, connect.CodeAlreadyExists, refusal.IdentifierHeld, sayHeld)
		assert.Equal(t, []string{before}, w.has(alice, t, identity.CallerOf(alice).UserID))
	})

	t.Run("somebody typed it and never proved it", func(t *testing.T) {
		t.Parallel()
		w, ctx, alice := ownAsked(t, ownChange, ownEmail(ownAlice))
		bob := w.person(ctx, t, ownUsername("bob"), ownEmail(ownNew, ownUnproved))
		_, err := w.s.ConfirmChange(alice, w.last(t).link())
		require.NoError(t, err)
		assert.Equal(t, []string{after}, w.has(alice, t, identity.CallerOf(alice).UserID))
		assert.Equal(t, []string{"username bob main"}, w.has(ctx, t, bob))
	})

	t.Run("the old address carries a place and stays", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownChange, ownEmail(ownAlice, ownID("before")))
		w.places["before"] = true
		u, err := w.s.ConfirmChange(alice, w.last(t).link())
		require.NoError(t, err)
		assert.Equal(t, ownNew, u.Email)
		assert.Equal(t, []string{after, "email " + ownAlice}, w.has(alice, t, u.ID))
	})

	t.Run("a session opened by the old address ends and the caller's own stays", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownChange, ownEmail(ownAlice, ownID("before")), ownUsername("alice"))
		w.opened["by the old address"] = "before"
		w.opened[identity.CallerOf(alice).SID] = "a password"
		_, err := w.s.ConfirmChange(alice, w.last(t).link())
		require.NoError(t, err)
		assert.Equal(t, []string{"by the old address"}, w.ended)
	})

	t.Run("to one's own recovery address", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownChange, ownEmail(ownAlice), ownEmail(ownNew, ownRecovery))
		u, err := w.s.ConfirmChange(alice, w.last(t).link())
		require.NoError(t, err)
		assert.Equal(t, []string{after}, w.has(alice, t, u.ID))
	})

	t.Run("a link that proves the address the account has", func(t *testing.T) {
		t.Parallel()
		w, _, alice := ownAsked(t, ownVerification, ownEmail(ownAlice, ownUnproved))
		_, err := w.s.ConfirmChange(alice, w.last(t).link())
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofNotFound, sayLink)
	})

	t.Run("empty", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		_, err := w.s.ConfirmChange(w.session(ctx, "alice"), "")
		signinRefused(t, err, connect.CodeInvalidArgument, refusal.ProofRequestInvalid, "token is required")
	})
}
