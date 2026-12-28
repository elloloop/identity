package proof

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// signupKeyBegun begins a sign-up with a passkey for signupAddress, and returns its id.
func signupKeyBegun(ctx context.Context, t *testing.T, s *Service) string {
	t.Helper()
	_, id, err := s.BeginPasskeySignup(ctx, signupAddress, "")
	require.NoError(t, err)
	return id
}

// signupKeyDone is the right answer to a sign-up with a passkey, as a test changes it.
func signupKeyDone(id string, change ...func(n *KeyNewcomer)) KeyNewcomer {
	n := KeyNewcomer{ID: id, Credential: "right", Email: signupAddress, Device: "laptop", Code: olderCode}
	for _, c := range change {
		c(&n)
	}
	return n
}

func TestBeginPasskeySignup(t *testing.T) {
	t.Parallel()
	alice := []identity.Name{olderAddress(signupAddress)}
	for name, holder := range map[string]*identity.NewAccount{
		"an address nobody has":          nil,
		"an address somebody has":        {Names: alice},
		"an address somebody only typed": {Names: alice, Unproved: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := olderService(t)
			users, holderID := 0, ""
			if holder != nil {
				users, holderID = 1, w.makes(ctx, t, *holder)
			}
			options, id, err := s.BeginPasskeySignup(olderFrom(ctx, "network"), " Alice@Acme.example ", "")
			require.NoError(t, err)

			assert.JSONEq(t, `{"challenge":"`+id+`"}`, options)
			assert.Equal(t, []string{"code to Alice@Acme.example"}, w.sent())
			assert.Equal(t, signupAddress, w.begun[id].to)
			assert.Len(t, w.begun[id].userID, len(identity.NewID()))
			assert.NotEqual(t, holderID, w.begun[id].userID, "the key is for an account of its own")
			assert.Equal(t, users, w.users(ctx, t), "nothing is made yet")

			a := w.attempt(ctx, t, id)
			assert.Equal(t, identity.ProofSignIn, a.Use)
			assert.Equal(t, identity.WayEmailCode, a.Way)
			assert.Equal(t, "de", a.Language)
			assert.Empty(t, a.UserID)
		})
	}

	t.Run("asked too soon", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		signupKeyBegun(ctx, t, s)
		_, _, err := s.BeginPasskeySignup(ctx, signupAddress, "")
		olderRefused(t, err, connect.CodeResourceExhausted, refusal.ProofAskedTooSoon)
		assert.Len(t, w.begun, 1)
		assert.Len(t, w.sent(), 1)
		w.nowMs.Add(w.limits.EmailAgainMs)
		signupKeyBegun(ctx, t, s)
	})

	t.Run("a project that keeps no address", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		w.digests = true
		id := signupKeyBegun(ctx, t, s)
		kept := w.forms(olderAddress(signupAddress))[0].Value
		assert.Equal(t, kept, w.begun[id].to, "the address is not written with the key either")
		assert.Equal(t, kept, w.attempt(ctx, t, id).Value)
		assert.Equal(t, []string{"code to " + signupAddress}, w.sent())
	})

	for name, c := range map[string]struct {
		world  func(w *olderWorld)
		ways   func(ctx context.Context) context.Context
		email  string
		code   connect.Code
		reason refusal.Reason
	}{
		"switched off": {
			world: func(w *olderWorld) { w.limits.PasskeySignUp = false },
			email: signupAddress, code: connect.CodeFailedPrecondition, reason: refusal.SignUpByPasskeyOff,
		},
		"passkeys not allowed at all": {
			ways:  func(ctx context.Context) context.Context { return olderWithout(ctx, identity.WayPasskey) },
			email: signupAddress, code: connect.CodeFailedPrecondition, reason: refusal.SignUpByPasskeyOff,
		},
		"no codes by mail": {
			ways:  func(ctx context.Context) context.Context { return olderWithout(ctx, identity.WayEmailCode) },
			email: signupAddress, code: connect.CodeFailedPrecondition, reason: refusal.SignUpByPasskeyOff,
		},
		"no mail set up": {
			world: func(w *olderWorld) { w.noMail = true },
			email: signupAddress, code: connect.CodeUnavailable, reason: refusal.ProofMailNotSetUp,
		},
		"a domain the project does not list": {
			world: func(w *olderWorld) { w.listed = []string{"beta.example"} },
			email: signupAddress, code: connect.CodePermissionDenied, reason: refusal.ProjectAccessDenied,
		},
		"no address": {
			email: "alice", code: connect.CodeInvalidArgument, reason: refusal.IdentifierInvalid,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := olderService(t)
			if c.world != nil {
				c.world(w)
			}
			if c.ways != nil {
				ctx = c.ways(ctx)
			}
			_, _, err := s.BeginPasskeySignup(ctx, c.email, "")
			olderRefused(t, err, c.code, c.reason)
			assert.Empty(t, w.sent())
			assert.Empty(t, w.begun)
			assert.Zero(t, w.attempts(ctx, t, identity.WayEmailCode))
		})
	}

	t.Run("a call without the app's word for the person", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		w.limits.PasskeySignUp = false
		_, _, err := s.BeginPasskeySignup(ctx, signupAddress, "robot")
		require.ErrorIs(t, err, errOlderUnassured, "and it is told nothing else")
	})
}

func TestCompletePasskeySignup(t *testing.T) {
	t.Parallel()
	alice := olderAddress(signupAddress)

	for name, email := range map[string]string{
		"right": signupAddress, "right, with the address left out": "", "right, with the address in capitals": " ALICE@acme.example ",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := olderService(t)
			id := signupKeyBegun(ctx, t, s)
			userID := w.begun[id].userID
			out, err := s.CompletePasskeySignup(ctx, signupKeyDone(id, func(n *KeyNewcomer) { n.Email = email }))
			require.NoError(t, err)

			assert.Equal(t, userID, out.User.ID, "the account is the one the key was made for")
			assert.Equal(t, signupAddress, out.User.Email)
			assert.False(t, out.Child)
			assert.Equal(t, []string{"email alice@acme.example active"}, w.names(ctx, t, userID))
			assert.Equal(t, []string{userID + " laptop"}, w.keys)
			signupLogged(t, w, identity.WayPasskey, outcomeSignedUp, userID)

			require.NotNil(t, out.Session)
			opened, ok := w.session(out.Session.SID)
			require.True(t, ok)
			assert.Equal(t, userID, opened.UserID)
			assert.True(t, opened.NewAccount)
			require.Equal(t, []string{identity.WayEmailCode, identity.WayPasskey}, olderWaysOf(opened.Proved))
			assert.Equal(t, id, opened.Proved[0].AttemptID)
			assert.NotEmpty(t, opened.Proved[0].IdentifierID)
			assert.Equal(t, "credential-"+id, opened.Proved[1].CredentialID)
			assert.True(t, opened.Proved[1].TwoSteps)

			a := w.attempt(ctx, t, id)
			assert.Equal(t, olderNow, a.UsedAtMs)
			assert.Equal(t, userID, a.UserID)
			assert.Equal(t, out.Session.SID, a.SID)

			_, err = s.CompletePasskeySignup(ctx, signupKeyDone(id))
			olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofUsed)
		})
	}

	t.Run("a wrong code, then the right one", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		id := signupKeyBegun(ctx, t, s)
		_, err := s.CompletePasskeySignup(ctx, signupKeyDone(id, func(n *KeyNewcomer) { n.Code = "000000" }))
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong)
		assert.Equal(t, int32(1), w.attempt(ctx, t, id).WrongAnswers)
		assert.Zero(t, w.users(ctx, t))
		assert.Empty(t, w.keys)
		lines := w.lines()
		require.Len(t, lines, 1)
		assert.JSONEq(t, `{"way":"email_code","proof_id":"`+id+`","reason":"`+string(refusal.ProofAnswerWrong)+`"}`,
			string(lines[0].Details))

		out, err := s.CompletePasskeySignup(ctx, signupKeyDone(id))
		require.NoError(t, err)
		assert.Equal(t, out.User.ID, w.holder(ctx, t, alice))
	})

	t.Run("as many wrong codes as a proof takes", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		id := signupKeyBegun(ctx, t, s)
		for range w.limits.CodeTries {
			_, err := s.CompletePasskeySignup(ctx, signupKeyDone(id, func(n *KeyNewcomer) { n.Code = "000000" }))
			olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong)
		}
		_, err := s.CompletePasskeySignup(ctx, signupKeyDone(id))
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofOutOfTries)
		assert.Zero(t, w.users(ctx, t))
	})

	t.Run("a wrong key, then the right one", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		id := signupKeyBegun(ctx, t, s)
		_, err := s.CompletePasskeySignup(ctx, signupKeyDone(id, func(n *KeyNewcomer) { n.Credential = "wrong" }))
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong)
		a := w.attempt(ctx, t, id)
		assert.Zero(t, a.WrongAnswers, "it is no guess at the code")
		assert.Zero(t, a.ProvedAtMs)
		assert.Zero(t, w.users(ctx, t))
		_, err = s.CompletePasskeySignup(ctx, signupKeyDone(id))
		require.NoError(t, err)
	})

	t.Run("an address somebody has", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		holder := w.makes(ctx, t, identity.NewAccount{Names: []identity.Name{alice}})
		id := signupKeyBegun(ctx, t, s)
		_, err := s.CompletePasskeySignup(ctx, signupKeyDone(id))
		no := olderRefused(t, err, connect.CodeAlreadyExists, refusal.ProofNameHeld)
		details, ok := no.Detail.(*identitypb.IdentifierHeldDetails)
		require.True(t, ok)
		assert.Equal(t, id, details.GetProofId())
		assert.Equal(t, 1, w.users(ctx, t))
		assert.Empty(t, w.keys, "the key is nobody's")
		signupLogged(t, w, identity.WayPasskey, outcomeHeld, holder)

		a := w.attempt(ctx, t, id)
		assert.Equal(t, olderNow, a.ProvedAtMs)
		assert.Zero(t, a.UsedAtMs)
		k, err := read(a)
		require.NoError(t, err)
		assert.True(t, k.ServesCall, "a merge may take it")

		_, err = s.CompletePasskeySignup(ctx, signupKeyDone(id))
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofUsed)
		r, err := s.FinishProof(ctx, Finish{ProofID: id, Answer: identity.Answer{Code: olderCode}})
		require.NoError(t, err)
		require.NotNil(t, r.SignedIn, "the same code signs in to the account that is there")
		assert.Equal(t, holder, r.SignedIn.UserID)
	})

	t.Run("an address somebody only typed", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		other := w.makes(ctx, t, identity.NewAccount{Names: []identity.Name{alice}, Unproved: true})
		out, err := s.CompletePasskeySignup(ctx, signupKeyDone(signupKeyBegun(ctx, t, s)))
		require.NoError(t, err)
		assert.Equal(t, out.User.ID, w.holder(ctx, t, alice))
		assert.Empty(t, w.names(ctx, t, other))
	})

	t.Run("twice at once", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		id := signupKeyBegun(ctx, t, s)
		errs := olderTwice(func(int) error {
			_, err := s.CompletePasskeySignup(ctx, signupKeyDone(id))
			return err
		})
		require.NoError(t, errs[0])
		var no *identity.Refusal
		require.ErrorAs(t, errs[1], &no)
		assert.Equal(t, connect.CodeUnauthenticated, no.Code)
		assert.Contains(t, []refusal.Reason{refusal.ProofUsed, refusal.ProofAnswerWrong}, no.Reason,
			"the later one finds the proof used, or its key")
		assert.Equal(t, 1, w.users(ctx, t))
		assert.Len(t, w.keys, 1)
	})

	t.Run("a project that keeps no address", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		w.digests = true
		out, err := s.CompletePasskeySignup(ctx, signupKeyDone(signupKeyBegun(ctx, t, s)))
		require.NoError(t, err)
		assert.Equal(t, []string{"email " + w.forms(alice)[0].Value + " active"}, w.names(ctx, t, out.User.ID))
	})

	t.Run("a session that waits for a date of birth", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		id := signupKeyBegun(ctx, t, s)
		w.openRefuses = identity.Refuse(connect.CodeFailedPrecondition, refusal.DOBRequired, "Say when you were born.")
		_, err := s.CompletePasskeySignup(ctx, signupKeyDone(id))
		require.ErrorIs(t, err, w.openRefuses)
		assert.Equal(t, 1, w.users(ctx, t), "the account is there")
		assert.Len(t, w.keys, 1, "and its key opens it later")
		a := w.attempt(ctx, t, id)
		assert.Equal(t, olderNow, a.UsedAtMs)
		assert.Empty(t, a.SID)
	})

	for name, c := range map[string]struct {
		// since is what happens after the sign-up began.
		since  func(w *olderWorld)
		change func(n *KeyNewcomer)
		code   connect.Code
		reason refusal.Reason
	}{
		"another address": {
			change: func(n *KeyNewcomer) { n.Email = signupAnother },
			code:   connect.CodeUnauthenticated, reason: refusal.ProofNotFound,
		},
		"an id nobody knows": {
			change: func(n *KeyNewcomer) { n.ID = identity.NewID() },
			code:   connect.CodeUnauthenticated, reason: refusal.ProofNotFound,
		},
		"no code": {
			change: func(n *KeyNewcomer) { n.Code = "" },
			code:   connect.CodeInvalidArgument, reason: refusal.ProofRequestInvalid,
		},
		"no key": {
			change: func(n *KeyNewcomer) { n.Credential = "" },
			code:   connect.CodeInvalidArgument, reason: refusal.ProofRequestInvalid,
		},
		"too late": {
			since: func(w *olderWorld) { w.nowMs.Add(600_000) },
			code:  connect.CodeUnauthenticated, reason: refusal.ProofExpired,
		},
		"a date of birth that is needed": {
			since: func(w *olderWorld) { w.bornNeeded = true },
			code:  connect.CodeInvalidArgument, reason: refusal.DOBRequired,
		},
		"switched off since": {
			since: func(w *olderWorld) { w.limits.PasskeySignUp = false },
			code:  connect.CodeFailedPrecondition, reason: refusal.SignUpByPasskeyOff,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := olderService(t)
			id := signupKeyBegun(ctx, t, s)
			n := signupKeyDone(id)
			if c.since != nil {
				c.since(w)
			}
			if c.change != nil {
				c.change(&n)
			}
			_, err := s.CompletePasskeySignup(ctx, n)
			olderRefused(t, err, c.code, c.reason)
			assert.Zero(t, w.users(ctx, t))
			a := w.attempt(ctx, t, id)
			assert.Zero(t, a.ProvedAtMs, "the code is not used up")
			assert.Zero(t, a.WrongAnswers)
		})
	}

	t.Run("a proof of another way", func(t *testing.T) {
		t.Parallel()
		s, _, ctx := olderService(t)
		asked, err := s.StartProof(ctx, identity.Start{Use: identity.ProofSignIn, Way: identity.WayPassword, Address: signupAddress})
		require.NoError(t, err)
		_, err = s.CompletePasskeySignup(ctx, signupKeyDone(asked.Attempt.ID))
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofNotFound)
	})
}

func TestKeyWrong(t *testing.T) {
	t.Parallel()
	err := keyWrong(identity.Refuse(connect.CodeUnauthenticated, refusal.PasskeyWrong, "It was made for another page."))
	no := olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong)
	assert.Equal(t, refused(refusal.ProofAnswerWrong).Error(), no.Say, "it says no more than of any other wrong answer")

	fault := keyWrong(errOlderDown)
	require.ErrorIs(t, fault, errOlderDown)
	var wrong *identity.Refusal
	assert.NotErrorAs(t, fault, &wrong, "a fault is nobody's wrong answer")
}
