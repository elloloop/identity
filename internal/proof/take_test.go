package proof

import (
	"context"
	"encoding/json"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

// finishTakes is a call that takes a proof and does nothing else.
func finishTakes(ctx context.Context, s *Service, id string) (identity.Proven, error) {
	var p identity.Proven
	err := s.DB.InTx(ctx, func(ctx context.Context) error {
		var err error
		p, err = s.Take(ctx, id)
		return err
	})
	return p, err
}

// finishProved finishes a proof of an address for one call of the caller's, and returns its id.
func finishProved(ctx context.Context, t *testing.T, s *Service, w *finishWorld, address string) string {
	t.Helper()
	caller := identity.CallerOf(ctx)
	id := w.begins(ctx, t, finishFor(identity.ProofOneCall, caller.UserID, caller.SID, finishByCode(address)))
	r, err := s.FinishProof(ctx, finishCode(id))
	require.NoError(t, err)
	require.NotNil(t, r.Proved)
	return id
}

func TestTake(t *testing.T) {
	t.Parallel()

	t.Run("once", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, sid := finishSitting(t)
		id := finishProved(ctx, t, s, w, finishNew)
		p, err := finishTakes(ctx, s, id)
		require.NoError(t, err)
		assert.Equal(t, identity.WayEmailCode, p.Way)
		assert.Equal(t, []identity.Name{olderAddress(finishNew)}, p.Names)
		assert.False(t, p.TwoSteps)
		used := w.attempt(ctx, t, id)
		assert.Equal(t, w.nowMs.Load(), used.UsedAtMs)
		assert.Equal(t, sid, used.SID)
		assert.Equal(t, alice, used.UserID)

		_, err = finishTakes(ctx, s, id)
		olderRefused(t, err, connect.CodeNotFound, refusal.ProofNotFound)
	})

	t.Run("not when the call is undone", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, _, _ := finishSitting(t)
		id := finishProved(ctx, t, s, w, finishNew)
		err := w.db.InTx(ctx, func(ctx context.Context) error {
			if _, err := s.Take(ctx, id); err != nil {
				return err
			}
			return errOlderDown
		})
		require.ErrorIs(t, err, errOlderDown)
		_, err = finishTakes(ctx, s, id)
		assert.NoError(t, err)
	})

	t.Run("by one of two calls at once", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, _, _ := finishSitting(t)
		id := finishProved(ctx, t, s, w, finishNew)
		errs := olderTwice(func(int) error {
			_, err := finishTakes(ctx, s, id)
			return err
		})
		require.NoError(t, errs[0])
		olderRefused(t, errs[1], connect.CodeNotFound, refusal.ProofNotFound)
	})

	t.Run("not outside the transaction of its call", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, _, _ := finishSitting(t)
		id := finishProved(ctx, t, s, w, finishNew)
		_, err := s.Take(ctx, id)
		require.ErrorIs(t, err, errOutside)
		assert.Zero(t, w.attempt(ctx, t, id).UsedAtMs)
	})

	t.Run("both steps of two", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, sid := finishSitting(t)
		bob := w.person(ctx, t, olderAddress(finishBob))
		w.password(ctx, t, bob, false)
		first := finishProved(ctx, t, s, w, finishBob)
		second := w.begins(ctx, t, finishFor(identity.ProofOneCall, alice, sid, finishAsksFor(first, bob)))
		_, err := s.FinishProof(ctx, finishPassword(second))
		require.NoError(t, err)

		p, err := finishTakes(ctx, s, second)
		require.NoError(t, err)
		assert.Equal(t, bob, p.UserID)
		assert.Equal(t, []identity.Name{olderAddress(finishBob)}, p.Names)
		assert.True(t, p.TwoSteps)
		assert.NotZero(t, w.attempt(ctx, t, first).UsedAtMs)
		_, err = finishTakes(ctx, s, first)
		olderRefused(t, err, connect.CodeNotFound, refusal.ProofNotFound)
	})

	t.Run("a sign-in that found nobody, by the account signed in to instead", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		w.invited[finishNew] = true
		id := w.begins(ctx, t, finishByCode(finishNew))
		r, err := s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		require.NotNil(t, r.Unheld)

		_, err = finishTakes(ctx, s, id)
		olderRefused(t, err, connect.CodeNotFound, refusal.ProofNotFound)

		alice := w.person(ctx, t, olderAddress(finishAlice))
		ctx = finishAs(ctx, alice, w.sits(alice))
		p, err := finishTakes(ctx, s, id)
		require.NoError(t, err)
		assert.Equal(t, []identity.Name{olderAddress(finishNew)}, p.Names)
		assert.Equal(t, alice, w.attempt(ctx, t, id).UserID)

		_, err = s.FinishProof(ctx, Finish{ProofID: id, MakeAccount: true})
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofUsed)
		assert.Zero(t, w.sessions(), "it serves one of the two")
	})

	// Each is a proof that serves no call of the caller's, for one reason alone.
	for name, begun := range map[string]func(ctx context.Context, t *testing.T, s *Service, w *finishWorld) (context.Context, string){
		"another session's": func(ctx context.Context, t *testing.T, s *Service, w *finishWorld) (context.Context, string) {
			t.Helper()
			alice := identity.CallerOf(ctx).UserID
			return finishAs(ctx, alice, w.sits(alice)), finishProved(ctx, t, s, w, finishNew)
		},
		"one that ran out": func(ctx context.Context, t *testing.T, s *Service, w *finishWorld) (context.Context, string) {
			t.Helper()
			id := finishProved(ctx, t, s, w, finishNew)
			w.nowMs.Store(w.attempt(ctx, t, id).ExpiresAtMs)
			return ctx, id
		},
		"one that was not answered": func(ctx context.Context, t *testing.T, _ *Service, w *finishWorld) (context.Context, string) {
			t.Helper()
			caller := identity.CallerOf(ctx)
			return ctx, w.begins(ctx, t, finishFor(identity.ProofOneCall, caller.UserID, caller.SID, finishByCode(finishNew)))
		},
		"one the session has": func(ctx context.Context, t *testing.T, s *Service, w *finishWorld) (context.Context, string) {
			t.Helper()
			caller := identity.CallerOf(ctx)
			id := w.begins(ctx, t, finishFor(identity.ProofSession, caller.UserID, caller.SID, finishByCode(finishAlice)))
			finishAdded(ctx, t, s, finishCode(id))
			return ctx, id
		},
		"one that opened a session": func(ctx context.Context, t *testing.T, s *Service, w *finishWorld) (context.Context, string) {
			t.Helper()
			id := w.begins(ctx, t, finishByCode(finishAlice))
			finishSignedIn(ctx, t, s, w, finishCode(id))
			return ctx, id
		},
		"one of another project": func(ctx context.Context, t *testing.T, s *Service, w *finishWorld) (context.Context, string) {
			t.Helper()
			caller := identity.CallerOf(ctx)
			elsewhere := finishAs(finishIn(storetest.Project(t, w.db)), caller.UserID, caller.SID)
			return elsewhere, finishProved(ctx, t, s, w, finishNew)
		},
		"none": func(ctx context.Context, t *testing.T, _ *Service, _ *finishWorld) (context.Context, string) {
			t.Helper()
			return ctx, ""
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx, _, _ := finishSitting(t)
			ctx, id := begun(ctx, t, s, w)
			_, err := finishTakes(ctx, s, id)
			olderRefused(t, err, connect.CodeNotFound, refusal.ProofNotFound)
		})
	}
}

func TestMayTake(t *testing.T) {
	t.Parallel()
	caller := identity.Caller{UserID: "user-1", SID: "session-1"}
	proved := func(use, sid string, change ...func(*identity.ProofAttempt)) step {
		a := identity.ProofAttempt{Use: use, SID: sid, ProvedAtMs: olderNow - 1, ExpiresAtMs: olderNow + 1}
		for _, c := range change {
			c(&a)
		}
		return step{attempt: a}
	}
	open := func(a *identity.ProofAttempt) { a.ProvedAtMs = 0 }
	used := func(a *identity.ProofAttempt) { a.UsedAtMs = olderNow }
	over := func(a *identity.ProofAttempt) { a.ExpiresAtMs = olderNow }

	tests := []struct {
		name   string
		chain  []step
		serves bool
		caller identity.Caller
		may    bool
	}{
		{"for one call of this session, in its last millisecond", []step{proved(identity.ProofOneCall, "session-1")}, false, caller, true},
		{"for one call of another session", []step{proved(identity.ProofOneCall, "session-2")}, true, caller, false},
		{"for this session", []step{proved(identity.ProofSession, "session-1")}, false, caller, false},
		{"for this session, and refused as another's", []step{proved(identity.ProofSession, "session-1")}, true, caller, true},
		{"for another session, and refused as another's", []step{proved(identity.ProofSession, "session-2")}, true, caller, false},
		{"for a sign-in", []step{proved(identity.ProofSignIn, "")}, false, caller, false},
		{"for a sign-in that found nobody", []step{proved(identity.ProofSignIn, "")}, true, caller, true},
		{"for a use there is not", []step{proved("party", "session-1")}, true, caller, false},
		{"without a session", []step{proved(identity.ProofSignIn, "")}, true, identity.Caller{UserID: "user-1"}, false},
		{"not proved", []step{proved(identity.ProofOneCall, "session-1", open)}, false, caller, false},
		{"used", []step{proved(identity.ProofOneCall, "session-1", used)}, false, caller, false},
		{"over", []step{proved(identity.ProofOneCall, "session-1", over)}, false, caller, false},
		{"after a step that was used", []step{
			proved(identity.ProofOneCall, "session-1", used), proved(identity.ProofOneCall, "session-1"),
		}, false, caller, false},
		{"after a step that was not proved", []step{
			proved(identity.ProofOneCall, "session-1", open), proved(identity.ProofOneCall, "session-1"),
		}, false, caller, false},
		{"after a step that held when this one was proved", []step{
			proved(identity.ProofOneCall, "session-1", over), proved(identity.ProofOneCall, "session-1"),
		}, false, caller, true},
		{"none", nil, true, caller, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.may, mayTake(tt.chain, tt.serves, tt.caller, olderNow))
		})
	}
}

func TestTaken(t *testing.T) {
	t.Parallel()

	t.Run("by the session that took it, for as long as it is kept", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, _ := finishSitting(t)
		id := finishProved(ctx, t, s, w, finishNew)
		before, err := s.Taken(ctx, id)
		require.NoError(t, err)
		assert.Nil(t, before, "nothing took it yet")

		first, err := finishTakes(ctx, s, id)
		require.NoError(t, err)
		w.nowMs.Add(olderDay)
		again, err := s.Taken(ctx, id)
		require.NoError(t, err)
		require.NotNil(t, again)
		assert.Equal(t, first.Names, again.Names)
		assert.Equal(t, first.UserID, again.UserID)

		other, err := s.Taken(finishAs(ctx, alice, w.sits(alice)), id)
		require.NoError(t, err)
		assert.Nil(t, other, "not by another session of the account")

		w.nowMs.Add(1)
		late, err := s.Taken(ctx, id)
		require.NoError(t, err)
		assert.Nil(t, late)
	})

	t.Run("a sign-in that found nobody", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, _, _ := finishSitting(t)
		w.invited[finishNew] = true
		id := w.begins(ctx, t, finishByCode(finishNew))
		_, err := s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		_, err = finishTakes(ctx, s, id)
		require.NoError(t, err)
		again, err := s.Taken(ctx, id)
		require.NoError(t, err)
		require.NotNil(t, again)
		assert.Equal(t, []identity.Name{olderAddress(finishNew)}, again.Names)
	})

	t.Run("one the session has is no call's", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, sid := finishSitting(t)
		id := w.begins(ctx, t, finishFor(identity.ProofSession, alice, sid, finishByCode(finishAlice)))
		finishAdded(ctx, t, s, finishCode(id))
		again, err := s.Taken(ctx, id)
		require.NoError(t, err)
		assert.Nil(t, again)
	})

	t.Run("one that was deleted, or has a step that was", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, _, _ := finishSitting(t)
		none, err := s.Taken(ctx, "proof-none")
		require.NoError(t, err)
		assert.Nil(t, none)

		a := finishFor(identity.ProofOneCall, identity.CallerOf(ctx).UserID, identity.CallerOf(ctx).SID, finishByCode(finishNew))
		a.AfterAttemptID = "proof-none"
		none, err = s.Taken(ctx, w.begins(ctx, t, a))
		require.NoError(t, err)
		assert.Nil(t, none)
	})
}

func TestProves(t *testing.T) {
	t.Parallel()
	s, w, ctx, alice, _ := finishSitting(t)
	id := finishProved(ctx, t, s, w, finishNew)

	other, err := s.Proves(finishAs(ctx, alice, w.sits(alice)), id)
	require.NoError(t, err)
	assert.Empty(t, other)

	names, err := s.Proves(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, []identity.Name{olderAddress(finishNew)}, names)
	assert.Zero(t, w.attempt(ctx, t, id).UsedAtMs, "saying it uses nothing up")

	_, err = finishTakes(ctx, s, id)
	require.NoError(t, err)
	names, err = s.Proves(ctx, id)
	require.NoError(t, err)
	assert.Empty(t, names)
}

func TestRows(t *testing.T) {
	t.Parallel()
	s, w, ctx, alice, _ := finishSitting(t)
	id := finishProved(ctx, t, s, w, finishAlice)
	provedMs := w.nowMs.Load()

	other, err := s.Rows(finishAs(ctx, alice, w.sits(alice)), id, alice)
	require.NoError(t, err)
	assert.Empty(t, other)

	before, err := s.Rows(ctx, id, alice)
	require.NoError(t, err)
	require.Len(t, before, 1)
	assert.Equal(t, id, before[0].AttemptID)
	assert.Equal(t, identity.WayEmailCode, before[0].Way)
	assert.NotEmpty(t, before[0].IdentifierID)
	assert.Equal(t, provedMs, before[0].ProvedAtMs)

	w.nowMs.Add(1000)
	_, err = finishTakes(ctx, s, id)
	require.NoError(t, err)
	after, err := s.Rows(ctx, id, alice)
	require.NoError(t, err)
	assert.Equal(t, before, after, "a call that took it reads the same")

	bob := w.person(ctx, t)
	theirs, err := s.Rows(ctx, id, bob)
	require.NoError(t, err)
	assert.Empty(t, theirs, "an account that does not have the name gets nothing by it")
}

// finishVerifier keeps what it was asked to verify.
type finishVerifier struct {
	Verifier
	asked *[]string
}

func (f finishVerifier) Verify(_ context.Context, userID, sid, returnTo string) error {
	*f.asked = append(*f.asked, userID, sid, returnTo)
	return errOlderDown
}

func TestVerifyIsHandedOn(t *testing.T) {
	t.Parallel()
	s, _, ctx := finishService(t)
	var asked []string
	s.Verifier = finishVerifier{asked: &asked}
	require.ErrorIs(t, s.Verify(ctx, "user-1", "session-1", "https://app.example.com/done"), errOlderDown)
	assert.Equal(t, []string{"user-1", "session-1", "https://app.example.com/done"}, asked)
}

func TestVoid(t *testing.T) {
	t.Parallel()
	address := olderAddress(finishNew)

	t.Run("one on its way and one that was proved", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, _, _ := finishSitting(t)
		open, proved := w.begins(ctx, t, finishByCode(finishNew)), finishProved(ctx, t, s, w, finishNew)
		beside := w.begins(ctx, t, finishByCode(finishAlice))
		n, err := s.Void(ctx, address)
		require.NoError(t, err)
		assert.Equal(t, 2, n)

		_, err = s.FinishProof(ctx, finishCode(open))
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofExpired)
		_, err = finishTakes(ctx, s, proved)
		olderRefused(t, err, connect.CodeNotFound, refusal.ProofNotFound)
		finishSignedIn(ctx, t, s, w, finishCode(beside))
	})

	t.Run("one that was used stays as it is", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		id := w.begins(ctx, t, finishByCode(finishNew))
		in, _ := finishSignedIn(ctx, t, s, w, finishCode(id))
		n, err := s.Void(ctx, address)
		require.NoError(t, err)
		assert.Zero(t, n)
		again, err := s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		assert.Equal(t, in.SID, again.SignedIn.SID)
	})

	t.Run("one that is kept under the key from before", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		w.forms = func(n identity.Name) []identity.Name {
			return []identity.Name{{Kind: n.Kind, Value: "new form", KeyVersion: 2}, {Kind: n.Kind, Value: "old form", KeyVersion: 1}}
		}
		id := w.begins(ctx, t, finishByCode("old form"))
		n, err := s.Void(ctx, address)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		assert.Equal(t, w.nowMs.Load(), w.attempt(ctx, t, id).ExpiresAtMs)
	})

	t.Run("of no name, and of another project's", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		id := w.begins(ctx, t, finishByCode(finishNew))
		n, err := s.Void(ctx)
		require.NoError(t, err)
		assert.Zero(t, n)
		n, err = s.Void(finishIn(storetest.Project(t, w.db)), address)
		require.NoError(t, err)
		assert.Zero(t, n)
		assert.Greater(t, w.attempt(ctx, t, id).ExpiresAtMs, w.nowMs.Load())
	})

	t.Run("while its code is answered", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		id := w.begins(ctx, t, finishByCode(finishNew))
		var ended int
		var answered error
		errs := olderTwice(func(i int) error {
			var err error
			if i == 0 {
				ended, err = s.Void(ctx, address)
				return err
			}
			_, answered = s.FinishProof(ctx, finishCode(id))
			return nil
		})
		require.NoError(t, errs[0])
		require.NoError(t, errs[1])
		if answered == nil {
			assert.Zero(t, ended, "it was finished first")
			assert.Equal(t, 1, w.sessions())
			return
		}
		olderRefused(t, answered, connect.CodeUnauthenticated, refusal.ProofExpired)
		assert.Equal(t, 1, ended)
		assert.Zero(t, w.sessions())
		assert.Zero(t, w.people(ctx, t))
	})
}

func TestSweepOld(t *testing.T) {
	t.Parallel()
	// ended writes a proof that ran out at a time and was never used.
	ended := func(ctx context.Context, t *testing.T, w *finishWorld, atMs int64) string {
		t.Helper()
		a := finishByCode(finishNew)
		a.ID, a.ProjectID, a.Use = identity.NewID(), identity.ProjectOf(ctx).ID, identity.ProofSignIn
		a.Challenge = json.RawMessage(`{}`)
		a.CreatedAtMs, a.ExpiresAtMs = atMs-600_000, atMs
		require.NoError(t, w.rows.Insert(ctx, a))
		return a.ID
	}
	gone := func(ctx context.Context, t *testing.T, w *finishWorld, id string) bool {
		t.Helper()
		a, err := w.rows.Get(ctx, identity.ProjectOf(ctx).ID, id)
		require.NoError(t, err)
		return a == nil
	}

	t.Run("what no repeat can ask for any more", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		n, err := s.SweepOld(ctx)
		require.NoError(t, err)
		assert.Zero(t, n)

		old, last := ended(ctx, t, w, olderNow-olderDay-1), ended(ctx, t, w, olderNow-olderDay)
		used := ended(ctx, t, w, olderNow-olderDay-1)
		w.exec(ctx, t, `UPDATE proof_attempts SET proved_at_ms = $2, used_at_ms = $2 WHERE id = $1`, used, olderNow-olderDay)
		elsewhere := finishIn(storetest.Project(t, w.db))
		theirs := ended(elsewhere, t, w, olderNow-olderDay-1)

		n, err = s.SweepOld(ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		assert.True(t, gone(ctx, t, w, old))
		assert.False(t, gone(ctx, t, w, last))
		assert.False(t, gone(ctx, t, w, used), "a call may still ask for one it used")
		assert.False(t, gone(elsewhere, t, w, theirs), "it runs for one project")
	})

	t.Run("more than one statement deletes", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
			for range sweepBatch + 1 {
				ended(ctx, t, w, olderNow-2*olderDay)
			}
			return nil
		}))
		n, err := s.SweepOld(ctx)
		require.NoError(t, err)
		assert.Equal(t, sweepBatch+1, n)
	})

	t.Run("a project that keeps them longer", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		ctx = finishIn(ctx, func(p *identity.ProjectWays) { p.Times.ProofKeptSeconds = 2 * 86400 })
		id := ended(ctx, t, w, olderNow-olderDay-1)
		n, err := s.SweepOld(ctx)
		require.NoError(t, err)
		assert.Zero(t, n)
		assert.False(t, gone(ctx, t, w, id))
	})

	t.Run("a project that counts wrong answers for longer", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		w.limits.WindowMs = 2 * olderDay
		id := ended(ctx, t, w, olderNow-olderDay-1)
		n, err := s.SweepOld(ctx)
		require.NoError(t, err)
		assert.Zero(t, n)
		assert.False(t, gone(ctx, t, w, id))
	})

	t.Run("not where the limits cannot be read", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		id := ended(ctx, t, w, olderNow-9*olderDay)
		s.Limits = func(context.Context) (Limits, error) { return Limits{}, errOlderDown }
		_, err := s.SweepOld(ctx)
		require.ErrorIs(t, err, errOlderDown)
		assert.False(t, gone(ctx, t, w, id))
	})
}
