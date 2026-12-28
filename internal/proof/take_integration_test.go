package proof

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// finishTaken checks that a call which takes a proof is told there is none for its session.
func finishTaken(ctx context.Context, t *testing.T, s *Service, id string) {
	t.Helper()
	_, err := finishTakes(ctx, s, id)
	olderRefused(t, err, connect.CodeNotFound, refusal.ProofNotFound)
}

func TestAProofServesOneCall(t *testing.T) {
	t.Parallel()

	// signedIn is alice, signed in with a code, and the session she got.
	signedIn := func(t *testing.T) (s *Service, w *finishWorld, ctx context.Context, alice, sid string) {
		t.Helper()
		s, w, _, ctx = finishWhole(t)
		alice = w.person(ctx, t, olderAddress(finishAlice))
		in := finishOpens(ctx, t, s, finishCode(w.begins(ctx, t, finishByCode(finishAlice))))
		require.Equal(t, alice, in.UserID)
		return s, w, finishAs(ctx, alice, in.SID), alice, in.SID
	}

	t.Run("once, and says the same names again", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, _, _ := signedIn(t)
		id := finishProved(ctx, t, s, w, finishNew)
		none, err := s.Taken(ctx, id)
		require.NoError(t, err)
		assert.Nil(t, none, "nobody took it yet")

		p, err := finishTakes(ctx, s, id)
		require.NoError(t, err)
		assert.Equal(t, []identity.Name{olderAddress(finishNew)}, p.Names)
		finishTaken(ctx, t, s, id)
		again, err := s.Taken(ctx, id)
		require.NoError(t, err)
		require.NotNil(t, again)
		assert.Equal(t, p, *again)
	})

	t.Run("by one of two calls at once", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, _, _ := signedIn(t)
		id := finishProved(ctx, t, s, w, finishNew)
		errs := olderTwice(func(int) error {
			_, err := finishTakes(ctx, s, id)
			return err
		})
		require.NoError(t, errs[0])
		olderRefused(t, errs[1], connect.CodeNotFound, refusal.ProofNotFound)
	})

	t.Run("not another session's, a late one, or one made for a session", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, alice, sid := signedIn(t)
		id := finishProved(ctx, t, s, w, finishNew)
		other := finishOpens(ctx, t, s, finishCode(w.begins(ctx, t, finishByCode(finishAlice))))
		require.NotEqual(t, sid, other.SID)
		finishTaken(finishAs(ctx, alice, other.SID), t, s, id)

		forSession := w.begins(ctx, t, finishFor(identity.ProofSession, alice, sid, finishByCode(finishAlice)))
		r, err := s.FinishProof(ctx, finishCode(forSession))
		require.NoError(t, err)
		require.NotNil(t, r.Proved)
		finishTaken(ctx, t, s, forSession)

		w.nowMs.Add(900_000)
		finishTaken(ctx, t, s, id)
	})

	t.Run("a sign-in that found nobody, for the account signed in to since", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, _, sid := signedIn(t)
		w.invited[finishNew] = true
		stranger := finishAs(ctx, "", "")
		id := w.begins(stranger, t, finishByCode(finishNew))
		r, err := s.FinishProof(stranger, finishCode(id))
		require.NoError(t, err)
		require.NotNil(t, r.Unheld)

		finishTaken(stranger, t, s, id)
		p, err := finishTakes(ctx, s, id)
		require.NoError(t, err)
		assert.Equal(t, []identity.Name{olderAddress(finishNew)}, p.Names)
		assert.Equal(t, sid, w.attempt(ctx, t, id).SID)
		_, err = s.FinishProof(stranger, Finish{ProofID: id, MakeAccount: true})
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofUsed)
		assert.Equal(t, 1, w.people(ctx, t))
	})

	t.Run("none once the address was taken back", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, _, _ := signedIn(t)
		proved := finishProved(ctx, t, s, w, finishNew)
		open := w.begins(ctx, t, finishByCode(finishNew))
		kept := finishProved(ctx, t, s, w, finishBob)
		ended, err := s.Void(ctx, olderAddress(finishNew))
		require.NoError(t, err)
		assert.Equal(t, 2, ended)

		finishTaken(ctx, t, s, proved)
		_, err = s.FinishProof(ctx, finishCode(open))
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofExpired)
		assert.Equal(t, 1, w.people(ctx, t), "the right code made no account")
		_, err = finishTakes(ctx, s, kept)
		assert.NoError(t, err, "a proof of another address stays")
	})
}
