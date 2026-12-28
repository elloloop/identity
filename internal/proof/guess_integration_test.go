package proof

import (
	"context"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

// guessSpend gives wrong answers to one proof after another of Alice's address, until her address takes no more. It
// returns a proof she began beside them, and has not answered.
func guessSpend(ctx context.Context, t *testing.T, s *Service) identity.ProofAttempt {
	t.Helper()
	limits := guessLimits()
	open := guessAdd(ctx, t, s)
	for given := int64(0); given < limits.NameTries; {
		a := guessAdd(ctx, t, s)
		for range limits.CodeTries {
			if given == limits.NameTries {
				break
			}
			require.NoError(t, s.mayAsk(ctx, identity.WayEmailCode, guessAlice, limits))
			require.NoError(t, s.mayAnswer(ctx, startRow(ctx, t, s, a.ID), limits))
			startRefused(t, s.wrong(ctx, a, nil, guessedWrong(), limits), connect.CodeUnauthenticated, refusal.ProofAnswerWrong)
			given++
		}
	}
	return open
}

func TestGuessesRunOutOverManyProofs(t *testing.T) {
	t.Parallel()

	t.Run("one address runs out, and nothing else does", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := guessService(t)
		limits := guessLimits()
		elsewhere := storetest.Project(t, s.DB)
		open := guessSpend(ctx, t, s)

		startRefused(t, s.mayAsk(ctx, identity.WayEmailCode, guessAlice, limits), connect.CodeResourceExhausted, refusal.ProofTooManyGuesses)
		// The right code comes no further than a wrong one: it is refused before it is looked at.
		startRefused(t, s.mayAnswer(ctx, startRow(ctx, t, s, open.ID), limits), connect.CodeUnauthenticated, refusal.ProofTooManyGuesses)

		for name, tt := range map[string]struct {
			ctx context.Context
			way string
			of  identity.Name
		}{
			"another address":                   {ctx, identity.WayEmailCode, guessBob},
			"another way":                       {ctx, identity.WayPassword, guessAlice},
			"the same address, another project": {elsewhere, identity.WayEmailCode, guessAlice},
		} {
			require.NoError(t, s.mayAsk(tt.ctx, tt.way, tt.of, limits), name)
			a := guessAdd(tt.ctx, t, s, guessOf(tt.way, tt.of))
			assert.NoError(t, s.mayAnswer(tt.ctx, startRow(tt.ctx, t, s, a.ID), limits), name)
		}

		w.nowMs.Store(guessBegan + limits.WindowMs)
		require.NoError(t, s.mayAsk(ctx, identity.WayEmailCode, guessAlice, limits))
		now := w.nowMs.Load()
		again := guessAdd(ctx, t, s, guessBegun(now), func(a *identity.ProofAttempt) { a.ExpiresAtMs = now + 60_000 })
		assert.NoError(t, s.mayAnswer(ctx, startRow(ctx, t, s, again.ID), limits))
	})

	t.Run("twenty at once count twenty", func(t *testing.T) {
		t.Parallel()
		s, _, ctx := guessService(t)
		// Four proofs of one address, and five answers to each. The limits are such that only the twentieth is the last.
		const proofs, answers = 4, 5
		limits := guessLimits()
		limits.CodeTries, limits.NameTries = answers+1, proofs*answers

		var begun [proofs]identity.ProofAttempt
		for i := range begun {
			begun[i] = guessAdd(ctx, t, s)
		}
		var got [proofs * answers]error
		ready := make(chan struct{})
		var wg sync.WaitGroup
		for i := range got {
			wg.Go(func() {
				<-ready
				got[i] = s.wrong(ctx, begun[i%proofs], nil, guessedWrong(), limits)
			})
		}
		close(ready)
		wg.Wait()

		for _, err := range got {
			startRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong)
		}
		for _, a := range begun {
			assert.Equal(t, int32(answers), startRow(ctx, t, s, a.ID).WrongAnswers)
		}
		startRefused(t, s.mayAsk(ctx, identity.WayEmailCode, guessAlice, limits), connect.CodeResourceExhausted, refusal.ProofTooManyGuesses)
		limits.NameTries++
		assert.NoError(t, s.mayAsk(ctx, identity.WayEmailCode, guessAlice, limits), "no answer was counted twice")
	})
}
