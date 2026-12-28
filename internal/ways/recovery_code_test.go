package ways

import (
	"context"
	"errors"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/totp"
)

const recoveryOfAlice = "ABCDE23456"

// recoveryPepper is a function, so that no test can change it for another.
func recoveryPepper() []byte { return []byte("the pepper of the tests, 32 bytes or more") }

// recoveryBook has the unused recovery codes of accounts by their digest, and takes each once.
type recoveryBook struct {
	authenticatorBook
	mu     sync.Mutex
	unused map[string]string
	broken error
}

func (b *recoveryBook) SpendRecoveryCode(_ context.Context, userID, hash string) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.broken != nil {
		return false, b.broken
	}
	if b.unused[hash] != userID {
		return false, nil
	}
	delete(b.unused, hash)
	return true, nil
}

func recoveryDigest(t *testing.T, code string) string {
	t.Helper()
	digest := totp.HashRecoveryCode(code, recoveryPepper())
	require.NotEmpty(t, digest)
	return digest
}

func TestRecoveryCodeAsk(t *testing.T) {
	t.Parallel()
	// Alice has a code left and Bob has none. Neither shows here.
	s := authenticatorService(&recoveryBook{
		authenticatorBook: authenticatorBook{records: map[string]*identity.TotpCredRecord{
			"alice": authenticatorRecord(t, "alice", authenticatorOfAlice),
			"bob":   authenticatorRecord(t, "bob", authenticatorOfBob),
		}},
		unused: map[string]string{recoveryDigest(t, recoveryOfAlice): "alice"},
	})
	attempt := identity.ProofAttempt{ID: "proof-2", Way: identity.WayRecoveryCode}

	for name, userID := range map[string]string{"with an authenticator": "alice", "all of its codes used": "bob"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			asked, err := recoveryCode{s}.Ask(t.Context(), attempt, identity.Start{UserID: userID})
			require.NoError(t, err)
			step, err := kept[secondStep](asked.Attempt)
			require.NoError(t, err)
			assert.Equal(t, secondStep{UserID: userID}, step)
			asked.Attempt.Challenge = nil
			assert.Equal(t, identity.Asked{Attempt: attempt}, asked)
		})
	}
	t.Run("without", func(t *testing.T) {
		t.Parallel()
		_, err := recoveryCode{s}.Ask(t.Context(), attempt, identity.Start{UserID: "carol"})
		authenticatorRefusal(t, err, connect.CodeFailedPrecondition, refusal.WayNotSetUp)
	})
	t.Run("no earlier step", func(t *testing.T) {
		t.Parallel()
		_, err := recoveryCode{s}.Ask(t.Context(), attempt, identity.Start{})
		authenticatorRefusal(t, err, connect.CodeFailedPrecondition, refusal.SecondStepAlone)
	})
}

func TestRecoveryCodeCheck(t *testing.T) {
	t.Parallel()
	attempt := authenticatorAttempt(t, identity.WayRecoveryCode, "alice")
	for name, typed := range map[string]string{
		"as it was given":          "ABCDE23456",
		"in small letters":         "abcde23456",
		"in capitals with hyphens": "ABCDE-23456",
		"with spaces around it":    " abcde 23456 ",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := authenticatorService(&recoveryBook{unused: map[string]string{recoveryDigest(t, recoveryOfAlice): "alice"}})
			proven, err := recoveryCode{s}.Check(t.Context(), attempt, identity.Answer{Code: typed})
			require.NoError(t, err)
			assert.Equal(t, identity.WayRecoveryCode, proven.Way)
			assert.Equal(t, "alice", proven.UserID)
			assert.Zero(t, proven.CodeStep)
			assert.False(t, proven.TwoSteps, "it is one step, and the one before it is the other")
			require.NoError(t, proven.Spend(t.Context()))
		})
	}
	for name, typed := range map[string]string{"empty": "", "only hyphens": "---"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := recoveryCode{authenticatorService(&recoveryBook{})}.Check(t.Context(), attempt, identity.Answer{Code: typed})
			authenticatorRefusal(t, err, connect.CodeUnauthenticated, refusal.CodeWrong)
		})
	}
	t.Run("an attempt of no account", func(t *testing.T) {
		t.Parallel()
		_, err := recoveryCode{authenticatorService(&recoveryBook{})}.
			Check(t.Context(), identity.ProofAttempt{ID: "proof-2"}, identity.Answer{Code: recoveryOfAlice})
		authenticatorFault(t, err)
	})
}

func TestRecoveryCodeSpend(t *testing.T) {
	t.Parallel()
	check := func(t *testing.T, book *recoveryBook, userID, typed string) func(context.Context) error {
		t.Helper()
		proven, err := recoveryCode{authenticatorService(book)}.
			Check(t.Context(), authenticatorAttempt(t, identity.WayRecoveryCode, userID), identity.Answer{Code: typed})
		require.NoError(t, err)
		return proven.Spend
	}
	ofAlice := func(t *testing.T) *recoveryBook {
		t.Helper()
		return &recoveryBook{unused: map[string]string{recoveryDigest(t, recoveryOfAlice): "alice"}}
	}

	t.Run("right, and a second time is refused", func(t *testing.T) {
		t.Parallel()
		book := ofAlice(t)
		require.NoError(t, check(t, book, "alice", recoveryOfAlice)(t.Context()))
		again := check(t, book, "alice", recoveryOfAlice)(t.Context())
		authenticatorRefusal(t, again, connect.CodeUnauthenticated, refusal.CodeWrong)
	})
	t.Run("another account's, a wrong one and a used one say the same", func(t *testing.T) {
		t.Parallel()
		book := ofAlice(t)
		others := refusedWith(t, check(t, book, "bob", recoveryOfAlice)(t.Context()), connect.CodeUnauthenticated, refusal.CodeWrong)
		wrong := refusedWith(t, check(t, book, "alice", "ZZZZZ77777")(t.Context()), connect.CodeUnauthenticated, refusal.CodeWrong)
		assert.Equal(t, wrong, others)
		require.NoError(t, check(t, book, "alice", recoveryOfAlice)(t.Context()), "neither of them used it up")
	})
	t.Run("two at once, one of which finishes", func(t *testing.T) {
		t.Parallel()
		book := ofAlice(t)
		spends := []func(context.Context) error{
			check(t, book, "alice", recoveryOfAlice), check(t, book, "alice", recoveryOfAlice),
		}
		errs := make([]error, len(spends))
		start := make(chan struct{})
		var done sync.WaitGroup
		for i, spend := range spends {
			done.Go(func() {
				<-start
				errs[i] = spend(t.Context())
			})
		}
		close(start)
		done.Wait()
		if errs[0] == nil {
			errs[0], errs[1] = errs[1], errs[0]
		}
		authenticatorRefusal(t, errs[0], connect.CodeUnauthenticated, refusal.CodeWrong)
		require.NoError(t, errs[1])
	})
	t.Run("the write fails", func(t *testing.T) {
		t.Parallel()
		book := ofAlice(t)
		book.broken = errors.New("the database is gone")
		err := check(t, book, "alice", recoveryOfAlice)(t.Context())
		authenticatorFault(t, err)
		assert.ErrorIs(t, err, book.broken)
	})
}
