package service

import (
	"context"
	"sync"
	"time"

	"github.com/elloloop/identity/pkg/audit"
)

// Why a verification was refused, as the audit event records it.
const codeGuessBudgetExhausted = "code_guess_budget_exhausted"

// guessBudget caps the wrong guesses at emailed and texted codes that one
// address takes in a window in one project, whichever codes they were at.
//
// A code's own attempt cap bounds the guesses at that code, but a caller can
// have a new code sent as soon as the resend cooldown passes, and each fresh
// code takes a fresh set of guesses. Over a code lifetime of an hour that is
// thousands of guesses at one address. The budget is not reset by a new code:
// the first wrong guess opens a fixed window, every wrong guess in it counts,
// and once the limit is reached the address is refused until the window ends.
//
// The tracker is in-memory and per replica, like the cooldowns. At N replicas
// the address takes up to N times the limit, still far below what the per-code
// caps alone allow. Its keys are per project (codeGuessEmailKey), because
// codes are: a count shared across projects would protect nothing a project's
// own count does not, and would let whoever owns one project use up an
// address's budget in all the others.
type guessBudget struct {
	mu     sync.Mutex
	window time.Duration
	// spent is, for each project, the wrong guesses taken at each address. Each
	// project has a store of its own (projectStores), so a project that fills
	// its store pushes out none of another's spent budgets.
	spent *projectStores[guessCount]
}

// guessCount is the wrong guesses an address has taken in its open window.
type guessCount struct {
	wrong int64
	// refusalAudited is set once the window's first refusal is announced, so a
	// caller who keeps guessing cannot write a row per attempt.
	refusalAudited bool
}

// newGuessBudget returns a budget holding at most keysPerProject addresses for
// each project, and at most projects projects; zero selects the default.
func newGuessBudget(keysPerProject, projects int, window time.Duration) *guessBudget {
	return &guessBudget{window: window, spent: newProjectStores[guessCount](keysPerProject, projects)}
}

// reserve takes one guess for key, which is the address, or reports false when
// limit are already spent in the open window. announce is true for the first
// refusal of a window, the one to audit. A guess that turns out not to count
// (a right one, or one with no code to guess at) is handed back with refund.
func (b *guessBudget) reserve(projectID, key string, limit, nowMs int64) (admitted, announce bool) {
	if b == nil || key == "" || limit <= 0 {
		return true, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	spent := b.spent.forProject(projectID)
	count, expiresAtMs, ok := spent.peek(key)
	if !ok || nowMs >= expiresAtMs {
		count, expiresAtMs = guessCount{}, nowMs+b.window.Milliseconds()
	}
	if count.wrong >= limit {
		announce = !count.refusalAudited
		count.refusalAudited = true
		spent.put(key, count, expiresAtMs, nowMs)
		return false, announce
	}
	count.wrong++
	spent.put(key, count, expiresAtMs, nowMs)
	return true, false
}

// refund gives back a guess reserve took.
func (b *guessBudget) refund(projectID, key string, nowMs int64) {
	if b == nil || key == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	spent := b.spent.existing(projectID)
	if spent == nil {
		return
	}
	count, expiresAtMs, ok := spent.peek(key)
	if !ok || nowMs >= expiresAtMs || count.wrong == 0 {
		return
	}
	count.wrong--
	if count.wrong == 0 {
		// Nothing is spent: forget the address rather than leave an empty
		// entry to take a slot a spent budget could be pushed out of.
		spent.delete(key)
		return
	}
	spent.put(key, count, expiresAtMs, nowMs)
}

// codeGuessEmailKey and codeGuessPhoneKey name the address a guess is at in the
// request's project. A project's codes are its own, so its budget is too: wrong
// guesses in one project spend nothing of another's, and a project's owner has
// no way to use up the budget of an address in a project that is not theirs.
// Every kind of code sent to the address in the project shares the one budget.
func (s *AuthService) codeGuessEmailKey(ctx context.Context, addr string) string {
	if canonical, ok := canonicalMailbox(addr); ok {
		addr = string(canonical)
	} else {
		addr = FoldEmail(addr)
	}
	return s.throttleKey(ctx, "email\x00"+addr)
}

func (s *AuthService) codeGuessPhoneKey(ctx context.Context, phone string) string {
	return s.throttleKey(ctx, "phone\x00"+phone)
}

// reserveCodeGuess takes one guess from the address's budget in the request's
// project, which sets the limit. It reports false when the budget is spent: the
// caller refuses the verification as it refuses any wrong code, before the
// guess is counted against any code, and the first refusal of a window is
// audited. method names the kind of code; opts add what the caller knows.
func (s *AuthService) reserveCodeGuess(ctx context.Context, key, method string, opts ...audit.Option) bool {
	admitted, announce := s.guessBudget.reserve(s.projectID(ctx), key, s.authPolicy(ctx).CodeGuessBudget(), s.nowMs())
	if admitted {
		return true
	}
	if announce {
		s.audit.Log(ctx, audit.EventLoginFailure, append([]audit.Option{
			audit.WithSuccess(false),
			audit.WithDetails(map[string]any{"method": method, "reason": codeGuessBudgetExhausted}),
		}, opts...)...)
	}
	return false
}

// refundCodeGuess hands back the guess reserveCodeGuess took, for a request
// that was not a guess at a code.
func (s *AuthService) refundCodeGuess(ctx context.Context, key string) {
	s.guessBudget.refund(s.projectID(ctx), key, s.nowMs())
}
