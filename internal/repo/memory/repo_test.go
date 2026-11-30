package memory_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/elloloop/identity/internal/repo/conformance"
	"github.com/elloloop/identity/internal/repo/memory"
	"github.com/elloloop/identity/internal/service"
)

// TestConformance runs the driver-agnostic conformance suite against
// the in-memory Repository implementation. CI's `Conformance / memory`
// matrix entry invokes this test.
func TestConformance(t *testing.T) {
	t.Parallel()
	conformance.RunConformance(t, memoryDriver())
	conformance.RunNonHumanIdentityDelegationConformance(t, memoryDriver())
	conformance.RunOIDCProviderConformance(t, memoryDriver())
	conformance.RunNonHumanIdentityConformance(t, memoryDriver())
}

// fakeClock is the clock of one memory store and of every project bound from
// it. Time passes only when a test says so.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) elapse(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// memoryDriver is the conformance driver for the memory store. Every store it
// makes has a fake clock, found again from the store or any project bound
// from it by the driver's Now and Elapse hooks.
func memoryDriver() conformance.Driver {
	var (
		mu     sync.Mutex
		clocks = map[service.Repository]*fakeClock{}
	)
	clockOf := func(t *testing.T, repo service.Repository) *fakeClock {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		clock := clocks[repo]
		if clock == nil {
			t.Fatalf("%T has no fake clock: it was not made by the driver", repo)
		}
		return clock
	}
	return conformance.Driver{
		Name: "memory",
		NewRepo: func(t *testing.T) service.Repository {
			t.Helper()
			clock := &fakeClock{now: time.Now()}
			repo := memory.New(memory.WithClock(clock.Now))
			mu.Lock()
			clocks[repo] = clock
			mu.Unlock()
			return repo
		},
		SeedInvitation: func(t *testing.T, repo service.Repository, inv service.InvitationRecord) string {
			t.Helper()
			return repo.(*memory.Repo).SeedInvitation(inv)
		},
		// Memory has no control plane, so binding a project is just the
		// WithProject scope switch — each project gets its own isolated store.
		BindProject: func(t *testing.T, base service.Repository, projectID string) service.Repository {
			t.Helper()
			bound := base.(interface {
				WithProject(string) service.Repository
			}).WithProject(projectID)
			clock := clockOf(t, base)
			mu.Lock()
			clocks[bound] = clock
			mu.Unlock()
			return bound
		},
		Now: func(t *testing.T, repo service.Repository) int64 {
			t.Helper()
			return clockOf(t, repo).Now().UnixMilli()
		},
		Elapse: func(t *testing.T, repo service.Repository, d time.Duration) {
			t.Helper()
			clockOf(t, repo).elapse(d)
		},
	}
}

func TestRefreshTokenDeleteAndCount(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	repo := memory.New()
	id1, err := repo.CreateRefreshToken(ctx, &service.RefreshTokenRecord{UserID: "u-1", TokenHash: "hash-1"})
	if err != nil {
		t.Fatalf("CreateRefreshToken 1: %v", err)
	}
	id2, err := repo.CreateRefreshToken(ctx, &service.RefreshTokenRecord{UserID: "u-1", TokenHash: "hash-2"})
	if err != nil {
		t.Fatalf("CreateRefreshToken 2: %v", err)
	}
	if _, err := repo.CreateRefreshToken(ctx, &service.RefreshTokenRecord{UserID: "u-2", TokenHash: "hash-3"}); err != nil {
		t.Fatalf("CreateRefreshToken 3: %v", err)
	}

	if got := repo.CountRefreshTokensForUser("u-1"); got != 2 {
		t.Fatalf("count before delete = %d", got)
	}
	if err := repo.DeleteRefreshToken(ctx, id1); err != nil {
		t.Fatalf("DeleteRefreshToken: %v", err)
	}
	if got := repo.CountRefreshTokensForUser("u-1"); got != 1 {
		t.Fatalf("count after single delete = %d", got)
	}
	if got, err := repo.FindRefreshTokenByHash(ctx, "hash-2"); err != nil || got == nil || got.NodeID != id2 {
		t.Fatalf("remaining token = %+v err=%v", got, err)
	}
	if err := repo.DeleteRefreshTokensForUser(ctx, "u-1"); err != nil {
		t.Fatalf("DeleteRefreshTokensForUser: %v", err)
	}
	if got := repo.CountRefreshTokensForUser("u-1"); got != 0 {
		t.Fatalf("count after user delete = %d", got)
	}
	if got := repo.CountRefreshTokensForUser("u-2"); got != 1 {
		t.Fatalf("other user count = %d", got)
	}
}

// TestSweepers_RespectLimit asserts that the memory driver's
// DeleteExpired* methods stop after limit rows. The conformance suite
// covers happy-path correctness; this test focuses on the limit cap
// (which is the property a buggy sweep is most likely to break).
//
// tenant-shard-db v1.14.0's OpDeleteWhere (#540) does not return a
// deleted-row count, so the Repository contract returns only error
// and the test infers the cap from the count of rows that remain
// after each sweep.
func TestSweepers_RespectLimit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	cases := []struct {
		name      string
		seed      func(repo *memory.Repo, hash string)
		sweep     func(repo *memory.Repo, ctx context.Context, beforeMs int64, limit int) error
		remaining func(repo *memory.Repo) int
	}{
		{
			name: "PasswordResetTokens",
			seed: func(repo *memory.Repo, hash string) {
				_ = repo.CreatePasswordResetToken(ctx, &service.PasswordResetToken{
					TokenHash: hash, UserID: "u", ExpiresAt: 100, CreatedAt: 50,
				})
			},
			sweep: func(r *memory.Repo, c context.Context, b int64, l int) error {
				return r.DeleteExpiredPasswordResetTokens(c, b, l)
			},
			remaining: func(r *memory.Repo) int { return r.CountPasswordResetTokens() },
		},
		{
			name: "EmailVerificationTokens",
			seed: func(repo *memory.Repo, hash string) {
				_ = repo.CreateEmailVerificationToken(ctx, &service.EmailVerificationToken{
					TokenHash: hash, UserID: "u", Email: "x@y", ExpiresAt: 100, CreatedAt: 50,
				})
			},
			sweep: func(r *memory.Repo, c context.Context, b int64, l int) error {
				return r.DeleteExpiredEmailVerificationTokens(c, b, l)
			},
			remaining: func(r *memory.Repo) int { return r.CountEmailVerificationTokens() },
		},
		{
			name: "EmailChangeTokens",
			seed: func(repo *memory.Repo, hash string) {
				_ = repo.CreateEmailChangeToken(ctx, &service.EmailChangeToken{
					TokenHash: hash, UserID: "u", OldEmail: "o", NewEmail: "n",
					ExpiresAt: 100, CreatedAt: 50,
				})
			},
			sweep: func(r *memory.Repo, c context.Context, b int64, l int) error {
				return r.DeleteExpiredEmailChangeTokens(c, b, l)
			},
			remaining: func(r *memory.Repo) int { return r.CountEmailChangeTokens() },
		},
		{
			name: "LoginChallenges",
			seed: func(repo *memory.Repo, hash string) {
				_, _ = repo.CreateLoginChallenge(ctx, &service.LoginChallengeRecord{
					ChallengeID: hash, UserID: "u", ExpiresAt: 100, CreatedAt: 50,
				})
			},
			sweep: func(r *memory.Repo, c context.Context, b int64, l int) error {
				return r.DeleteExpiredLoginChallenges(c, b, l)
			},
			remaining: func(r *memory.Repo) int { return r.CountLoginChallenges() },
		},
		{
			name: "WebAuthnChallenges",
			seed: func(repo *memory.Repo, hash string) {
				_, _ = repo.CreatePasskeyChallenge(ctx, &service.PasskeyChallengeRecord{
					Challenge: hash, ChallengeType: "registration",
					ExpiresAt: 100, CreatedAt: 50,
				})
			},
			sweep: func(r *memory.Repo, c context.Context, b int64, l int) error {
				return r.DeleteExpiredWebAuthnChallenges(c, b, l)
			},
			remaining: func(r *memory.Repo) int { return r.CountPasskeyChallenges() },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			repo := memory.New()
			// Seed 5 expired rows.
			for i := 0; i < 5; i++ {
				tc.seed(repo, tc.name+"-h-"+itoaSmall(i))
			}
			if got := tc.remaining(repo); got != 5 {
				t.Fatalf("after seed: remaining = %d, want 5", got)
			}
			if err := tc.sweep(repo, ctx, 200, 2); err != nil {
				t.Fatalf("sweep limit=2: %v", err)
			}
			if got := tc.remaining(repo); got != 3 {
				t.Fatalf("after sweep limit=2: remaining = %d, want 3 (2 deleted)", got)
			}
			if err := tc.sweep(repo, ctx, 200, 10); err != nil {
				t.Fatalf("sweep limit=10: %v", err)
			}
			if got := tc.remaining(repo); got != 0 {
				t.Fatalf("after sweep limit=10: remaining = %d, want 0 (3 deleted)", got)
			}
		})
	}
}

// itoaSmall converts a small positive int (0..9 is plenty for the
// loop counter that uses it) to a single-digit string.
func itoaSmall(n int) string {
	if n < 0 || n > 9 {
		return "?"
	}
	return string([]byte{byte('0' + n)})
}

func TestTotpDeleteAndDBStubBehavior(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	repo := memory.New()
	id, err := repo.CreateTotpCredential(ctx, &service.TotpCredRecord{UserID: "u-1", SecretEncrypted: "cipher", Verified: true})
	if err != nil {
		t.Fatalf("CreateTotpCredential: %v", err)
	}
	if err := repo.DeleteTotpCredential(ctx, id); err != nil {
		t.Fatalf("DeleteTotpCredential: %v", err)
	}
	got, err := repo.GetTotpCredential(ctx, "u-1")
	if err != nil {
		t.Fatalf("GetTotpCredential: %v", err)
	}
	if got != nil {
		t.Fatalf("deleted credential = %+v", got)
	}

	if _, err := repo.GetNode(ctx, "tenant", "actor", 1, "node"); !errors.Is(err, service.ErrServiceUnavailable) {
		t.Fatalf("GetNode error = %v", err)
	}
	if _, err := repo.SearchNodes(ctx, "tenant", "actor", 1, "query"); !errors.Is(err, service.ErrServiceUnavailable) {
		t.Fatalf("SearchNodes error = %v", err)
	}
	result, err := repo.ExecuteAtomic(ctx, "tenant", "actor", nil)
	if err != nil {
		t.Fatalf("ExecuteAtomic: %v", err)
	}
	if result == nil || !result.Success || !result.Applied {
		t.Fatalf("ExecuteAtomic result = %+v", result)
	}
	if edges, err := repo.GetEdgesFrom(ctx, "tenant", "actor", "node", 1); err != nil || edges != nil {
		t.Fatalf("GetEdgesFrom edges=%v err=%v", edges, err)
	}
	if edges, err := repo.GetEdgesTo(ctx, "tenant", "actor", "node", 1); err != nil || edges != nil {
		t.Fatalf("GetEdgesTo edges=%v err=%v", edges, err)
	}
}
