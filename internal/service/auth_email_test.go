package service

import (
	"context"
	"sync"
	"testing"

	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/email"
)

// recordingTransport captures every email.Send call so tests can
// assert on what would have been delivered.
type recordingTransport struct {
	mu   sync.Mutex
	sent []email.Message
	fail error
}

func (r *recordingTransport) Send(_ context.Context, m email.Message) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail != nil {
		return r.fail
	}
	r.sent = append(r.sent, m)
	return nil
}

func (r *recordingTransport) Sent() []email.Message {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]email.Message, len(r.sent))
	copy(out, r.sent)
	return out
}

// newAuthSvcWithMailer constructs an AuthService backed by a fakeRepo
// and a recording transport so tests can assert on outbound mail.
func newAuthSvcWithMailer(t *testing.T) (*AuthService, *fakeRepo, *recordingTransport) {
	t.Helper()
	repo := newFakeRepo()
	svc, rec := newAuthSvcWithMailerForRepo(t, repo)
	return svc, repo, rec
}

func newAuthSvcWithMailerForRepo(t *testing.T, repo Repository) (*AuthService, *recordingTransport) {
	t.Helper()
	cfg := testConfig()
	cfg.SMTPFrom = "no-reply@test.local"
	kr := testKeyRing(t)
	rec := &recordingTransport{}
	svc := NewAuthServiceWithOAuth(repo, cfg, kr,
		audit.NewLogger(nil, "test", zap.NewNop()), nil, zap.NewNop(), defaultTestOAuthRegistry())
	return svc, rec
}

// ── RequestPasswordReset ───────────────────────────────────────────────

// ── ConfirmPasswordReset ───────────────────────────────────────────────

// ── SendEmailVerification ──────────────────────────────────────────────

// ── VerifyEmail ────────────────────────────────────────────────────────

// ── PasswordSignup hook ────────────────────────────────────────────────

// ── InviteUser hook ────────────────────────────────────────────────────

// ── Misc helpers used above ────────────────────────────────────────────

// ── fakeRepo helpers used by the tests above ───────────────────────────

// ── Per-recipient throttle ─────────────────────────────────────────────

// ── Email link base and link params ────────────────────────────────────
