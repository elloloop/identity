package service

import (
	"context"
	"sync"
	"testing"

	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/sms"
)

// fakeSMSSender records each Send so tests can assert on the delivered
// body (and the OTP it contains). An optional err makes Send fail.
type fakeSMSSender struct {
	mu       sync.Mutex
	messages []sms.Message
	err      error
}

func (f *fakeSMSSender) Send(_ context.Context, m sms.Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.messages = append(f.messages, m)
	return nil
}

func (f *fakeSMSSender) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.messages)
}

// newTestPhoneService builds an AuthService with SMS enabled and the
// supplied fake sender. The returned config is mutated for SMS so the
// service's SMSEnabled gate is on.
func newTestPhoneService(t *testing.T, repo *fakeRepo, sender sms.Sender) *AuthService {
	t.Helper()
	cfg := testConfig()
	cfg.SMSEnabled = true
	cfg.SMSProvider = "twilio"
	cfg.PhoneCodeMaxAttempts = 5
	cfg.PhoneCodeCooldownSeconds = 60
	kr := testKeyRing(t)
	return NewAuthServiceWithOAuth(
		repo, cfg, kr,
		audit.NewLogger(nil, "test", nil), sender, zap.NewNop(),
		defaultTestOAuthRegistry(),
	)
}
