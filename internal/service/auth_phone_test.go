package service

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/passkeys"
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

func (f *fakeSMSSender) last() (sms.Message, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.messages) == 0 {
		return sms.Message{}, false
	}
	return f.messages[len(f.messages)-1], true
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
	cfg.PhoneCodeTTLSeconds = 300
	cfg.PhoneCodeMaxAttempts = 5
	cfg.PhoneCodeCooldownSeconds = 60
	kr := testKeyRing(t)
	passkeysSvc, _ := passkeys.NewWebAuthnService(passkeys.Config{
		RPID:   cfg.PasskeyRPID,
		RPName: cfg.PasskeyRPName,
		Origin: cfg.PasskeyOrigin,
	})
	return NewAuthServiceWithOAuth(
		repo, cfg, kr, passkeysSvc,
		audit.NewLogger(nil, "test", nil),
		testTotpKey(), testTotpRecoveryPepper(), nil, sender, zap.NewNop(),
		defaultTestOAuthRegistry(),
	)
}

// extractCode pulls the 6-digit OTP out of the message the service
// generated. The body is "Your verification code is NNNNNN. ...".
func extractCode(t *testing.T, body string) string {
	t.Helper()
	const prefix = "Your verification code is "
	i := indexOf(body, prefix)
	if i < 0 {
		t.Fatalf("body has no code prefix: %q", body)
	}
	rest := body[i+len(prefix):]
	if len(rest) < emailLoginCodeDigits {
		t.Fatalf("body too short for a code: %q", body)
	}
	return rest[:emailLoginCodeDigits]
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func seedPhoneUser(t *testing.T, repo *fakeRepo, email string) string {
	t.Helper()
	id, err := repo.CreateUser(context.Background(), &User{Email: email, Status: "active", Role: "member"})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	return id
}

func TestRequestPhoneVerification_HappyPath(t *testing.T) {
	repo := newFakeRepo()
	sender := &fakeSMSSender{}
	svc := newTestPhoneService(t, repo, sender)
	uid := seedPhoneUser(t, repo, "p1@example.com")

	if err := svc.RequestPhoneVerification(context.Background(), uid, SessionSignIn{}, "+14155550123"); err != nil {
		t.Fatalf("RequestPhoneVerification: %v", err)
	}
	msg, ok := sender.last()
	if !ok {
		t.Fatal("no SMS sent")
	}
	if msg.To != "+14155550123" {
		t.Fatalf("SMS to = %q", msg.To)
	}
	// The code is stored hashed, not in plaintext.
	rec, _ := repo.CountPhoneVerificationCodeAttempt(context.Background(), uid, svc.nowMs())
	if rec == nil {
		t.Fatal("no code stored")
	}
	code := extractCode(t, msg.Body)
	if rec.CodeHash != sha256Hex(code) {
		t.Fatal("stored hash does not match the delivered code")
	}
	if rec.CodeHash == code {
		t.Fatal("code stored in plaintext")
	}
}

func TestRequestPhoneVerification_SMSDisabled(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestAuthService(t, repo) // SMS disabled by default
	uid := seedPhoneUser(t, repo, "p-disabled@example.com")
	err := svc.RequestPhoneVerification(context.Background(), uid, SessionSignIn{}, "+14155550123")
	if !errors.Is(err, ErrPhoneVerificationUnavailable) {
		t.Fatalf("want ErrPhoneVerificationUnavailable, got %v", err)
	}
}

// Both ways a project cannot verify phones answer the same, so the log says
// which: a project that switched it off is told apart from one whose
// channels this deployment has no sender for, which is a misconfiguration
// every request fails on.
func TestPhoneVerification_LogsWhyItIsUnavailable(t *testing.T) {
	off := false
	for _, tc := range []struct {
		name, reason string
		cfg          ProjectPhoneConfig
		noSMS        bool
		level        zapcore.Level
	}{
		{name: "switched off", reason: "switched_off_by_project", cfg: ProjectPhoneConfig{Enabled: &off}, level: zapcore.InfoLevel},
		{name: "no sender for its channels", reason: "no_channel_has_a_sender", cfg: ProjectPhoneConfig{Channels: []string{PhoneChannelMessage}, MessageTemplate: "code", WhatsApp: ProjectPhoneWhatsAppConfig{Source: IntegrationSourceHostDefault}}, level: zapcore.WarnLevel},
		// A project that names no channel uses the deployment's SMS, which a
		// deployment without SMS does not send by design: not a warning.
		{name: "the deployment sends no SMS", reason: "no_channel_has_a_sender", noSMS: true, level: zapcore.InfoLevel},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := newFakeRepo()
			svc := newTestPhoneService(t, repo, &fakeSMSSender{})
			svc.cfg.SMSEnabled = !tc.noSMS
			core, logs := observer.New(zapcore.InfoLevel)
			svc.logger = zap.New(core)
			uid := seedPhoneUser(t, repo, "p-unavailable@example.com")
			ctx := WithProjectScope(context.Background(), &ProjectScope{EmailDelivery: testHostMail, ProjectID: "project-a", Phone: tc.cfg})

			if err := svc.RequestPhoneVerification(ctx, uid, SessionSignIn{}, "+14155550123"); !errors.Is(err, ErrPhoneVerificationUnavailable) {
				t.Fatalf("RequestPhoneVerification = %v, want ErrPhoneVerificationUnavailable", err)
			}
			if _, err := svc.VerifyPhoneCode(ctx, uid, SessionSignIn{}, "+14155550123", "123456"); !errors.Is(err, ErrPhoneVerificationUnavailable) {
				t.Fatalf("VerifyPhoneCode = %v, want ErrPhoneVerificationUnavailable", err)
			}
			entries := logs.FilterMessage("phone_verification_unavailable").All()
			if len(entries) != 2 {
				t.Fatalf("logged %d refusals, want 2", len(entries))
			}
			for _, e := range entries {
				if e.Level != tc.level || e.ContextMap()["reason"] != tc.reason || e.ContextMap()["project_id"] != "project-a" {
					t.Fatalf("logged %v %v, want %v reason=%s project_id=project-a", e.Level, e.ContextMap(), tc.level, tc.reason)
				}
			}
		})
	}
}

func TestRequestPhoneVerification_InvalidNumber(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestPhoneService(t, repo, &fakeSMSSender{})
	uid := seedPhoneUser(t, repo, "p-bad@example.com")
	err := svc.RequestPhoneVerification(context.Background(), uid, SessionSignIn{}, "14155550123") // no +
	if !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("want ErrInvalidArgument, got %v", err)
	}
}

func TestRequestPhoneVerification_Cooldown(t *testing.T) {
	repo := newFakeRepo()
	sender := &fakeSMSSender{}
	svc := newTestPhoneService(t, repo, sender)
	uid := seedPhoneUser(t, repo, "p-cool@example.com")

	if err := svc.RequestPhoneVerification(context.Background(), uid, SessionSignIn{}, "+14155550123"); err != nil {
		t.Fatalf("first request: %v", err)
	}
	// Second immediate request is throttled: returns nil but sends no SMS.
	if err := svc.RequestPhoneVerification(context.Background(), uid, SessionSignIn{}, "+14155550123"); err != nil {
		t.Fatalf("second request: %v", err)
	}
	if sender.count() != 1 {
		t.Fatalf("cooldown breached: sent %d SMS, want 1", sender.count())
	}
}

func TestRequestPhoneVerification_AlreadyVerified(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestPhoneService(t, repo, &fakeSMSSender{})
	uid := seedPhoneUser(t, repo, "p-verified@example.com")
	if err := repo.SetUserPhoneVerified(context.Background(), uid, "+14155550123", 1); err != nil {
		t.Fatalf("seed verified: %v", err)
	}
	err := svc.RequestPhoneVerification(context.Background(), uid, SessionSignIn{}, "+14155550123")
	if !errors.Is(err, ErrPhoneAlreadyVerified) {
		t.Fatalf("want ErrPhoneAlreadyVerified, got %v", err)
	}
}

// A send failure surfaces as the bare sentinel: the provider's error text is
// logged, never handed to the caller.
func TestRequestPhoneVerification_SendFailureSurfaces(t *testing.T) {
	repo := newFakeRepo()
	sender := &fakeSMSSender{err: errors.New("provider down: account 42 over quota")}
	svc := newTestPhoneService(t, repo, sender)
	core, logs := observer.New(zapcore.InfoLevel)
	svc.logger = zap.New(core)
	uid := seedPhoneUser(t, repo, "p-sendfail@example.com")
	err := svc.RequestPhoneVerification(context.Background(), uid, SessionSignIn{}, "+14155550123")
	if !errors.Is(err, ErrPhoneVerificationUnavailable) || err.Error() != ErrPhoneVerificationUnavailable.Error() {
		t.Fatalf("send failure = %v, want the bare ErrPhoneVerificationUnavailable", err)
	}
	failed := logs.FilterMessage("phone_verification_send_failed").All()
	if len(failed) != 1 || !strings.Contains(failed[0].ContextMap()["error"].(string), "over quota") {
		t.Fatalf("send failure logged as %v, want the provider's error", failed)
	}
}

func TestVerifyPhoneCode_HappyPath(t *testing.T) {
	repo := newFakeRepo()
	sender := &fakeSMSSender{}
	svc := newTestPhoneService(t, repo, sender)
	uid := seedPhoneUser(t, repo, "v1@example.com")

	if err := svc.RequestPhoneVerification(context.Background(), uid, SessionSignIn{}, "+14155550123"); err != nil {
		t.Fatalf("Request: %v", err)
	}
	msg, _ := sender.last()
	code := extractCode(t, msg.Body)

	user, err := svc.VerifyPhoneCode(context.Background(), uid, SessionSignIn{}, "+14155550123", code)
	if err != nil {
		t.Fatalf("VerifyPhoneCode: %v", err)
	}
	if user == nil || !user.PhoneVerified || user.PhoneNumber != "+14155550123" {
		t.Fatalf("user not marked verified: %+v", user)
	}
	// Replay is rejected (code consumed).
	if _, err := svc.VerifyPhoneCode(context.Background(), uid, SessionSignIn{}, "+14155550123", code); !errors.Is(err, ErrPhoneCodeInvalid) {
		t.Fatalf("replay: want ErrPhoneCodeInvalid, got %v", err)
	}
}

func TestVerifyPhoneCode_WrongCodeIncrementsAttempts(t *testing.T) {
	repo := newFakeRepo()
	sender := &fakeSMSSender{}
	svc := newTestPhoneService(t, repo, sender)
	uid := seedPhoneUser(t, repo, "v-wrong@example.com")
	if err := svc.RequestPhoneVerification(context.Background(), uid, SessionSignIn{}, "+14155550123"); err != nil {
		t.Fatalf("Request: %v", err)
	}

	if _, err := svc.VerifyPhoneCode(context.Background(), uid, SessionSignIn{}, "+14155550123", "000000"); !errors.Is(err, ErrPhoneCodeInvalid) {
		t.Fatalf("wrong code: want ErrPhoneCodeInvalid, got %v", err)
	}
	repo.mu.Lock()
	defer repo.mu.Unlock()
	var attempts []int64
	for _, rec := range repo.phoneVerifyCodes {
		if rec.UserID == uid {
			attempts = append(attempts, rec.AttemptCount)
		}
	}
	if len(attempts) != 1 || attempts[0] != 1 {
		t.Fatalf("attempts on the user's code = %v, want one code with one attempt", attempts)
	}
}

func TestVerifyPhoneCode_MaxAttemptsBurnsCode(t *testing.T) {
	repo := newFakeRepo()
	sender := &fakeSMSSender{}
	svc := newTestPhoneService(t, repo, sender)
	uid := seedPhoneUser(t, repo, "v-max@example.com")
	if err := svc.RequestPhoneVerification(context.Background(), uid, SessionSignIn{}, "+14155550123"); err != nil {
		t.Fatalf("Request: %v", err)
	}
	msg, _ := sender.last()
	realCode := extractCode(t, msg.Body)

	// Exhaust the 5-attempt budget with wrong guesses.
	for i := 0; i < 5; i++ {
		if _, err := svc.VerifyPhoneCode(context.Background(), uid, SessionSignIn{}, "+14155550123", "999999"); !errors.Is(err, ErrPhoneCodeInvalid) {
			t.Fatalf("attempt %d: want ErrPhoneCodeInvalid, got %v", i, err)
		}
	}
	// The real code is now burned — even a correct guess fails.
	if _, err := svc.VerifyPhoneCode(context.Background(), uid, SessionSignIn{}, "+14155550123", realCode); !errors.Is(err, ErrPhoneCodeInvalid) {
		t.Fatalf("post-cap correct code: want ErrPhoneCodeInvalid, got %v", err)
	}
}

func TestVerifyPhoneCode_Expired(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestPhoneService(t, repo, &fakeSMSSender{})
	uid := seedPhoneUser(t, repo, "v-exp@example.com")
	// Seed an already-expired code directly.
	if _, err := repo.UpsertPhoneVerificationCode(context.Background(), &PhoneVerificationCodeRecord{
		UserID: uid, PhoneNumber: "+14155550123", CodeHash: sha256Hex("123456"),
		ExpiresAt: 1, CreatedAt: 0, MaxAttempts: 5,
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := svc.VerifyPhoneCode(context.Background(), uid, SessionSignIn{}, "+14155550123", "123456"); !errors.Is(err, ErrPhoneCodeInvalid) {
		t.Fatalf("expired: want ErrPhoneCodeInvalid, got %v", err)
	}
}

func TestVerifyPhoneCode_NumberMismatch(t *testing.T) {
	repo := newFakeRepo()
	sender := &fakeSMSSender{}
	svc := newTestPhoneService(t, repo, sender)
	uid := seedPhoneUser(t, repo, "v-mismatch@example.com")
	if err := svc.RequestPhoneVerification(context.Background(), uid, SessionSignIn{}, "+14155550123"); err != nil {
		t.Fatalf("Request: %v", err)
	}
	msg, _ := sender.last()
	code := extractCode(t, msg.Body)
	// Verifying against a different number must fail even with the right code.
	if _, err := svc.VerifyPhoneCode(context.Background(), uid, SessionSignIn{}, "+14155550999", code); !errors.Is(err, ErrPhoneCodeInvalid) {
		t.Fatalf("number mismatch: want ErrPhoneCodeInvalid, got %v", err)
	}
}

func TestVerifyPhoneCode_SMSDisabled(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestAuthService(t, repo)
	uid := seedPhoneUser(t, repo, "v-disabled@example.com")
	if _, err := svc.VerifyPhoneCode(context.Background(), uid, SessionSignIn{}, "+14155550123", "123456"); !errors.Is(err, ErrPhoneVerificationUnavailable) {
		t.Fatalf("want ErrPhoneVerificationUnavailable, got %v", err)
	}
}

func TestNormalizePhone(t *testing.T) {
	cases := []struct {
		in    string
		want  string
		valid bool
	}{
		{"+15551234567", "+15551234567", true},
		{"  +15551234567  ", "+15551234567", true},
		{"15551234567", "15551234567", false}, // no leading +
		{"+", "+", false},                     // too short
		{"+1555abc4567", "+1555abc4567", false},
		{"", "", false},
		{"+1", "+1", true},
	}
	for _, c := range cases {
		got, ok := normalizePhone(c.in)
		if got != c.want || ok != c.valid {
			t.Errorf("normalizePhone(%q) = (%q,%v), want (%q,%v)", c.in, got, ok, c.want, c.valid)
		}
	}
}

func TestPhoneCodeTTLAndAttempts(t *testing.T) {
	// Configured values win.
	s := &AuthService{cfg: &config.Config{PhoneCodeTTLSeconds: 120, PhoneCodeMaxAttempts: 7}}
	if got := s.phoneCodeTTL(); got != 120*time.Second {
		t.Errorf("phoneCodeTTL configured = %v, want 120s", got)
	}
	if got := s.phoneCodeMaxAttempts(); got != 7 {
		t.Errorf("phoneCodeMaxAttempts configured = %d, want 7", got)
	}
	// Zero falls back to defaults.
	d := &AuthService{cfg: &config.Config{}}
	if got := d.phoneCodeTTL(); got != defaultPhoneCodeTTL {
		t.Errorf("phoneCodeTTL default = %v, want %v", got, defaultPhoneCodeTTL)
	}
	if got := d.phoneCodeMaxAttempts(); got != defaultCodeMaxAttempts {
		t.Errorf("phoneCodeMaxAttempts default = %d, want %d", got, defaultCodeMaxAttempts)
	}
}

func TestVerifyPhoneCode_ErrorBranches(t *testing.T) {
	t.Run("sms disabled", func(t *testing.T) {
		repo := newFakeRepo()
		svc := newTestPhoneService(t, repo, &fakeSMSSender{})
		svc.cfg.SMSEnabled = false
		if _, err := svc.VerifyPhoneCode(context.Background(), "u1", SessionSignIn{}, "+14155550123", "123456"); !errors.Is(err, ErrPhoneVerificationUnavailable) {
			t.Fatalf("want ErrPhoneVerificationUnavailable, got %v", err)
		}
	})

	t.Run("missing user id", func(t *testing.T) {
		repo := newFakeRepo()
		svc := newTestPhoneService(t, repo, &fakeSMSSender{})
		if _, err := svc.VerifyPhoneCode(context.Background(), "", SessionSignIn{}, "+14155550123", "123456"); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("want ErrUnauthenticated, got %v", err)
		}
	})

	t.Run("malformed number or empty code", func(t *testing.T) {
		repo := newFakeRepo()
		svc := newTestPhoneService(t, repo, &fakeSMSSender{})
		uid := seedPhoneUser(t, repo, "v-bad@example.com")
		if _, err := svc.VerifyPhoneCode(context.Background(), uid, SessionSignIn{}, "not-a-phone", "123456"); !errors.Is(err, ErrPhoneCodeInvalid) {
			t.Fatalf("malformed number: want ErrPhoneCodeInvalid, got %v", err)
		}
		if _, err := svc.VerifyPhoneCode(context.Background(), uid, SessionSignIn{}, "+14155550123", "  "); !errors.Is(err, ErrPhoneCodeInvalid) {
			t.Fatalf("empty code: want ErrPhoneCodeInvalid, got %v", err)
		}
	})

	t.Run("no code on file", func(t *testing.T) {
		repo := newFakeRepo()
		svc := newTestPhoneService(t, repo, &fakeSMSSender{})
		uid := seedPhoneUser(t, repo, "v-none@example.com")
		if _, err := svc.VerifyPhoneCode(context.Background(), uid, SessionSignIn{}, "+14155550123", "123456"); !errors.Is(err, ErrPhoneCodeInvalid) {
			t.Fatalf("no code: want ErrPhoneCodeInvalid, got %v", err)
		}
	})

	t.Run("number mismatch against stored code", func(t *testing.T) {
		repo := newFakeRepo()
		sender := &fakeSMSSender{}
		svc := newTestPhoneService(t, repo, sender)
		uid := seedPhoneUser(t, repo, "v-mismatch@example.com")
		if err := svc.RequestPhoneVerification(context.Background(), uid, SessionSignIn{}, "+14155550123"); err != nil {
			t.Fatalf("Request: %v", err)
		}
		msg, _ := sender.last()
		code := extractCode(t, msg.Body)
		// Verify against a DIFFERENT number than the one the code was minted for.
		if _, err := svc.VerifyPhoneCode(context.Background(), uid, SessionSignIn{}, "+14155550999", code); !errors.Is(err, ErrPhoneCodeInvalid) {
			t.Fatalf("number mismatch: want ErrPhoneCodeInvalid, got %v", err)
		}
	})

	t.Run("exhausted attempt budget burns the code", func(t *testing.T) {
		repo := newFakeRepo()
		sender := &fakeSMSSender{}
		svc := newTestPhoneService(t, repo, sender)
		svc.cfg.PhoneCodeMaxAttempts = 2
		uid := seedPhoneUser(t, repo, "v-burn@example.com")
		if err := svc.RequestPhoneVerification(context.Background(), uid, SessionSignIn{}, "+14155550123"); err != nil {
			t.Fatalf("Request: %v", err)
		}
		// Two wrong guesses reach the cap and consume the code.
		for i := 0; i < 2; i++ {
			if _, err := svc.VerifyPhoneCode(context.Background(), uid, SessionSignIn{}, "+14155550123", "000000"); !errors.Is(err, ErrPhoneCodeInvalid) {
				t.Fatalf("wrong guess %d: want ErrPhoneCodeInvalid, got %v", i, err)
			}
		}
		// Even the correct code now fails — it was burned at the cap.
		msg, _ := sender.last()
		code := extractCode(t, msg.Body)
		if _, err := svc.VerifyPhoneCode(context.Background(), uid, SessionSignIn{}, "+14155550123", code); !errors.Is(err, ErrPhoneCodeInvalid) {
			t.Fatalf("post-cap correct code: want ErrPhoneCodeInvalid, got %v", err)
		}
	})
}
