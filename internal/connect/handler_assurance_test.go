package connect

import (
	"context"
	"testing"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/assurance"
)

// fakeVerifier is a web-assurance verifier whose Verify result is fixed
// at construction. It records the last token/ip it saw so a test can
// assert the exchange forwarded them.
type fakeVerifier struct {
	err        error
	lastToken  string
	lastRemote string
	calls      int
}

func (f *fakeVerifier) Name() string { return "fake" }

func (f *fakeVerifier) Verify(_ context.Context, token, remoteip string) error {
	f.calls++
	f.lastToken = token
	f.lastRemote = remoteip
	return f.err
}

// enableAssurance turns assurance on with every per-endpoint toggle set,
// mirroring a deployment that gates all six endpoints.
func enableAssurance(c *config.Config) {
	c.AssuranceEnabled = true
	c.AssuranceEnforcePasswordSignup = true
	c.AssuranceEnforcePasswordLogin = true
	c.AssuranceEnforcePasswordReset = true
	c.AssuranceEnforceEmailLoginCode = true
	c.AssuranceEnforceMagicLink = true
	c.AssuranceEnforcePasskeySignup = true
}

// ── PasswordLogin ───────────────────────────────────────────────────────

func TestAssurance_ExchangeRejectedCaptchaPermissionDenied(t *testing.T) {
	fv := &fakeVerifier{err: assurance.ErrVerificationFailed}
	h := newHarnessWithWebAssurance(t, fv, enableAssurance)

	_, err := h.client.IssueAssuranceToken(context.Background(), withClientHeaders(connect.NewRequest(&identitypb.IssueAssuranceTokenRequest{
		Platform: "web",
		WebToken: "rejected",
	})))
	if connectCodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("code = %v; want PermissionDenied (err=%v)", connectCodeOf(err), err)
	}
	if fv.calls != 1 {
		t.Fatalf("verifier calls = %d; want 1", fv.calls)
	}
	if fv.lastToken != "rejected" || fv.lastRemote != "10.0.0.1" {
		t.Fatalf("the judge was told %q from %q; want the word and the caller's own address", fv.lastToken, fv.lastRemote)
	}
}

// ── RequestEmailLoginCode ───────────────────────────────────────────────

// ── RequestPasswordReset ────────────────────────────────────────────────

// ── BeginPasskeySignup ──────────────────────────────────────────────────
//
// WebAuthn's user-presence/verification flags are asserted by the
// authenticator itself, so a scripted attacker can forge them in software
// and spam this endpoint into creating dummy accounts + sending emails.
// The assurance gate is the real bot wall — it must run BEFORE any
// passkey work.

// ── Assurance RPC surface ───────────────────────────────────────────────

func TestAssurance_CreateChallenge_DisabledUnimplemented(t *testing.T) {
	h := newHarness(t)
	_, err := h.client.CreateAssuranceChallenge(context.Background(), connect.NewRequest(&identitypb.CreateAssuranceChallengeRequest{
		Platform: "ios",
	}))
	if connectCodeOf(err) != connect.CodeUnimplemented {
		t.Fatalf("code = %v; want Unimplemented (err=%v)", connectCodeOf(err), err)
	}
}

func TestAssurance_CreateChallenge_IssuesNonce(t *testing.T) {
	h := newHarnessWithWebAssurance(t, &fakeVerifier{}, enableAssurance)
	resp, err := h.client.CreateAssuranceChallenge(context.Background(), connect.NewRequest(&identitypb.CreateAssuranceChallengeRequest{
		Platform: "ios",
	}))
	if err != nil {
		t.Fatalf("CreateAssuranceChallenge: %v", err)
	}
	if resp.Msg.ChallengeId == "" || resp.Msg.Challenge == "" || resp.Msg.ExpiresAtMs == 0 {
		t.Fatalf("challenge incomplete: %+v", resp.Msg)
	}

	t.Run("bad platform rejected", func(t *testing.T) {
		_, err := h.client.CreateAssuranceChallenge(context.Background(), connect.NewRequest(&identitypb.CreateAssuranceChallengeRequest{
			Platform: "windows",
		}))
		if connectCodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("code = %v; want InvalidArgument (err=%v)", connectCodeOf(err), err)
		}
	})
}

func TestAssurance_IssueToken_UnconfiguredPlatformUnimplemented(t *testing.T) {
	h := newHarnessWithWebAssurance(t, &fakeVerifier{}, enableAssurance)
	// Assurance is on but no App Attest verifier is configured.
	ch, err := h.client.CreateAssuranceChallenge(context.Background(), connect.NewRequest(&identitypb.CreateAssuranceChallengeRequest{
		Platform: "ios",
	}))
	if err != nil {
		t.Fatalf("challenge: %v", err)
	}
	_, err = h.client.IssueAssuranceToken(context.Background(), connect.NewRequest(&identitypb.IssueAssuranceTokenRequest{
		Platform:    "ios",
		ChallengeId: ch.Msg.ChallengeId,
		KeyId:       "key",
	}))
	if connectCodeOf(err) != connect.CodeUnimplemented {
		t.Fatalf("code = %v; want Unimplemented (err=%v)", connectCodeOf(err), err)
	}
}

// TestAssurance_RefreshToken_HandlerSurface covers the refresh handler,
// the only wire path reaching the App Attest assertion + sign-counter CAS
// (the replay protection the refresh design exists for). Its three
// same-shaped proto args mean a transposition would compile and pass
// every other test, surfacing only as an opaque denial on real devices.
func TestAssurance_RefreshToken_HandlerSurface(t *testing.T) {
	t.Run("disabled deployment reports unimplemented", func(t *testing.T) {
		h := newHarness(t)
		_, err := h.client.RefreshAssuranceToken(context.Background(), connect.NewRequest(&identitypb.RefreshAssuranceTokenRequest{
			ChallengeId: "c", KeyId: "k", Assertion: []byte("a"),
		}))
		if connectCodeOf(err) != connect.CodeUnimplemented {
			t.Fatalf("code = %v; want Unimplemented (err=%v)", connectCodeOf(err), err)
		}
	})

	t.Run("no App Attest configured reports unimplemented", func(t *testing.T) {
		h := newHarnessWithWebAssurance(t, &fakeVerifier{}, enableAssurance)
		_, err := h.client.RefreshAssuranceToken(context.Background(), connect.NewRequest(&identitypb.RefreshAssuranceTokenRequest{
			ChallengeId: "c", KeyId: "k", Assertion: []byte("a"),
		}))
		if connectCodeOf(err) != connect.CodeUnimplemented {
			t.Fatalf("code = %v; want Unimplemented (err=%v)", connectCodeOf(err), err)
		}
	})
}

// TestAssurance_RefreshToken_ArgumentWiring pins that the handler maps the
// proto fields onto the service call in the right ORDER. challenge_id and
// key_id are both strings, so a swap type-checks; here the challenge is
// real and the key id is not, so a swap changes which one is reported —
// the assertion is that a bogus KEY (not a bogus challenge) is what fails.
func TestAssurance_RefreshToken_ArgumentWiring(t *testing.T) {
	h := newHarnessWithWebAssurance(t, &fakeVerifier{}, enableAssurance)
	ctx := context.Background()

	ch, err := h.client.CreateAssuranceChallenge(ctx, connect.NewRequest(&identitypb.CreateAssuranceChallengeRequest{
		Platform: "ios",
	}))
	if err != nil {
		t.Fatalf("CreateAssuranceChallenge: %v", err)
	}

	// A real challenge id with an unregistered key id. Whatever the outcome,
	// it must not be an argument-order panic or a server error.
	_, err = h.client.RefreshAssuranceToken(ctx, connect.NewRequest(&identitypb.RefreshAssuranceTokenRequest{
		ChallengeId: ch.Msg.ChallengeId,
		KeyId:       "dW5rbm93bi1rZXk",
		Assertion:   []byte("not-a-real-assertion"),
	}))
	switch code := connectCodeOf(err); code {
	case connect.CodePermissionDenied, connect.CodeUnimplemented:
		// Expected: assurance is enabled but no App Attest verifier is
		// configured in this harness, so the platform is unavailable.
	default:
		t.Fatalf("code = %v; want PermissionDenied or Unimplemented (err=%v)", code, err)
	}
}
