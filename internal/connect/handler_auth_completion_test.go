package connect

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/config"
)

// A completion ticket is the only credential a date-of-birth submission
// carries: one that was never issued is refused as unauthenticated, and a
// request whose two date fields disagree is refused before the ticket is read.
func TestHandler_SubmitDateOfBirth_RefusesWhatItCannotVerify(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	explicit, other := int64(946_684_800_000), int64(978_307_200_000)

	_, err := h.client.SubmitDateOfBirth(ctx, withClientHeaders(connect.NewRequest(&identitypb.SubmitDateOfBirthRequest{
		CompletionToken: "not-a-ticket", DateOfBirthUnixMs: &explicit,
	})))
	require.Error(t, err)
	assert.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err), "a ticket nobody issued")

	_, err = h.client.SubmitDateOfBirth(ctx, withClientHeaders(connect.NewRequest(&identitypb.SubmitDateOfBirthRequest{
		CompletionToken: "not-a-ticket", DateOfBirthMs: other, DateOfBirthUnixMs: &explicit,
	})))
	require.Error(t, err)
	assert.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err), "two dates that disagree")
}

// A client learns before signing up whether the project sends email, and the
// answer is never cached, since an operator can change it at any time.
func TestHandler_GetProjectEmailDelivery_IsNeverCached(t *testing.T) {
	h := newHarness(t)

	res, err := h.client.GetProjectEmailDelivery(context.Background(), withClientHeaders(connect.NewRequest(&identitypb.GetProjectEmailDeliveryRequest{})))
	require.NoError(t, err)
	assert.False(t, res.Msg.Disabled, "the harness project sends email")
	assert.Equal(t, "no-store", res.Header().Get("Cache-Control"))
}

// A passkey signup is completed from the challenge its begin call issued: a
// request without the challenge or credential is refused, and a challenge
// nobody issued is not found.
func TestHandler_CompletePasskeySignup_RefusesAnUnissuedChallenge(t *testing.T) {
	ctx := context.Background()
	complete := func(h *testHarness, req *identitypb.CompletePasskeySignupRequest) error {
		_, err := h.client.CompletePasskeySignup(ctx, withClientHeaders(connect.NewRequest(req)))
		return err
	}
	unissued := &identitypb.CompletePasskeySignupRequest{ChallengeId: "no-such-challenge", CredentialJson: "{}", Email: "new@example.test"}

	off := newHarness(t)
	assert.Equal(t, connect.CodeFailedPrecondition, connect.CodeOf(complete(off, unissued)), "a project that does not offer passkey signup")

	on := newHarnessWithWebAssurance(t, nil, func(c *config.Config) { c.PasskeySignupEnabled = true })
	assert.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(complete(on, &identitypb.CompletePasskeySignupRequest{Email: "new@example.test"})),
		"no challenge or credential")
	assert.Equal(t, connect.CodeNotFound, connect.CodeOf(complete(on, unissued)), "a challenge nobody issued")
}
