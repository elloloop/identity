package proof

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// olderDevice is the passkey of one person, made in software.
type olderDevice struct {
	public  ed25519.PublicKey
	private ed25519.PrivateKey
}

// olderDevices asks passkeys that really sign. What they are asked is a row of the database, and a right answer deletes
// it in the transaction of its call.
type olderDevices struct {
	Keys
	w          *olderWorld
	challenges *store.PasskeyChallenges
	of         map[string]olderDevice
}

// olderAnswer is what a device sends back: what it was asked, and its signature over that.
type olderAnswer struct {
	Challenge string `json:"challenge"`
	Signature []byte `json:"signature"`
}

// olderWithDevices gives each person a passkey, and has the service ask those.
func olderWithDevices(t *testing.T, s *Service, w *olderWorld, userIDs ...string) olderDevices {
	t.Helper()
	d := olderDevices{w: w, challenges: store.NewPasskeyChallenges(w.db), of: map[string]olderDevice{}}
	for _, userID := range userIDs {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		d.of[userID] = olderDevice{public: public, private: private}
	}
	s.Keys = d
	return d
}

func (d olderDevices) BeginBound(ctx context.Context, userID, binding string) (optionsJSON, challengeID string, err error) {
	now := d.w.nowMs.Load()
	c := store.PasskeyChallenge{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, Challenge: identity.NewID(), UserID: userID,
		Type: store.ChallengeAnswer, Action: binding, CreatedAtMs: now, ExpiresAtMs: now + 300_000,
	}
	if err := d.challenges.Insert(ctx, c); err != nil {
		return "", "", err
	}
	return `{"challenge":"` + c.Challenge + `"}`, c.ID, nil
}

func (d olderDevices) CheckBound(ctx context.Context, challengeID, credentialJSON, userID, binding string) (identity.Proven, error) {
	wrong := identity.Refuse(connect.CodeUnauthenticated, refusal.PasskeyWrong, "This passkey does not fit.")
	var said olderAnswer
	if err := json.Unmarshal([]byte(credentialJSON), &said); err != nil {
		return identity.Proven{}, err
	}
	c, err := d.challenges.Live(ctx, identity.ProjectOf(ctx).ID, challengeID, d.w.nowMs.Load())
	if err != nil {
		return identity.Proven{}, err
	}
	if c == nil || c.UserID != userID || c.Action != binding || c.Challenge != said.Challenge ||
		!ed25519.Verify(d.of[userID].public, []byte(said.Challenge), said.Signature) {
		return identity.Proven{}, wrong
	}
	return identity.Proven{Way: identity.WayPasskey, UserID: userID, TwoSteps: true, Spend: func(ctx context.Context) error {
		spent, err := d.challenges.Spend(ctx, *c, d.w.nowMs.Load())
		if err != nil {
			return err
		}
		if !spent {
			return wrong
		}
		return nil
	}}, nil
}

// signs is what the device of a person answers to what it was asked.
func (d olderDevices) signs(t *testing.T, userID, optionsJSON string) string {
	t.Helper()
	var said olderAnswer
	require.NoError(t, json.Unmarshal([]byte(optionsJSON), &said))
	said.Signature = ed25519.Sign(d.of[userID].private, []byte(said.Challenge))
	credential, err := json.Marshal(said)
	require.NoError(t, err)
	return string(credential)
}

func TestAnApprovalIsForOneAction(t *testing.T) {
	t.Parallel()
	const other = "approver-2"
	s, w, ctx := olderService(t)
	devices := olderWithDevices(t, s, w, olderApprover, other)
	alice, bob := olderApproves(ctx), olderAs(ctx, other, "session-2", identity.ClaimPerson)

	options, id, err := s.BeginReauthentication(alice, olderPayment)
	require.NoError(t, err)
	answer := devices.signs(t, olderApprover, options)

	verify := func(ctx context.Context, credential string, a Action) error {
		_, err := s.VerifyReauthentication(ctx, id, credential, a)
		return err
	}
	olderNotApproved(t, verify(alice, answer, Action{Name: "payment.refund", ResourceID: olderPayment.ResourceID}))
	olderNotApproved(t, verify(alice, answer, Action{Name: olderPayment.Name, ResourceID: "another"}))
	olderNotApproved(t, verify(bob, answer, olderPayment))
	olderNotApproved(t, verify(bob, devices.signs(t, other, options), olderPayment))
	olderNotApproved(t, verify(alice, devices.signs(t, other, options), olderPayment))
	olderNotApproved(t, s.Approve(olderApproves(olderBeside(t, w)), id, answer, olderPayment.Name, olderPayment.ResourceID))
	assert.Empty(t, w.lines(), "none of them approved anything")

	errs := olderTwice(func(int) error { return verify(alice, answer, olderPayment) })
	require.NoError(t, errs[0], "and none of them used it up")
	olderNotApproved(t, errs[1])
	olderNotApproved(t, verify(alice, answer, olderPayment))
	lines := w.lines()
	require.Len(t, lines, 1)
	assert.Equal(t, olderApprover, lines[0].Target)

	options, id, err = s.BeginReauthentication(alice, olderPayment)
	require.NoError(t, err)
	w.nowMs.Add(300_000)
	olderNotApproved(t, verify(alice, devices.signs(t, olderApprover, options), olderPayment))
	assert.Empty(t, w.lines())
}
