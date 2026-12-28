package proof

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// olderSignsIn signs in with a code to an address, from an app that has no session.
func olderSignsIn(ctx context.Context, t *testing.T, s *Service, address string) identity.SignedIn {
	t.Helper()
	asked, err := s.StartProof(ctx, identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: address})
	require.NoError(t, err)
	r, err := s.FinishProof(ctx, Finish{ProofID: asked.Attempt.ID, Answer: identity.Answer{Code: olderCode}})
	require.NoError(t, err)
	require.NotNil(t, r.SignedIn)
	return *r.SignedIn
}

func TestSignUpsKeepTheirPromises(t *testing.T) {
	t.Parallel()
	s, w, ctx := olderService(t)
	alice := olderAddress(signupAddress)
	there, here := olderFrom(ctx, "one network"), olderFrom(ctx, "another network")

	// Somebody types an address that is not theirs.
	first, err := s.PasswordSignup(there, signupNew())
	require.NoError(t, err)
	again, err := s.PasswordSignup(here, signupNew())
	require.NoError(t, err)
	assert.Equal(t, signupShape(first), signupShape(again), "nobody learns that the address has an account")
	assert.Equal(t, 1, w.users(ctx, t))
	assert.Equal(t, []string{"verify for " + first.User.ID + " in " + first.Session.SID + " then " + olderPage}, w.sent())

	// Once the wait is over, the address is told that it has an account.
	w.nowMs.Add(w.limits.EmailAgainMs)
	_, err = s.PasswordSignup(here, signupNew())
	require.NoError(t, err)
	assert.Equal(t, []string{"existing_account to " + signupAddress + " for " + first.User.ID + " in de"}, w.sent())

	// Whoever reads that mailbox gets the address, and nothing of the account it was typed for.
	require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
		return w.put(ctx, first.User.ID, identity.NewAccount{
			Names: []identity.Name{{Kind: identity.KindUsername, Value: signupUsername}},
		})
	}))
	code := identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: signupAddress}
	_, err = s.StartProof(here, code)
	olderRefused(t, err, connect.CodeResourceExhausted, refusal.ProofAskedTooSoon)
	w.nowMs.Add(w.limits.EmailAgainMs)
	holder := olderSignsIn(here, t, s, signupAddress)
	assert.True(t, holder.NewAccount)
	assert.NotEqual(t, first.User.ID, holder.UserID)
	assert.Equal(t, holder.UserID, w.holder(ctx, t, alice))
	assert.Equal(t, []string{"email alice@acme.example active"}, w.names(ctx, t, holder.UserID))
	assert.Equal(t, []string{"username alice_1 active"}, w.names(ctx, t, first.User.ID))

	// The first account still opens with the name it has left, and no longer with the address.
	byPassword := func(name string) Finish {
		return Finish{
			Start:  &identity.Start{Use: identity.ProofSignIn, Way: identity.WayPassword, Address: name},
			Answer: identity.Answer{Password: olderPassword},
		}
	}
	r, err := s.FinishProof(there, byPassword(signupUsername))
	require.NoError(t, err)
	require.NotNil(t, r.SignedIn)
	assert.Equal(t, first.User.ID, r.SignedIn.UserID)
	_, err = s.FinishProof(there, byPassword(signupAddress))
	olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong)

	// A child waits for a parent.
	child, err := s.PasswordSignup(there, signupNew(func(n *Newcomer) {
		n.Typed, n.DateOfBirthMs = "carol@acme.example", signupBorn(10)
	}))
	require.NoError(t, err)
	assert.True(t, child.Child)
	assert.Nil(t, child.Session)
	assert.Equal(t, identity.StatusPendingParentalConsent, w.user(ctx, t, child.User.ID).Status)

	// A username that is taken is said to be, a few times to one network.
	users := w.users(ctx, t)
	named := func(username string) Newcomer {
		return signupNew(func(n *Newcomer) { n.Typed, n.ReturnTo = username, "" })
	}
	for range olderProbes {
		_, err := s.UsernameSignup(there, named(signupUsername))
		olderRefused(t, err, connect.CodeAlreadyExists, refusal.SignUpUsernameTaken)
	}
	_, err = s.UsernameSignup(there, named("dave_1"))
	olderRefused(t, err, connect.CodeResourceExhausted, refusal.RateLimited)
	assert.Equal(t, users, w.users(ctx, t))
	dave, err := s.UsernameSignup(here, named("dave_1"))
	require.NoError(t, err)
	assert.Equal(t, []string{"username dave_1 active"}, w.names(ctx, t, dave.User.ID))
}
