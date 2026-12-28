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

func TestAnAccountWithoutANameGetsOne(t *testing.T) {
	t.Parallel()
	s, w, ctx := olderService(t)
	// visits is ctx for the calls of somebody who came without a name.
	visits := func() context.Context {
		out, err := s.SignInAnonymously(olderFrom(ctx, "network"), "")
		require.NoError(t, err)
		return olderAs(ctx, out.User.ID, out.Session.SID, identity.ClaimAnonymous)
	}
	first, second, third := visits(), visits(), visits()
	require.Equal(t, 3, w.users(ctx, t))

	// The first proves an address. It stays the account it was, and signs in with the address later.
	out, err := s.UpgradeAnonymousAccount(first, FirstWay{ProofID: olderProof(first, t, s, signupAddress)})
	require.NoError(t, err)
	firstID := identity.CallerOf(first).UserID
	assert.Equal(t, firstID, out.User.ID)
	assert.Equal(t, identity.CallerOf(first).SID, out.Session.SID)
	w.nowMs.Add(w.limits.EmailAgainMs)
	later := olderSignsIn(olderFrom(ctx, "another network"), t, s, signupAddress)
	assert.Equal(t, firstID, later.UserID)
	assert.False(t, later.NewAccount)

	// The second cannot have it as well.
	w.nowMs.Add(w.limits.EmailAgainMs)
	_, err = s.UpgradeAnonymousAccount(second, FirstWay{ProofID: olderProof(second, t, s, signupAddress)})
	olderRefused(t, err, connect.CodeAlreadyExists, refusal.ProofNameHeld)
	olderStaysNameless(second, t, w)
	assert.Equal(t, firstID, w.holder(ctx, t, olderAddress(signupAddress)))

	// The third sends two proofs at once and gets one name.
	proofs := []string{olderProof(third, t, s, signupAnother), olderProof(third, t, s, "carol@acme.example")}
	errs := olderTwice(func(i int) error {
		_, err := s.UpgradeAnonymousAccount(third, FirstWay{ProofID: proofs[i]})
		return err
	})
	require.NoError(t, errs[0])
	olderRefused(t, errs[1], connect.CodeFailedPrecondition, refusal.UpgradeNotAnonymous)
	thirdID := identity.CallerOf(third).UserID
	assert.Len(t, w.names(ctx, t, thirdID), 1)

	// Only the one that still has no name goes, once its time is over.
	closed, err := s.SweepAnonymous(ctx)
	require.NoError(t, err)
	assert.Zero(t, closed)
	w.nowMs.Add(w.limits.AnonymousKeptMs + 1)
	closed, err = s.SweepAnonymous(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, closed)
	assert.Equal(t, 2, w.users(ctx, t))
	assert.Equal(t, signupAddress, w.user(ctx, t, firstID).Email)
	assert.False(t, w.user(ctx, t, thirdID).IsAnonymous)
}
