package service

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/jwt"
)

// charged is how many attempts the fixture's identity has spent of its limit.
func (f *nhiFixture) charged() int {
	return f.limiter.seen[nhiTestProject+"\x00"+f.identity.ID]
}

func (f *nhiFixture) signInWith(compact string) (*NonHumanIdentityToken, error) {
	return f.svc.SignInNonHumanIdentity(f.ctx, compact, "203.0.113.5", "runtime/1")
}

// Only an assertion the store accepts spends the identity's budget: one that
// anyone saw once (expired, already used, or signed by a key since revoked)
// can be replayed without end and never locks the identity itself out.
func TestNonHumanIdentitySignIn_OnlyAcceptedAssertionsSpendTheBudget(t *testing.T) {
	f := newNHIFixture(t)
	f.limiter.max = 2
	k := newNHIKey(t, false)
	f.enroll(t, k)

	expired := f.assertion(t, k, jwt.NonHumanIdentityAssertionType, func(a *jwt.NonHumanIdentityAssertion) {
		a.IssuedAt, a.ExpiresAt = f.now.Add(-2*time.Minute).Unix(), f.now.Add(-time.Minute).Unix()
	})
	for range 10 {
		_, err := f.signInWith(expired)
		require.ErrorIs(t, err, ErrNonHumanIdentityAssertionRefused)
	}
	assert.Equal(t, 10, f.refusals(string(NonHumanIdentityRefusedOutsideWindow)))
	assert.Zero(t, f.charged(), "an expired assertion spends nothing")

	used := f.assertion(t, k, jwt.NonHumanIdentityAssertionType, nil)
	_, err := f.signInWith(used)
	require.NoError(t, err)
	for range 10 {
		_, err = f.signInWith(used)
		require.ErrorIs(t, err, ErrNonHumanIdentityAssertionRefused)
	}
	assert.Equal(t, 10, f.refusals(string(NonHumanIdentityRefusedReplayed)))
	assert.Equal(t, 1, f.charged(), "a replay spends nothing; the one accepted use did")

	revoked := newNHIKey(t, true)
	f.enroll(t, revoked)
	stale := f.assertion(t, revoked, jwt.NonHumanIdentityAssertionType, nil)
	_, err = f.repo.RevokeNonHumanIdentityKey(f.ctx, f.identity.ID, revoked.id, NonHumanIdentityKeyCompromised)
	require.NoError(t, err)
	for range 10 {
		_, err = f.signInWith(stale)
		require.ErrorIs(t, err, ErrNonHumanIdentityAssertionRefused)
	}
	assert.Equal(t, 10, f.refusals(string(NonHumanIdentityRefusedKeyStopped)))
	assert.Equal(t, 1, f.charged(), "a revoked key's assertion spends nothing")

	f.signIn(t, k)
	assert.Equal(t, 2, f.charged())
}

// A holder that signs fresh assertions faster than its limit is still held
// to it: past the limit it gets no session, and the assertion it spent stays
// spent, so the same assertion is not good again once the window turns.
func TestNonHumanIdentitySignIn_FreshAssertionsPastTheLimitAreRefused(t *testing.T) {
	f := newNHIFixture(t)
	f.limiter.max = 3
	k := newNHIKey(t, false)
	f.enroll(t, k)
	for range 3 {
		f.signIn(t, k)
	}
	over := f.assertion(t, k, jwt.NonHumanIdentityAssertionType, nil)
	_, err := f.signInWith(over)
	require.ErrorIs(t, err, ErrNonHumanIdentityRateLimited)
	assert.Equal(t, 1, f.refusals(string(refusal.RateLimited)))
	sessions, err := f.repo.ListNonHumanIdentitySessions(f.ctx, f.identity.ID)
	require.NoError(t, err)
	assert.Len(t, sessions, 3, "past the limit no session opens")

	f.limiter.seen = map[string]int{}
	_, err = f.signInWith(over)
	require.ErrorIs(t, err, ErrNonHumanIdentityAssertionRefused, "the refused assertion's one-time id was spent")
	assert.Equal(t, 1, f.refusals(string(NonHumanIdentityRefusedReplayed)))
}

// Renewal follows the same order: a replayed renewal spends nothing, a fresh
// one is charged, and past the limit the session is not renewed.
func TestNonHumanIdentityRenewal_OnlyAcceptedAssertionsSpendTheBudget(t *testing.T) {
	f := newNHIFixture(t)
	f.limiter.max = 3
	k := newNHIKey(t, false)
	f.enroll(t, k)
	token := f.signIn(t, k)
	renewal := func() string {
		return f.assertion(t, k, jwt.NonHumanIdentityAssertionType, func(a *jwt.NonHumanIdentityAssertion) { a.SessionID = token.Session.SID })
	}
	used := renewal()
	_, err := f.svc.RenewNonHumanIdentitySession(f.ctx, used, "", "")
	require.NoError(t, err)
	for range 10 {
		_, err = f.svc.RenewNonHumanIdentitySession(f.ctx, used, "", "")
		require.ErrorIs(t, err, ErrNonHumanIdentityAssertionRefused)
	}
	assert.Equal(t, 2, f.charged(), "the sign-in and the one renewal; no replay")

	_, err = f.svc.RenewNonHumanIdentitySession(f.ctx, renewal(), "", "")
	require.NoError(t, err)
	_, err = f.svc.RenewNonHumanIdentitySession(f.ctx, renewal(), "", "")
	require.ErrorIs(t, err, ErrNonHumanIdentityRateLimited)
}

// A rotation is charged only once the store has ruled out every refusal, and
// refused past the limit with nothing written: no key added and its one-time
// id unspent. A replayed rotation assertion never reaches the limit.
func TestNonHumanIdentityRotation_ChargedOnlyWhenItWouldBeAccepted(t *testing.T) {
	f := newNHIFixture(t)
	k := newNHIKey(t, false)
	f.enroll(t, k)
	next := newNHIKey(t, true)
	rotation := f.assertion(t, k, jwt.NonHumanIdentityRotationType, func(a *jwt.NonHumanIdentityAssertion) {
		a.NewKey = &jwt.NonHumanIdentityNewKey{Name: "next", Algorithm: next.alg, PublicKey: next.der}
	})

	f.limiter.max = 0
	_, err := f.svc.RotateNonHumanIdentityKey(f.ctx, rotation, "", "")
	require.ErrorIs(t, err, ErrNonHumanIdentityRateLimited)
	assert.Equal(t, 1, f.refusals(string(refusal.RateLimited)))
	keys, err := f.repo.ListNonHumanIdentityKeys(f.ctx, f.identity.ID)
	require.NoError(t, err)
	assert.Len(t, keys, 1, "a rotation refused at the limit adds no key")

	f.limiter.max, f.limiter.seen = 1000, map[string]int{}
	_, err = f.svc.RotateNonHumanIdentityKey(f.ctx, rotation, "", "")
	require.NoError(t, err, "the refused rotation spent no one-time id")
	assert.Equal(t, 1, f.charged())
	for range 5 {
		_, err = f.svc.RotateNonHumanIdentityKey(f.ctx, rotation, "", "")
		require.ErrorIs(t, err, ErrNonHumanIdentityAssertionRefused)
	}
	assert.Equal(t, 1, f.charged(), "a replayed rotation spends nothing")
}
