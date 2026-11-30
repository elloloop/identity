package service

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Red-team check that HOLDS (it passes today and asserts the secure
// behaviour): no merge hands a non-human identity a human's credential or
// session, whichever side of the merge it is on.
//
// A merge moves the retired account's username, password, email, phone and
// linked providers to the survivor. A non-human identity as the survivor
// would come to hold a human's password; a non-human identity as the account
// merged away would hand whatever a corrupt row held to a human and be
// retired as a human is.
func TestRedteamMerge_NoMergeGivesANonHumanIdentityAHumanCredential(t *testing.T) {
	svc, repo, survivor, native, ctx := mergeFixture(t)
	svc.cfg.NonHumanIdentitiesEnabled = true
	identity := seedNonHumanIdentity(repo, survivor.ID)

	// The identity asks to take the human's account in, with the human's
	// username and password in hand.
	merged, err := svc.MergeAccounts(ctx, identity.ID, freshAuth(svc), "bob", accessTestPassword, "203.0.113.10", "runtime", true)
	require.ErrorIs(t, err, ErrMergeRefused, "an identity is no survivor")
	assert.Nil(t, merged)
	stored, err := repo.GetUser(ctx, identity.ID)
	require.NoError(t, err)
	assert.Empty(t, stored.PasswordHash, "the identity holds no password")
	assert.Empty(t, stored.Username, "nor a username")
	assert.Empty(t, stored.Email, "nor an address")
	human, err := repo.GetUser(ctx, native.ID)
	require.NoError(t, err)
	assert.Equal(t, StatusActive, human.Status, "the human is not retired")
	assert.Empty(t, human.MergedIntoUserID)
	assert.NotEmpty(t, human.PasswordHash, "and keeps its password")

	// The store refuses it too, should a caller ever reach it.
	for name, m := range map[string]AccountMerge{
		"identity survives": {SurvivorID: identity.ID, OtherID: native.ID, MoveUsername: true, MovePassword: true, RecoveryEmailsMax: 5, AtMs: svc.nowMs()},
		"identity retired":  {SurvivorID: survivor.ID, OtherID: identity.ID, RecoveryEmailsMax: 5, AtMs: svc.nowMs()},
	} {
		assert.ErrorIs(t, repo.ApplyAccountMerge(ctx, m), ErrMergeConflict, name)
	}

	// A corrupt row: an identity that holds a password. A human who knows it
	// cannot merge the identity away, so nothing it holds reaches the human
	// and it is not retired as a human's account is.
	forceNonHumanIdentity(repo, native, survivor.ID)
	merged, err = svc.MergeAccounts(ctx, survivor.ID, freshAuth(svc), "bob", accessTestPassword, "203.0.113.10", "agent", true)
	require.Error(t, err, "an identity is not merged away")
	assert.Nil(t, merged)
	kept, err := repo.GetUser(ctx, survivor.ID)
	require.NoError(t, err)
	assert.Empty(t, kept.PasswordHash, "the human took no password from the identity")
	assert.Empty(t, kept.Username)
	corrupt, err := repo.GetUser(ctx, native.ID)
	require.NoError(t, err)
	assert.Equal(t, StatusActive, corrupt.Status)
	assert.Empty(t, corrupt.MergedIntoUserID)

	// And no session came of any of it.
	repo.mu.Lock()
	sessions, refresh := len(repo.sessions), len(repo.refreshTokens)
	repo.mu.Unlock()
	assert.Zero(t, sessions, "no session was opened")
	assert.Zero(t, refresh, "no refresh token was issued")
}
