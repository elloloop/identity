package sqlite

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// assertionFixture is a project with one active owner, one non-human identity
// of theirs and one working key of that identity.
type assertionFixture struct {
	repo     *sqliteRepository
	ownerID  string
	identity string
	keyID    string
}

func newAssertionFixture(t *testing.T, project string) assertionFixture {
	t.Helper()
	ctx := context.Background()
	repo := newTestRepo(t, project)
	owner, err := repo.CreateUser(ctx, &service.User{Status: service.StatusActive, Role: service.RoleMember})
	require.NoError(t, err)
	identity, _, err := repo.CreateNonHumanIdentity(ctx, service.NonHumanIdentityCreation{
		CallerID: owner, RequestID: "request-1", Fingerprint: strings.Repeat("a", 64), OwnerLimit: 5,
		NonHumanIdentity: &service.User{Kind: service.UserKindNonHuman, OwnerUserID: owner, Status: service.StatusActive, Role: service.RoleMember},
	})
	require.NoError(t, err)
	f := assertionFixture{repo: repo, ownerID: owner, identity: identity.ID, keyID: "key-1"}
	f.addKey(t, f.keyID, "public-key-1")
	return f
}

func (f assertionFixture) newKey(id, public string) *service.NonHumanIdentityKey {
	return &service.NonHumanIdentityKey{ID: id, IdentityID: f.identity, Name: "ci", Algorithm: service.NonHumanIdentityKeyEdDSA, PublicKey: []byte(public), CreatedBy: f.identity}
}

func (f assertionFixture) addKey(t *testing.T, id, public string) *service.NonHumanIdentityKey {
	t.Helper()
	key, err := f.repo.AddNonHumanIdentityKey(context.Background(), f.newKey(id, public), f.ownerID, time.Hour)
	require.NoError(t, err)
	return key
}

// use is an assertion with a window around the present, as a client signs one.
func (f assertionFixture) use(keyID, jwtID string) service.NonHumanIdentityAssertionUse {
	now := time.Now().UnixMilli()
	return service.NonHumanIdentityAssertionUse{IdentityID: f.identity, KeyID: keyID, JWTID: jwtID, NotBeforeMs: now - 1000, ExpiresAtMs: now + time.Minute.Milliseconds()}
}

// An assertion is accepted once; every refusal names the first cause that
// holds, so an audit log says why a sign-in failed while the caller is told
// only that it did.
func TestUseNonHumanIdentityAssertion_NamesWhyItRefuses(t *testing.T) {
	ctx := context.Background()
	f := newAssertionFixture(t, "assertions")
	other := f.addKey(t, "key-2", "public-key-2")

	accepted := f.use(f.keyID, "jti-1")
	refusal, err := f.repo.UseNonHumanIdentityAssertion(ctx, accepted)
	require.NoError(t, err)
	assert.Equal(t, service.NonHumanIdentityAccepted, refusal)

	refusal, err = f.repo.UseNonHumanIdentityAssertion(ctx, accepted)
	require.NoError(t, err)
	assert.Equal(t, service.NonHumanIdentityRefusedReplayed, refusal, "the same assertion twice")

	unknown := f.use("no-such-key", "jti-2")
	refusal, err = f.repo.UseNonHumanIdentityAssertion(ctx, unknown)
	require.NoError(t, err)
	assert.Equal(t, service.NonHumanIdentityRefusedKeyUnknown, refusal)

	wrongIdentity := f.use(f.keyID, "jti-3")
	wrongIdentity.IdentityID = "another-identity"
	refusal, err = f.repo.UseNonHumanIdentityAssertion(ctx, wrongIdentity)
	require.NoError(t, err)
	assert.Equal(t, service.NonHumanIdentityRefusedKeyUnknown, refusal, "a key belongs to one identity")

	early := f.use(f.keyID, "jti-4")
	early.NotBeforeMs = time.Now().Add(time.Hour).UnixMilli()
	early.ExpiresAtMs = early.NotBeforeMs + time.Minute.Milliseconds()
	refusal, err = f.repo.UseNonHumanIdentityAssertion(ctx, early)
	require.NoError(t, err)
	assert.Equal(t, service.NonHumanIdentityRefusedOutsideWindow, refusal, "not valid yet")

	expired := f.use(f.keyID, "jti-5")
	expired.NotBeforeMs = time.Now().Add(-time.Hour).UnixMilli()
	expired.ExpiresAtMs = expired.NotBeforeMs + time.Minute.Milliseconds()
	refusal, err = f.repo.UseNonHumanIdentityAssertion(ctx, expired)
	require.NoError(t, err)
	assert.Equal(t, service.NonHumanIdentityRefusedOutsideWindow, refusal, "already expired")

	revoked, err := f.repo.RevokeNonHumanIdentityKey(ctx, f.identity, other.ID, service.NonHumanIdentityKeyCompromised)
	require.NoError(t, err)
	require.True(t, revoked.Changed)
	refusal, err = f.repo.UseNonHumanIdentityAssertion(ctx, f.use(other.ID, "jti-6"))
	require.NoError(t, err)
	assert.Equal(t, service.NonHumanIdentityRefusedKeyStopped, refusal, "a revoked key signs nothing")

	_, err = f.repo.db.Exec(ctx, `UPDATE users SET status=$2 WHERE project_id=$1 AND id=$3`, "assertions", service.StatusPendingDeletion, f.identity)
	require.NoError(t, err)
	refusal, err = f.repo.UseNonHumanIdentityAssertion(ctx, f.use(f.keyID, "jti-7"))
	require.NoError(t, err)
	assert.Equal(t, service.NonHumanIdentityRefusedIdentityInactive, refusal, "an identity that is not active cannot sign in with a working key")
}

// An accepted assertion is the identity's activity: the key's last use and
// the identity's last activity move to it, and a refused one moves neither.
func TestUseNonHumanIdentityAssertion_RecordsOnlyAcceptedUse(t *testing.T) {
	ctx := context.Background()
	f := newAssertionFixture(t, "assertion-activity")

	refused := f.use("no-such-key", "jti-refused")
	_, err := f.repo.UseNonHumanIdentityAssertion(ctx, refused)
	require.NoError(t, err)
	states, err := f.repo.GetNonHumanIdentityStates(ctx, []string{f.identity})
	require.NoError(t, err)
	assert.Zero(t, states[f.identity].LastActiveAtMs, "a refused assertion is no activity")

	before := time.Now().UnixMilli()
	refusal, err := f.repo.UseNonHumanIdentityAssertion(ctx, f.use(f.keyID, "jti-accepted"))
	require.NoError(t, err)
	require.Equal(t, service.NonHumanIdentityAccepted, refusal)
	states, err = f.repo.GetNonHumanIdentityStates(ctx, []string{f.identity})
	require.NoError(t, err)
	assert.GreaterOrEqual(t, states[f.identity].LastActiveAtMs, before)
	key, err := f.repo.GetNonHumanIdentityKey(ctx, f.keyID)
	require.NoError(t, err)
	require.NotNil(t, key)
	assert.GreaterOrEqual(t, key.LastUsedAtMs, before)
}

// A key signing itself out for a new one: it works at once, the old one runs
// out after the overlap, and no one may rotate again within the interval.
func TestRotateNonHumanIdentityKey_ReplacesTheSigningKey(t *testing.T) {
	ctx := context.Background()
	f := newAssertionFixture(t, "rotation")

	rotation := func(jwtID string, next *service.NonHumanIdentityKey) service.NonHumanIdentityKeyRotation {
		return service.NonHumanIdentityKeyRotation{Use: f.use(f.keyID, jwtID), Next: next, Lifetime: 2 * time.Hour, Overlap: time.Minute}
	}

	rotated, refusal, err := f.repo.RotateNonHumanIdentityKey(ctx, rotation("jti-1", f.newKey("key-next", "public-key-next")))
	require.NoError(t, err)
	require.Equal(t, service.NonHumanIdentityAccepted, refusal)
	require.NotNil(t, rotated)
	assert.Equal(t, "key-next", rotated.Next.ID)
	assert.Equal(t, f.keyID, rotated.Previous.ID)
	assert.LessOrEqual(t, rotated.Previous.ExpiresAtMs, time.Now().Add(time.Minute).UnixMilli()+1000, "the old key stops after the overlap")
	assert.Greater(t, rotated.Next.ExpiresAtMs, rotated.Previous.ExpiresAtMs)

	_, refusal, err = f.repo.RotateNonHumanIdentityKey(ctx, rotation("jti-2", f.newKey("key-again", "public-key-again")))
	require.NoError(t, err)
	assert.Equal(t, service.NonHumanIdentityRefusedRotatedRecently, refusal)

	// A refused assertion is a refused rotation, with nothing added.
	_, refusal, err = f.repo.RotateNonHumanIdentityKey(ctx, service.NonHumanIdentityKeyRotation{Use: f.use("no-such-key", "jti-3"), Next: f.newKey("key-x", "public-key-x"), Lifetime: time.Hour})
	require.NoError(t, err)
	assert.Equal(t, service.NonHumanIdentityRefusedKeyUnknown, refusal)
	key, err := f.repo.GetNonHumanIdentityKey(ctx, "key-x")
	require.NoError(t, err)
	assert.Nil(t, key)

	// A rotation that is not the identity's own is refused before anything is read.
	foreign := f.newKey("key-foreign", "public-key-foreign")
	foreign.CreatedBy = "someone-else"
	_, _, err = f.repo.RotateNonHumanIdentityKey(ctx, rotation("jti-4", foreign))
	assert.ErrorIs(t, err, service.ErrInvalidArgument)
}

// A rotation cannot take a public key the project already holds, and cannot
// pass the limit of working keys; neither leaves the old key shortened.
func TestRotateNonHumanIdentityKey_RefusesAHeldKeyAndTheLimit(t *testing.T) {
	ctx := context.Background()
	f := newAssertionFixture(t, "rotation-limits")

	_, refusal, err := f.repo.RotateNonHumanIdentityKey(ctx, service.NonHumanIdentityKeyRotation{Use: f.use(f.keyID, "jti-1"), Next: f.newKey("key-copy", "public-key-1"), Lifetime: time.Hour, Overlap: time.Minute})
	require.NoError(t, err)
	assert.Equal(t, service.NonHumanIdentityRefusedKeyExists, refusal, "the same public key twice")
	previous, err := f.repo.GetNonHumanIdentityKey(ctx, f.keyID)
	require.NoError(t, err)
	assert.Greater(t, previous.ExpiresAtMs, time.Now().Add(30*time.Minute).UnixMilli(), "a refused rotation leaves the key as it was")

	for i := 1; i < service.MaxActiveNonHumanIdentityKeys; i++ {
		f.addKey(t, "filler-"+string(rune('a'+i)), "filler-public-"+string(rune('a'+i)))
	}
	_, refusal, err = f.repo.RotateNonHumanIdentityKey(ctx, service.NonHumanIdentityKeyRotation{Use: f.use(f.keyID, "jti-2"), Next: f.newKey("key-over", "public-key-over"), Lifetime: time.Hour, Overlap: time.Minute})
	require.NoError(t, err)
	assert.Equal(t, service.NonHumanIdentityRefusedKeyLimit, refusal)
}

// Keys: the shared argument checks, an identity that is not an account, the
// limit, and a revocation that keeps the first reason.
func TestNonHumanIdentityKeys_Refusals(t *testing.T) {
	ctx := context.Background()
	f := newAssertionFixture(t, "keys")

	_, err := f.repo.AddNonHumanIdentityKey(ctx, &service.NonHumanIdentityKey{ID: "key-bad", IdentityID: f.identity, Algorithm: "RS256", PublicKey: []byte("x")}, f.ownerID, time.Hour)
	assert.ErrorIs(t, err, service.ErrInvalidArgument, "an algorithm that is not offered")

	stranger := f.newKey("key-stranger", "public-key-stranger")
	stranger.IdentityID = "no-such-identity"
	_, err = f.repo.AddNonHumanIdentityKey(ctx, stranger, f.ownerID, time.Hour)
	assert.ErrorIs(t, err, service.ErrNotFound, "an identity that is not an account of the project")

	_, err = f.repo.AddNonHumanIdentityKey(ctx, f.newKey("key-dup", "public-key-1"), f.ownerID, time.Hour)
	assert.ErrorIs(t, err, service.ErrAlreadyExists, "a public key the project holds")

	_, err = f.repo.RevokeNonHumanIdentityKey(ctx, f.identity, f.keyID, "")
	assert.ErrorIs(t, err, service.ErrInvalidArgument, "a revocation says why")
	_, err = f.repo.RevokeNonHumanIdentityKey(ctx, f.identity, "no-such-key", service.NonHumanIdentityKeyRevoked)
	assert.ErrorIs(t, err, service.ErrNotFound)
	_, err = f.repo.RevokeNonHumanIdentityKey(ctx, "another-identity", f.keyID, service.NonHumanIdentityKeyRevoked)
	assert.ErrorIs(t, err, service.ErrNotFound, "an identity revokes only its own keys")

	first, err := f.repo.RevokeNonHumanIdentityKey(ctx, f.identity, f.keyID, service.NonHumanIdentityKeyCompromised)
	require.NoError(t, err)
	assert.True(t, first.Changed)
	again, err := f.repo.RevokeNonHumanIdentityKey(ctx, f.identity, f.keyID, service.NonHumanIdentityKeyRevoked)
	require.NoError(t, err)
	assert.False(t, again.Changed, "a key that has stopped keeps its time and reason")
	assert.Equal(t, first.Key.RevocationReason, again.Key.RevocationReason)

	for i := 0; i < service.MaxActiveNonHumanIdentityKeys; i++ {
		_, err = f.repo.AddNonHumanIdentityKey(ctx, f.newKey("limit-"+string(rune('a'+i)), "limit-public-"+string(rune('a'+i))), f.ownerID, time.Hour)
		require.NoError(t, err, "a revoked key does not count toward the limit")
	}
	_, err = f.repo.AddNonHumanIdentityKey(ctx, f.newKey("key-over", "public-key-over"), f.ownerID, time.Hour)
	assert.ErrorIs(t, err, service.ErrNonHumanIdentityKeyLimit)
}
