package service

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/audit"
)

// Reactivating a human flips its status and nothing else: it mails no link,
// issues no token and sets no password, so a non-human identity that acts as
// an admin may do it, and nothing anyone could sign in with comes of it.
func TestNonHumanAdmin_ReactivatingAHumanHandsBackNoCredential(t *testing.T) {
	f := newNonHumanAdminFixture(t)
	before := len(f.db.nodes)
	for _, caller := range []string{nhAdminHuman, nhAdminBot} {
		require.NoError(t, f.admin.DeactivateUser(f.project, nhAdminHuman, nhAdminAlice, "drill"))
		require.NoError(t, f.admin.ReactivateUser(f.project, caller, SessionSignIn{}, nhAdminAlice), caller)
		assert.Equal(t, StatusActive, f.db.nodes[nhAdminAlice].Payload[ufStatus])
	}
	assert.Empty(t, f.mailer.sent, "no link, code or password was mailed")
	assert.Len(t, f.db.nodes, before, "no invitation or token was written")
	assert.Empty(t, f.db.nodes[nhAdminAlice].Payload[ufPasswordHash], "no password was set")
	assert.Zero(t, f.writer.countByEventType(string(audit.EventTenantAdminRefused)))
	assert.Zero(t, f.writer.countByEventType(string(audit.EventAdminResetPassword)))
}

// Reactivating an identity takes its own controls (ReactivateNonHumanIdentity:
// the reach rule, its audit and its owner's notice): the generic call leaves
// it deactivated, whoever asks.
func TestNonHumanAdmin_ReactivatingAnIdentityGoesThroughItsControls(t *testing.T) {
	f := newNonHumanAdminFixture(t)
	f.db.mu.Lock()
	f.db.nodes[nhAdminIdent].Payload[ufStatus] = StatusDeactivated
	f.db.mu.Unlock()

	err := f.admin.ReactivateUser(f.project, nhAdminHuman, SessionSignIn{}, nhAdminIdent)
	assert.ErrorIs(t, err, ErrUseNonHumanIdentityControls)
	err = f.admin.ReactivateUser(f.project, nhAdminBot, SessionSignIn{}, nhAdminIdent)
	assert.ErrorIs(t, err, ErrPermissionDenied)

	assert.Equal(t, StatusDeactivated, f.db.nodes[nhAdminIdent].Payload[ufStatus])
	assert.Zero(t, f.writer.countByEventType(string(audit.EventUserReactivated)))
	all, matching := f.refusals(nhAdminBot, nhAdminIdent, string(refusal.NonHumanTarget))
	assert.Equal(t, 1, all)
	assert.Equal(t, all, matching)
}

// No merge takes a non-human identity on either side, whoever asks, and the
// refusal is audited and changes nothing. A human admin is told it is a merge
// that cannot be; an identity merges nothing at all, and is refused as a
// caller before any account is read.
func TestNonHumanAdmin_NoMergeInvolvesANonHumanIdentity(t *testing.T) {
	f := newNonHumanAdminFixture(t)
	bob, carol := seedUser(f.repo, "bob@example.test", "", StatusActive), seedUser(f.repo, "carol@example.test", "", StatusActive)
	merge := func(caller, survivor, other string) error {
		_, err := f.admin.MergeUsers(f.project, caller, SessionSignIn{}, survivor, other, false)
		return err
	}
	merged := string(audit.EventAccountMerged)

	sides := map[string][2]string{
		"identity merged away": {bob.ID, nhAdminIdent},
		"identity as survivor": {nhAdminIdent, bob.ID},
		"two identities":       {nhAdminBot, nhAdminIdent},
		"an admin identity":    {bob.ID, nhAdminBot},
	}
	for name, ids := range sides {
		err := merge(nhAdminHuman, ids[0], ids[1])
		require.ErrorIs(t, err, ErrMergeRefused, "human admin: "+name)
		require.ErrorIs(t, err, errNonHumanIdentityMerge, "human admin: "+name)
	}
	assert.Equal(t, len(sides), f.writer.countByEventTypeAndDetail(merged, "reason", refusalNonHumanMerge), "each refusal is audited")

	f.repo.mu.Lock()
	f.repo.users[nhAdminIdent].Status = StatusDeactivated
	f.repo.mu.Unlock()
	require.ErrorIs(t, merge(nhAdminHuman, bob.ID, nhAdminIdent), errNonHumanIdentityMerge, "a deactivated identity is refused as an identity")

	for name, ids := range map[string][2]string{
		"two people":           {bob.ID, carol.ID},
		"identity merged away": {bob.ID, nhAdminIdent},
		"identity as survivor": {nhAdminIdent, bob.ID},
	} {
		assert.ErrorIs(t, merge(nhAdminBot, ids[0], ids[1]), ErrPermissionDenied, "identity caller: "+name)
	}
	all, matching := f.refusals(nhAdminBot, nhAdminBot, string(refusal.NonHumanCredential))
	assert.Equal(t, 3, all, "an identity merges nothing, and each refusal is audited")
	assert.Equal(t, all, matching)

	assert.Equal(t, len(sides)+1, f.writer.countByEventType(merged), "no merge succeeded")
	for _, id := range []string{bob.ID, carol.ID} {
		kept, err := f.repo.GetUser(f.project, id)
		require.NoError(t, err)
		assert.Equal(t, StatusActive, kept.Status, "nothing was retired")
		assert.Empty(t, kept.MergedIntoUserID)
	}
	assert.Equal(t, nhAdminHuman, f.repo.users[nhAdminIdent].OwnerUserID)
}

// Merging two people moves the retired human's identities to the survivor
// and leaves them active, but the keys the retired human enrolled stop with
// the move, as with any other ownership change. The retired human's own
// sessions end.
func TestNonHumanAdmin_MergingAnOwnerMovesItsIdentitiesAndEndsTheirKeys(t *testing.T) {
	f := newNonHumanAdminFixture(t)
	survivor, retired := seedUser(f.repo, "bob@example.test", "", StatusActive), seedUser(f.repo, "carol@example.test", "", StatusActive)
	f.repo.mu.Lock()
	f.repo.users[nhAdminIdent].OwnerUserID = retired.ID
	f.repo.mu.Unlock()
	_, err := f.repo.CreateSession(f.project, &SessionRecord{SID: "human-session", UserID: retired.ID, CreatedAtMs: 1})
	require.NoError(t, err)
	key, err := f.repo.AddNonHumanIdentityKey(f.project, &NonHumanIdentityKey{
		ID: "key-1", IdentityID: nhAdminIdent, Name: "runtime", Algorithm: NonHumanIdentityKeyEdDSA,
		PublicKey: newNHIKey(t, true).der, CreatedBy: retired.ID,
	}, retired.ID, time.Hour)
	require.NoError(t, err)

	_, err = f.admin.MergeUsers(f.project, nhAdminHuman, SessionSignIn{}, survivor.ID, retired.ID, false)
	require.NoError(t, err)

	identity, err := f.repo.GetUser(f.project, nhAdminIdent)
	require.NoError(t, err)
	assert.Equal(t, survivor.ID, identity.OwnerUserID, "the survivor owns what the retired human owned")
	assert.Equal(t, StatusActive, identity.Status)
	stored, err := f.repo.GetNonHumanIdentityKey(f.project, key.ID)
	require.NoError(t, err)
	assert.Equal(t, NonHumanIdentityKeyOwnerChanged, stored.RevocationReason, "the survivor enrolls its own keys")
	session, err := f.repo.GetSessionBySid(f.project, "human-session")
	require.NoError(t, err)
	assert.NotZero(t, session.RevokedAtMs, "the retired human's sessions end")
}
