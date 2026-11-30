package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt"
)

const nhiStrangerSID = "stranger-session"

// enrolled gives the fixture's identity two keys, each with a session open.
func (f *nhiFixture) enrolled(t *testing.T) []*nhiKey {
	t.Helper()
	keys := []*nhiKey{newNHIKey(t, true), newNHIKey(t, false)}
	for _, k := range keys {
		f.enroll(t, k)
		f.signIn(t, k)
	}
	return keys
}

// wantKeysEnded fails the test unless every key is revoked as an owner change
// and signs nobody in, and the identity has no session open.
func (f *nhiFixture) wantKeysEnded(t *testing.T, keys []*nhiKey) {
	t.Helper()
	for _, k := range keys {
		stored, err := f.repo.GetNonHumanIdentityKey(f.ctx, k.id)
		require.NoError(t, err)
		assert.Equal(t, NonHumanIdentityKeyOwnerChanged, stored.RevocationReason)
		assert.NotZero(t, stored.RevokedAtMs)
		_, err = f.svc.SignInNonHumanIdentity(f.ctx, f.assertion(t, k, jwt.NonHumanIdentityAssertionType, nil), "203.0.113.5", "runtime/1")
		assert.Error(t, err, "a key the change revoked signs nobody in")
	}
	sessions, err := f.repo.ListNonHumanIdentitySessions(f.ctx, f.identity.ID)
	require.NoError(t, err)
	assert.Empty(t, sessions)
}

// wantRevokedKeysAudited fails the test unless the one success event of type
// names exactly the keys the change revoked.
func (f *nhiFixture) wantRevokedKeysAudited(t *testing.T, event audit.EventType, keys []*nhiKey) {
	t.Helper()
	var want []any
	for _, k := range keys {
		want = append(want, k.id)
	}
	details := f.writer.detailsOf(string(event))
	require.Len(t, details, 1)
	assert.ElementsMatch(t, want, details[0]["revoked_key_ids"])
}

// Accepting a transfer ends the previous owner's keys with it, and the new
// owner enrolls its own.
func TestAcceptNonHumanIdentityTransfer_RevokesTheKeysOfThePreviousOwner(t *testing.T) {
	f := newNHIFixture(t)
	f.session(t, nhiStrangerSID, f.stranger.ID, true)
	keys := f.enrolled(t)

	_, err := f.svc.TransferNonHumanIdentity(f.ctx, f.human(f.owner, nhiOwnerSID), f.identity.ID, f.stranger.ID)
	require.NoError(t, err)
	for _, k := range keys {
		stored, _ := f.repo.GetNonHumanIdentityKey(f.ctx, k.id)
		assert.Zero(t, stored.RevokedAtMs, "an offer changes no owner and ends no key")
	}

	_, err = f.svc.AcceptNonHumanIdentityTransfer(f.ctx, f.human(f.stranger, nhiStrangerSID), f.identity.ID)
	require.NoError(t, err)
	f.wantKeysEnded(t, keys)
	f.wantRevokedKeysAudited(t, audit.EventNonHumanIdentityTransferred, keys)

	_, err = f.svc.AddNonHumanIdentityKey(f.ctx, f.human(f.stranger, nhiStrangerSID), NonHumanIdentityKeyRequest{
		IdentityID: f.identity.ID, Name: "runtime", Algorithm: NonHumanIdentityKeyEdDSA, PublicKey: newNHIKey(t, true).der,
	})
	require.NoError(t, err, "the new owner enrolls its own key")
}

// Declining or cancelling an offer changes no owner and ends no key.
func TestNonHumanIdentityTransfer_DecliningLeavesTheKeys(t *testing.T) {
	f := newNHIFixture(t)
	f.session(t, nhiStrangerSID, f.stranger.ID, true)
	keys := f.enrolled(t)
	_, err := f.svc.TransferNonHumanIdentity(f.ctx, f.human(f.owner, nhiOwnerSID), f.identity.ID, f.stranger.ID)
	require.NoError(t, err)
	_, err = f.svc.DeclineNonHumanIdentityTransfer(f.ctx, f.human(f.stranger, nhiStrangerSID), f.identity.ID)
	require.NoError(t, err)
	for _, k := range keys {
		stored, _ := f.repo.GetNonHumanIdentityKey(f.ctx, k.id)
		assert.Zero(t, stored.RevokedAtMs)
		f.signIn(t, k)
	}
}

// An orphan handed to a new owner at once, by a project admin or by the
// operator, ends the keys of the owner that left.
func TestTransferNonHumanIdentity_OrphanReassignmentRevokesItsKeys(t *testing.T) {
	callers := map[string]func(f *nhiFixture) NonHumanIdentityCaller{
		"a project admin": func(f *nhiFixture) NonHumanIdentityCaller { return f.human(f.admin, nhiAdminSID) },
		"the operator":    func(f *nhiFixture) NonHumanIdentityCaller { return f.operator() },
	}
	for name, caller := range callers {
		t.Run(name, func(t *testing.T) {
			f := newNHIFixture(t)
			keys := f.enrolled(t)
			require.NoError(t, f.repo.DeleteUser(context.Background(), f.owner.ID))

			got, err := f.svc.TransferNonHumanIdentity(f.ctx, caller(f), f.identity.ID, f.stranger.ID)
			require.NoError(t, err)
			assert.Equal(t, f.stranger.ID, got.OwnerUserID)
			f.wantKeysEnded(t, keys)
			f.wantRevokedKeysAudited(t, audit.EventNonHumanIdentityTransferred, keys)
		})
	}
}

// An enrollment the previous owner started before a transfer landed is
// refused as any call its caller has no authority for, audited as an owner
// change, and stores no key.
func TestAddNonHumanIdentityKey_RefusedWhenTheOwnerChangedSinceItWasRead(t *testing.T) {
	f := newNHIFixture(t)
	f.session(t, nhiStrangerSID, f.stranger.ID, true)
	f.repo.nhiBeforeAdd = func() {
		f.repo.nhiBeforeAdd = nil
		_, err := f.svc.TransferNonHumanIdentity(f.ctx, f.human(f.owner, nhiOwnerSID), f.identity.ID, f.stranger.ID)
		require.NoError(t, err)
		_, err = f.svc.AcceptNonHumanIdentityTransfer(f.ctx, f.human(f.stranger, nhiStrangerSID), f.identity.ID)
		require.NoError(t, err)
	}

	_, err := f.svc.AddNonHumanIdentityKey(f.ctx, f.human(f.owner, nhiOwnerSID), NonHumanIdentityKeyRequest{
		IdentityID: f.identity.ID, Name: "runtime", Algorithm: NonHumanIdentityKeyEdDSA, PublicKey: newNHIKey(t, true).der,
	})
	require.ErrorIs(t, err, ErrPermissionDenied)
	assert.Equal(t, errNonHumanIdentityRefused, err, "the answer is the uniform refusal")
	keys, err := f.repo.ListNonHumanIdentityKeys(f.ctx, f.identity.ID)
	require.NoError(t, err)
	assert.Empty(t, keys)
	assert.Equal(t, 1, f.writer.countByEventTypeAndDetail(string(audit.EventNonHumanIdentityKeyAdded), "step", "owner_changed"))
}

// An operator's enrollment is judged the same way: it lands only under the
// owner it was admitted under.
func TestAddNonHumanIdentityKey_OperatorEnrollmentIsRefusedWhenTheOwnerChanged(t *testing.T) {
	f := newNHIFixture(t)
	f.session(t, nhiStrangerSID, f.stranger.ID, true)
	f.repo.nhiBeforeAdd = func() {
		f.repo.nhiBeforeAdd = nil
		_, err := f.svc.TransferNonHumanIdentity(f.ctx, f.human(f.owner, nhiOwnerSID), f.identity.ID, f.stranger.ID)
		require.NoError(t, err)
		_, err = f.svc.AcceptNonHumanIdentityTransfer(f.ctx, f.human(f.stranger, nhiStrangerSID), f.identity.ID)
		require.NoError(t, err)
	}

	_, err := f.svc.AddNonHumanIdentityKey(f.ctx, f.operator(), NonHumanIdentityKeyRequest{
		IdentityID: f.identity.ID, Name: "runtime", Algorithm: NonHumanIdentityKeyEdDSA, PublicKey: newNHIKey(t, true).der,
	})
	require.ErrorIs(t, err, ErrPermissionDenied)
	keys, err := f.repo.ListNonHumanIdentityKeys(f.ctx, f.identity.ID)
	require.NoError(t, err)
	assert.Empty(t, keys)
}
