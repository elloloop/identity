package conformance

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/elloloop/identity/internal/service"
)

// ownerChangeRounds is how many times a race between an ownership change and
// an enrollment is run: one round proves little about an interleaving.
const ownerChangeRounds = 25

// runNonHumanIdentityOwnerChangeConformance holds every driver to what an
// ownership change does to the identity's credentials (ADR-0025): the
// previous owner's keys stop in the same step as the owner changes, and a key
// enrolled under an owner the identity no longer has is refused.
//
//   - an accepted transfer, an orphan's reassignment and a merge that moves
//     the identity to the surviving account each revoke every working key
//     with service.NonHumanIdentityKeyOwnerChanged, end the sessions those
//     keys opened, and leave keys that had stopped as they were;
//   - an offer, a declined or cancelled one and a write the store refuses
//     change no owner and revoke nothing;
//   - an enrollment made under an owner the identity no longer has is
//     refused with service.ErrNonHumanIdentityOwnerChanged, whichever caller
//     it is; one under the owner it has is stored;
//   - a key the change revoked cannot sign, rotate or open a session;
//   - however an enrollment and a change interleave, no key that works after
//     the change was enrolled under the previous owner.
func runNonHumanIdentityOwnerChangeConformance(t *testing.T, driver Driver) {
	t.Helper()

	// wantOwnerChanged fails the case unless every key of ids is revoked with
	// the owner-change reason at a time near the store's clock.
	wantOwnerChanged := func(e *nonHumanEnv, ids ...string) {
		e.t.Helper()
		for _, id := range ids {
			key := e.key(id)
			if key == nil || key.RevocationReason != service.NonHumanIdentityKeyOwnerChanged {
				e.t.Fatalf("key %q = %+v, want revoked as %q", id, key, service.NonHumanIdentityKeyOwnerChanged)
			}
			e.near("key revoked at", key.RevokedAtMs, e.now())
		}
	}
	wantWorking := func(e *nonHumanEnv, ids ...string) {
		e.t.Helper()
		for _, id := range ids {
			if key := e.key(id); key == nil || key.RevokedAtMs != 0 || key.RevocationReason != "" {
				e.t.Fatalf("key %q = %+v, want it left working", id, key)
			}
		}
	}
	// identityWithKeys is an identity of owner with two working keys, a
	// session open on each and a key revoked as compromised before.
	type fixture struct {
		id          string
		keys        []string
		compromised string
	}
	identityWithKeys := func(e *nonHumanEnv, owner string) fixture {
		e.t.Helper()
		id := e.nonHumanIdentity(owner)
		gone := e.addKey(id, time.Hour)
		if _, err := e.store.RevokeNonHumanIdentityKey(e.ctx, id, gone.ID, service.NonHumanIdentityKeyCompromised); err != nil {
			e.t.Fatalf("RevokeNonHumanIdentityKey: %v", err)
		}
		first, second := e.addKey(id, time.Hour), e.addKey(id, 24*time.Hour)
		e.createSession(id, first.ID, "sid-"+first.ID, service.NonHumanIdentitySessionLimits{})
		e.createSession(id, second.ID, "sid-"+second.ID, service.NonHumanIdentitySessionLimits{})
		keys := []string{first.ID, second.ID}
		slices.Sort(keys)
		return fixture{id: id, keys: keys, compromised: gone.ID}
	}
	// wantOwnerChangeEffects fails the case unless the change revoked what the
	// contract says: the working keys, not the one already revoked, and the
	// sessions the keys opened.
	wantOwnerChangeEffects := func(e *nonHumanEnv, f fixture, returned []string) {
		e.t.Helper()
		if !slices.Equal(returned, f.keys) {
			e.t.Fatalf("revoked ids = %v, want the working keys %v ascending", returned, f.keys)
		}
		wantOwnerChanged(e, f.keys...)
		if key := e.key(f.compromised); key.RevocationReason != service.NonHumanIdentityKeyCompromised {
			e.t.Fatalf("the key revoked before = %+v, want its reason kept", key)
		}
		for _, id := range f.keys {
			e.wantSessionRevoked("sid-"+id, true)
		}
		if sessions, err := e.store.ListNonHumanIdentitySessions(e.ctx, f.id); err != nil || len(sessions) != 0 {
			e.t.Fatalf("sessions after the change = (%v, %v), want none", sessions, err)
		}
	}

	t.Run("NonHumanIdentityOwnerChange_AcceptedTransferRevokesEveryWorkingKey", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		owner, heir := e.human(), e.human()
		f := identityWithKeys(e, owner)
		bystander := identityWithKeys(e, owner)
		if ok, revoked, err := e.repo.SetNonHumanIdentityOwnership(e.ctx, f.id, owner, owner, heir, e.now()); err != nil || !ok || len(revoked) != 0 {
			t.Fatalf("SetNonHumanIdentityOwnership(offer) = (%v, %v, %v), want an offer that revokes nothing", ok, revoked, err)
		}
		wantWorking(e, f.keys...)
		ok, revoked, err := e.repo.SettleNonHumanIdentityTransfer(e.ctx, f.id, heir, true, e.now())
		if err != nil || !ok {
			t.Fatalf("SettleNonHumanIdentityTransfer(accept) = (%v, %v, %v)", ok, revoked, err)
		}
		wantOwnerChangeEffects(e, f, revoked)
		wantWorking(e, bystander.keys...)
		if u := e.user(f.id); u.OwnerUserID != heir {
			t.Fatalf("OwnerUserID = %q, want %q", u.OwnerUserID, heir)
		}
		if n := e.workingKeys(f.id); n != 0 {
			t.Fatalf("%d keys work after the transfer, want none", n)
		}
	})

	t.Run("NonHumanIdentityOwnerChange_DecliningOrCancellingRevokesNothing", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		owner, heir := e.human(), e.human()
		f := identityWithKeys(e, owner)
		if ok, _, err := e.repo.SetNonHumanIdentityOwnership(e.ctx, f.id, owner, owner, heir, e.now()); err != nil || !ok {
			t.Fatalf("SetNonHumanIdentityOwnership(offer) = (%v, %v)", ok, err)
		}
		ok, revoked, err := e.repo.SettleNonHumanIdentityTransfer(e.ctx, f.id, heir, false, e.now())
		if err != nil || !ok || len(revoked) != 0 {
			t.Fatalf("SettleNonHumanIdentityTransfer(decline) = (%v, %v, %v), want nothing revoked", ok, revoked, err)
		}
		// A write the store refuses changes nothing either.
		if ok, revoked, err = e.repo.SettleNonHumanIdentityTransfer(e.ctx, f.id, heir, true, e.now()); err != nil || ok || len(revoked) != 0 {
			t.Fatalf("SettleNonHumanIdentityTransfer(no offer) = (%v, %v, %v), want a refusal", ok, revoked, err)
		}
		if ok, revoked, err = e.repo.SetNonHumanIdentityOwnership(e.ctx, f.id, heir, heir, "", e.now()); err != nil || ok || len(revoked) != 0 {
			t.Fatalf("SetNonHumanIdentityOwnership(wrong owner) = (%v, %v, %v), want a refusal", ok, revoked, err)
		}
		wantWorking(e, f.keys...)
		if sessions, err := e.store.ListNonHumanIdentitySessions(e.ctx, f.id); err != nil || len(sessions) != len(f.keys) {
			t.Fatalf("sessions = (%v, %v), want both left open", sessions, err)
		}
	})

	t.Run("NonHumanIdentityOwnerChange_ReassigningAnOrphanRevokesEveryWorkingKey", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		leaver, heir := e.human(), e.human()
		f := identityWithKeys(e, leaver)
		if err := e.repo.DeleteUser(e.ctx, leaver); err != nil {
			t.Fatalf("DeleteUser(owner): %v", err)
		}
		ok, revoked, err := e.repo.SetNonHumanIdentityOwnership(e.ctx, f.id, leaver, heir, "", e.now())
		if err != nil || !ok {
			t.Fatalf("SetNonHumanIdentityOwnership(reassign) = (%v, %v, %v)", ok, revoked, err)
		}
		wantOwnerChangeEffects(e, f, revoked)
	})

	t.Run("NonHumanIdentityOwnerChange_AMergeRevokesTheKeysOfTheIdentitiesItMoves", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		survivor, retired := e.human(), e.human()
		f := identityWithKeys(e, retired)
		kept := identityWithKeys(e, survivor)
		if err := e.repo.ApplyAccountMerge(e.ctx, service.AccountMerge{SurvivorID: survivor, OtherID: retired, NonHumanIdentitiesMax: mergeNonHumanIdentityCap, AtMs: e.now()}); err != nil {
			t.Fatalf("ApplyAccountMerge: %v", err)
		}
		if u := e.user(f.id); u.OwnerUserID != survivor {
			t.Fatalf("OwnerUserID = %q, want the survivor", u.OwnerUserID)
		}
		wantOwnerChangeEffects(e, f, f.keys)
		wantWorking(e, kept.keys...)
		if sessions, err := e.store.ListNonHumanIdentitySessions(e.ctx, kept.id); err != nil || len(sessions) != len(kept.keys) {
			t.Fatalf("the survivor's own identity has sessions (%v, %v), want both left open", sessions, err)
		}
	})

	t.Run("NonHumanIdentityOwnerChange_AKeyRevokedByTheChangeDoesNothing", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		owner, heir := e.human(), e.human()
		f := identityWithKeys(e, owner)
		if ok, _, err := e.repo.SetNonHumanIdentityOwnership(e.ctx, f.id, owner, owner, heir, e.now()); err != nil || !ok {
			t.Fatalf("SetNonHumanIdentityOwnership(offer) = (%v, %v)", ok, err)
		}
		if ok, _, err := e.repo.SettleNonHumanIdentityTransfer(e.ctx, f.id, heir, true, e.now()); err != nil || !ok {
			t.Fatalf("SettleNonHumanIdentityTransfer(accept) = (%v, %v)", ok, err)
		}
		e.wantRefusal(service.NonHumanIdentityRefusedKeyStopped, e.assertion(f.id, f.keys[0], "after-change"))
		rotation := e.freshRotation(f.id, f.keys[0])
		if _, refusal, err := e.store.RotateNonHumanIdentityKey(e.ctx, rotation); err != nil || refusal != service.NonHumanIdentityRefusedKeyStopped {
			t.Fatalf("RotateNonHumanIdentityKey(revoked key) = (%q, %v), want %q", refusal, err, service.NonHumanIdentityRefusedKeyStopped)
		}
		if n := e.workingKeys(f.id); n != 0 {
			t.Fatalf("%d keys work after a refused rotation, want none", n)
		}
		// The new owner enrolls its own.
		if _, err := e.store.AddNonHumanIdentityKey(e.ctx, e.newKey(f.id), heir, time.Hour); err != nil {
			t.Fatalf("AddNonHumanIdentityKey(new owner) = %v", err)
		}
	})

	t.Run("NonHumanIdentityOwnerChange_EnrollmentUnderAnotherOwnerIsRefused", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		owner, heir := e.human(), e.human()
		id := e.nonHumanIdentity(owner)
		for name, held := range map[string]string{"the previous owner": heir, "no owner": ""} {
			if _, err := e.store.AddNonHumanIdentityKey(e.ctx, e.newKey(id), held, time.Hour); !errors.Is(err, service.ErrNonHumanIdentityOwnerChanged) {
				t.Fatalf("AddNonHumanIdentityKey under %s = %v, want ErrNonHumanIdentityOwnerChanged", name, err)
			}
		}
		if n := e.workingKeys(id); n != 0 {
			t.Fatalf("%d keys stored by refused enrollments, want none", n)
		}
		if _, err := e.store.AddNonHumanIdentityKey(e.ctx, e.newKey(id), owner, time.Hour); err != nil {
			t.Fatalf("AddNonHumanIdentityKey under the owner = %v", err)
		}
		// After a transfer the previous owner's enrollment, read before it, is
		// refused and stores nothing.
		if ok, _, err := e.repo.SetNonHumanIdentityOwnership(e.ctx, id, owner, owner, heir, e.now()); err != nil || !ok {
			t.Fatalf("SetNonHumanIdentityOwnership(offer) = (%v, %v)", ok, err)
		}
		if ok, _, err := e.repo.SettleNonHumanIdentityTransfer(e.ctx, id, heir, true, e.now()); err != nil || !ok {
			t.Fatalf("SettleNonHumanIdentityTransfer(accept) = (%v, %v)", ok, err)
		}
		if _, err := e.store.AddNonHumanIdentityKey(e.ctx, e.newKey(id), owner, time.Hour); !errors.Is(err, service.ErrNonHumanIdentityOwnerChanged) {
			t.Fatalf("AddNonHumanIdentityKey under the previous owner = %v, want ErrNonHumanIdentityOwnerChanged", err)
		}
		if n := e.workingKeys(id); n != 0 {
			t.Fatalf("%d keys work, want none", n)
		}
	})

	t.Run("NonHumanIdentityOwnerChange_ConcurrentTransferAndEnrollmentLeaveNoKeyOfThePreviousOwner", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		for round := range ownerChangeRounds {
			owner, heir := e.human(), e.human()
			id := e.nonHumanIdentity(owner)
			if ok, _, err := e.repo.SetNonHumanIdentityOwnership(e.ctx, id, owner, owner, heir, e.now()); err != nil || !ok {
				t.Fatalf("round %d: SetNonHumanIdentityOwnership(offer) = (%v, %v)", round, ok, err)
			}
			key := e.newKey(id)
			raceAll(t, 2, func(i int) (service.NonHumanIdentityRefusal, error) {
				if i == 0 {
					ok, _, err := e.repo.SettleNonHumanIdentityTransfer(e.ctx, id, heir, true, e.now())
					if err == nil && !ok {
						err = errors.New("the transfer was refused")
					}
					return "", err
				}
				if _, err := e.store.AddNonHumanIdentityKey(e.ctx, key, owner, time.Hour); err != nil && !errors.Is(err, service.ErrNonHumanIdentityOwnerChanged) {
					return "", err
				}
				return "", nil
			})
			if n := e.workingKeys(id); n != 0 {
				t.Fatalf("round %d: %d keys enrolled by the previous owner work after the transfer", round, n)
			}
		}
	})

	t.Run("NonHumanIdentityOwnerChange_ConcurrentTransferAndRotationLeaveNoKeyOfThePreviousOwner", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		for round := range ownerChangeRounds {
			owner, heir := e.human(), e.human()
			id := e.nonHumanIdentity(owner)
			signer := e.addKey(id, time.Hour)
			if ok, _, err := e.repo.SetNonHumanIdentityOwnership(e.ctx, id, owner, owner, heir, e.now()); err != nil || !ok {
				t.Fatalf("round %d: SetNonHumanIdentityOwnership(offer) = (%v, %v)", round, ok, err)
			}
			rotation := e.freshRotation(id, signer.ID)
			raceAll(t, 2, func(i int) (service.NonHumanIdentityRefusal, error) {
				if i == 0 {
					ok, _, err := e.repo.SettleNonHumanIdentityTransfer(e.ctx, id, heir, true, e.now())
					if err == nil && !ok {
						err = errors.New("the transfer was refused")
					}
					return "", err
				}
				_, refusal, err := e.store.RotateNonHumanIdentityKey(e.ctx, rotation)
				return refusal, err
			})
			if n := e.workingKeys(id); n != 0 {
				t.Fatalf("round %d: %d keys work after the transfer, want none", round, n)
			}
		}
	})
}
