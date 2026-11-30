package conformance

import (
	"testing"
	"time"

	"github.com/elloloop/identity/internal/service"
)

// runNonHumanIdentityRetiredKeysConformance holds every driver to the rule
// that a public key is unique in its project "for good" once a key of it was
// revoked (ADR-0025): the store remembers the public key itself, not only the
// key's row, which goes with its identity and with the sweep.
//
//   - a key revoked for any reason, by name or because its identity changed
//     owner, is refused again, as an enrollment (ErrAlreadyExists) and as a
//     rotation (NonHumanIdentityRefusedKeyExists), after its identity was
//     deleted and after the sweep deleted its row;
//   - revoking a key again changes no other key's standing;
//   - a key that was never revoked is not retired when its identity is
//     deleted, and a project's retired keys are its own.
func runNonHumanIdentityRetiredKeysConformance(t *testing.T, driver Driver) {
	t.Helper()
	const day = 24 * time.Hour

	// wantRefusedEverywhere fails the case unless key's public key is refused,
	// as an enrollment and as a rotation, on a live identity of e's project.
	wantRefusedEverywhere := func(e *nonHumanEnv, publicKey []byte) {
		e.t.Helper()
		id := e.identity()
		signing := e.addKey(id, 90*day)
		enrolled := e.newKey(id)
		enrolled.PublicKey = publicKey
		_, err := e.put(enrolled, time.Hour)
		wantErr(e.t, "enrolling a retired public key", err, service.ErrAlreadyExists)
		rotation := e.rotation(id, signing.ID, "rotation-to-retired")
		rotation.Next.PublicKey = publicKey
		if _, refusal := e.rotate(rotation); refusal != service.NonHumanIdentityRefusedKeyExists {
			e.t.Fatalf("rotating to a retired public key = %q, want %q", refusal, service.NonHumanIdentityRefusedKeyExists)
		}
	}
	// revokers are the ways a key is revoked: by name, and by the change of
	// its identity's owner.
	revokers := map[string]func(e *nonHumanEnv, identityID, keyID string){
		"by name": func(e *nonHumanEnv, identityID, keyID string) {
			e.t.Helper()
			if _, err := e.store.RevokeNonHumanIdentityKey(e.ctx, identityID, keyID, service.NonHumanIdentityKeyCompromised); err != nil {
				e.t.Fatalf("RevokeNonHumanIdentityKey: %v", err)
			}
		},
		"by an ownership change": func(e *nonHumanEnv, identityID, keyID string) {
			e.t.Helper()
			owner, heir := e.ownerOf(identityID), e.human()
			if ok, _, err := e.repo.SetNonHumanIdentityOwnership(e.ctx, identityID, owner, owner, heir, e.now()); err != nil || !ok {
				e.t.Fatalf("SetNonHumanIdentityOwnership(offer) = (%v, %v)", ok, err)
			}
			if ok, _, err := e.repo.SettleNonHumanIdentityTransfer(e.ctx, identityID, heir, true, e.now()); err != nil || !ok {
				e.t.Fatalf("SettleNonHumanIdentityTransfer(accept) = (%v, %v)", ok, err)
			}
			if key := e.key(keyID); key == nil || key.RevocationReason != service.NonHumanIdentityKeyOwnerChanged {
				e.t.Fatalf("key after the transfer = %+v, want revoked as %q", key, service.NonHumanIdentityKeyOwnerChanged)
			}
		},
	}
	for name, revoke := range revokers {
		t.Run("RetiredKey_"+name+"_OutlivesItsIdentity", func(t *testing.T) {
			e := newNonHumanEnv(t, driver)
			id := e.identity()
			key := e.addKey(id, 90*day)
			revoke(e, id, key.ID)
			wantRefusedEverywhere(e, key.PublicKey)

			if err := e.repo.DeleteUser(e.ctx, id); err != nil {
				t.Fatalf("DeleteUser(identity): %v", err)
			}
			if e.key(key.ID) != nil {
				t.Fatalf("setup: key %q survived its identity", key.ID)
			}
			wantRefusedEverywhere(e, key.PublicKey)
		})
		t.Run("RetiredKey_"+name+"_OutlivesTheSweepOfItsRow", func(t *testing.T) {
			e := newNonHumanEnv(t, driver)
			id := e.identity()
			key := e.addKey(id, 90*day)
			revoke(e, id, key.ID)
			e.elapse(service.NonHumanIdentityKeyRetention + 30*day)
			e.sweep(service.NonHumanIdentitySweepPolicy{}, 100)
			if e.key(key.ID) != nil {
				t.Fatalf("setup: the sweep left key %q", key.ID)
			}
			wantRefusedEverywhere(e, key.PublicKey)
		})
	}

	t.Run("RevokingAgainRetiresOnceAndLeavesTheOtherKeysWorking", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		revoked, working := e.addKey(id, 90*day), e.addKey(id, 90*day)
		for range 2 {
			if _, err := e.store.RevokeNonHumanIdentityKey(e.ctx, id, revoked.ID, service.NonHumanIdentityKeyRevoked); err != nil {
				t.Fatalf("RevokeNonHumanIdentityKey: %v", err)
			}
		}
		wantRefusedEverywhere(e, revoked.PublicKey)
		if key := e.key(working.ID); key == nil || key.RevokedAtMs != 0 {
			t.Fatalf("a revocation of another key stopped %+v", key)
		}
		// A key that was not revoked is not retired: it stopped by itself, or
		// was never stopped, and its row is what remembers it.
		other := e.identity()
		reused := e.newKey(other)
		reused.PublicKey = working.PublicKey
		_, err := e.put(reused, time.Hour)
		wantErr(t, "a public key a working key holds", err, service.ErrAlreadyExists)
	})

	t.Run("AKeyThatWasNeverRevokedIsNotRetiredWithItsIdentity", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		key := e.addKey(id, 90*day)
		if err := e.repo.DeleteUser(e.ctx, id); err != nil {
			t.Fatalf("DeleteUser(identity): %v", err)
		}
		heir := e.identity()
		reused := e.newKey(heir)
		reused.PublicKey = key.PublicKey
		if _, err := e.put(reused, time.Hour); err != nil {
			t.Fatalf("enrolling the public key of a key that was never revoked, its identity gone: %v", err)
		}
	})

	t.Run("RetiredKeysAreTheirProjects", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		key := e.addKey(id, 90*day)
		revokers["by name"](e, id, key.ID)

		other := e.other("retired-keys")
		otherID := other.identity()
		reused := other.newKey(otherID)
		reused.PublicKey = key.PublicKey
		if _, err := other.put(reused, time.Hour); err != nil {
			t.Fatalf("enrolling in another project a public key this project retired: %v", err)
		}
	})
}
