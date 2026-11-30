package conformance

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/elloloop/identity/internal/service"
)

// runNonHumanIdentitySecurityConformance holds every driver to what a store
// must refuse for non-human identities to be safe (ADR-0025, readings R1 to
// R14), each case an attack or a regression of one:
//
//   - nothing crosses a project: an identity id or key of another project is
//     not found by any method, and acting on it changes nothing there (R14);
//   - a key signs only for its own identity, and only while the identity is
//     an active non-human identity;
//   - an assertion is good only inside its window on the store's own clock,
//     and only once per identity, however many race for it;
//   - two keys at most, however many adds or rotations race; a public key is
//     never enrolled twice, not even after it was revoked;
//   - a rotation adds a key to the identity that signed it and nobody else,
//     and a refused one leaves its jti unused;
//   - revoking a key ends its sessions even when the key had already stopped
//     (R2); a suspension ends every session and every use;
//   - ids and sids come back ascending (R6, R7);
//   - dormancy is counted from activity, not from any write to the account,
//     and reactivation restarts it (R9); an orphan is suspended after its
//     grace, and one limit bounds a sweep's suspensions (R5).
//
// Times are relative to the wall clock with wide margins, so the suite needs
// no hook to move the store's clock.
func runNonHumanIdentitySecurityConformance(t *testing.T, driver Driver) {
	t.Helper()

	t.Run("NonHumanIdentitySecurity_ForeignProjectIdentityIsNotFoundAnywhere", func(t *testing.T) {
		if driver.BindProject == nil {
			t.Skip("missing: Driver.BindProject for " + driver.Name)
		}
		ctx := context.Background()
		base := driver.NewRepo(t)
		home := driver.BindProject(t, base, "proj-nhi-home")
		foreign := driver.BindProject(t, base, "proj-nhi-foreign")
		homeStore, foreignStore := nhiStore(t, home), nhiStore(t, foreign)

		owner := nhiPerson(t, foreign, "foreign-owner@example.com")
		victim := nhiIdentity(t, foreign, owner)
		key := nhiAddKey(t, foreignStore, victim, "foreign-key")
		session := nhiOpenSession(t, foreignStore, victim, key.ID, "foreign-sid")
		if err := foreignStore.SetNonHumanIdentityAllowedNetworks(ctx, victim, []string{"192.0.2.0/24"}); err != nil {
			t.Fatalf("SetNonHumanIdentityAllowedNetworks(foreign): %v", err)
		}

		if _, err := homeStore.AddNonHumanIdentityKey(ctx, nhiNewKey(t, victim, "planted"), time.Hour); !errors.Is(err, service.ErrNotFound) {
			t.Errorf("AddNonHumanIdentityKey(foreign identity) = %v, want ErrNotFound", err)
		}
		if _, err := homeStore.CreateNonHumanIdentitySession(ctx, &service.NonHumanIdentitySession{SID: "planted-sid", IdentityID: victim, KeyID: key.ID}, service.NonHumanIdentitySessionLimits{}); !errors.Is(err, service.ErrNotFound) {
			t.Errorf("CreateNonHumanIdentitySession(foreign identity) = %v, want ErrNotFound", err)
		}
		if err := homeStore.SetNonHumanIdentityAllowedNetworks(ctx, victim, []string{"0.0.0.0/0"}); !errors.Is(err, service.ErrNotFound) {
			t.Errorf("SetNonHumanIdentityAllowedNetworks(foreign identity) = %v, want ErrNotFound", err)
		}
		if got, err := homeStore.GetNonHumanIdentityKey(ctx, key.ID); err != nil || got != nil {
			t.Errorf("GetNonHumanIdentityKey(foreign key) = %+v, %v; want nil", got, err)
		}
		if got, err := homeStore.ListNonHumanIdentityKeys(ctx, victim); err != nil || len(got) != 0 {
			t.Errorf("ListNonHumanIdentityKeys(foreign identity) = %d keys, %v; want none", len(got), err)
		}
		if _, err := homeStore.RevokeNonHumanIdentityKey(ctx, victim, key.ID, service.NonHumanIdentityKeyCompromised); !errors.Is(err, service.ErrNotFound) {
			t.Errorf("RevokeNonHumanIdentityKey(foreign key) = %v, want ErrNotFound", err)
		}
		use := nhiUse(victim, key.ID)
		if refusal := nhiMustUse(t, homeStore, use); refusal != service.NonHumanIdentityRefusedKeyUnknown {
			t.Errorf("UseNonHumanIdentityAssertion(foreign key) = %q, want %q", refusal, service.NonHumanIdentityRefusedKeyUnknown)
		}
		if _, refusal, err := homeStore.RotateNonHumanIdentityKey(ctx, nhiRotation(t, victim, key.ID)); err == nil && refusal != service.NonHumanIdentityRefusedKeyUnknown {
			t.Errorf("RotateNonHumanIdentityKey(foreign key) = %q, want %q or an error", refusal, service.NonHumanIdentityRefusedKeyUnknown)
		}
		if got, err := homeStore.RenewNonHumanIdentitySession(ctx, victim, session.SID); err != nil || got != nil {
			t.Errorf("RenewNonHumanIdentitySession(foreign session) = %+v, %v; want nil", got, err)
		}
		if got, err := homeStore.ListNonHumanIdentitySessions(ctx, victim); err != nil || len(got) != 0 {
			t.Errorf("ListNonHumanIdentitySessions(foreign identity) = %d, %v; want none", len(got), err)
		}
		if got, err := homeStore.RevokeNonHumanIdentitySessions(ctx, victim, ""); err != nil || len(got) != 0 {
			t.Errorf("RevokeNonHumanIdentitySessions(foreign identity) = %v, %v; want none", got, err)
		}
		states, err := homeStore.GetNonHumanIdentityStates(ctx, []string{victim})
		if err != nil {
			t.Fatalf("GetNonHumanIdentityStates: %v", err)
		}
		if state := states[victim]; state == nil || state.IdentityID != victim || len(state.AllowedNetworks) != 0 {
			t.Errorf("GetNonHumanIdentityStates(foreign identity) = %+v, want the zero state", state)
		}
		if got, err := homeStore.SuspendNonHumanIdentities(ctx, owner); err != nil || len(got) != 0 {
			t.Errorf("SuspendNonHumanIdentities(foreign owner) = %v, %v; want none", got, err)
		}

		// Nothing in the foreign project moved.
		if stored, err := foreign.GetUser(ctx, victim); err != nil || !isActiveForTest(stored) || !stored.IsAgent() {
			t.Fatalf("the foreign identity is no longer active: %+v, %v", stored, err)
		}
		if refusal := nhiMustUse(t, foreignStore, use); refusal != service.NonHumanIdentityAccepted {
			t.Errorf("the foreign key stopped working, or its jti was spent from another project: %q", refusal)
		}
		if got, err := foreignStore.ListNonHumanIdentityKeys(ctx, victim); err != nil || len(got) != 1 {
			t.Errorf("the foreign identity has %d keys, %v; want its one", len(got), err)
		}
		nhiRequireSessionLive(t, foreign, session.SID)
	})

	t.Run("NonHumanIdentitySecurity_KeySignsOnlyForItsIdentity", func(t *testing.T) {
		ctx := context.Background()
		r := driver.NewRepo(t)
		store := nhiStore(t, r)
		owner := nhiPerson(t, r, "owner@example.com")
		victim, attacker := nhiIdentity(t, r, owner), nhiIdentity(t, r, owner)
		attackerKey := nhiAddKey(t, store, attacker, "attacker-key")
		nhiAddKey(t, store, victim, "victim-key")

		if refusal := nhiMustUse(t, store, nhiUse(victim, attackerKey.ID)); refusal != service.NonHumanIdentityRefusedKeyUnknown {
			t.Errorf("an assertion for one identity with another's key = %q, want %q", refusal, service.NonHumanIdentityRefusedKeyUnknown)
		}
		if _, refusal, err := store.RotateNonHumanIdentityKey(ctx, nhiRotation(t, victim, attackerKey.ID)); err == nil && refusal != service.NonHumanIdentityRefusedKeyUnknown {
			t.Errorf("a rotation of one identity signed with another's key = %q, want %q", refusal, service.NonHumanIdentityRefusedKeyUnknown)
		}
		if _, err := store.RevokeNonHumanIdentityKey(ctx, victim, attackerKey.ID, service.NonHumanIdentityKeyRevoked); !errors.Is(err, service.ErrNotFound) {
			t.Errorf("revoking another identity's key = %v, want ErrNotFound", err)
		}
		if got, _ := store.GetNonHumanIdentityKey(ctx, attackerKey.ID); got == nil || got.RevokedAtMs != 0 {
			t.Errorf("another identity's key changed: %+v", got)
		}
	})

	t.Run("NonHumanIdentitySecurity_OnlyAnActiveNonHumanIdentitySigns", func(t *testing.T) {
		ctx := context.Background()
		r := driver.NewRepo(t)
		store := nhiStore(t, r)
		owner := nhiPerson(t, r, "owner@example.com")

		// A key on a human's account, if a store takes it at all, signs
		// nothing.
		human := nhiPerson(t, r, "human@example.com")
		if key, err := store.AddNonHumanIdentityKey(ctx, nhiNewKey(t, human, "human-key"), time.Hour); err == nil {
			if refusal := nhiMustUse(t, store, nhiUse(human, key.ID)); refusal != service.NonHumanIdentityRefusedIdentityInactive {
				t.Errorf("a human's key signed: %q, want %q", refusal, service.NonHumanIdentityRefusedIdentityInactive)
			}
		}

		identity := nhiIdentity(t, r, owner)
		key := nhiAddKey(t, store, identity, "key")
		for _, status := range []string{service.StatusDeactivated, "suspended", service.StatusPendingDeletion} {
			if err := r.UpdateUser(ctx, identity, map[string]any{"status": status}); err != nil {
				t.Fatalf("UpdateUser(status %s): %v", status, err)
			}
			use := nhiUse(identity, key.ID)
			if refusal := nhiMustUse(t, store, use); refusal != service.NonHumanIdentityRefusedIdentityInactive {
				t.Errorf("status %s: use = %q, want %q", status, refusal, service.NonHumanIdentityRefusedIdentityInactive)
			}
			if err := r.UpdateUser(ctx, identity, map[string]any{"status": service.StatusActive}); err != nil {
				t.Fatalf("UpdateUser(active): %v", err)
			}
			if refusal := nhiMustUse(t, store, use); refusal != service.NonHumanIdentityAccepted {
				t.Errorf("status %s: the refused use spent its jti: %q", status, refusal)
			}
		}
	})

	t.Run("NonHumanIdentitySecurity_WindowIsJudgedOnTheStoreClock", func(t *testing.T) {
		r := driver.NewRepo(t)
		store := nhiStore(t, r)
		identity := nhiIdentity(t, r, nhiPerson(t, r, "owner@example.com"))
		key := nhiAddKey(t, store, identity, "key")
		now := time.Now()
		lead := service.NonHumanIdentityAssertionLead

		for _, tc := range []struct {
			name      string
			notBefore time.Time
			expires   time.Time
			want      service.NonHumanIdentityRefusal
		}{
			{"issued_an_hour_ahead", now.Add(time.Hour), now.Add(time.Hour + time.Minute), service.NonHumanIdentityRefusedOutsideWindow},
			{"issued_beyond_the_lead", now.Add(lead + 20*time.Second), now.Add(lead + 50*time.Second), service.NonHumanIdentityRefusedOutsideWindow},
			{"expired_a_second_ago", now.Add(-time.Minute), now.Add(-time.Second), service.NonHumanIdentityRefusedOutsideWindow},
			{"expired_a_day_ago", now.Add(-24 * time.Hour), now.Add(-24*time.Hour + time.Minute), service.NonHumanIdentityRefusedOutsideWindow},
			{"issued_within_the_lead", now.Add(lead / 2), now.Add(time.Minute), service.NonHumanIdentityAccepted},
		} {
			t.Run(tc.name, func(t *testing.T) {
				use := service.NonHumanIdentityAssertionUse{IdentityID: identity, KeyID: key.ID, JWTID: nhiJTI(), NotBeforeMs: tc.notBefore.UnixMilli(), ExpiresAtMs: tc.expires.UnixMilli()}
				if refusal := nhiMustUse(t, store, use); refusal != tc.want {
					t.Fatalf("use = %q, want %q", refusal, tc.want)
				}
				if tc.want == service.NonHumanIdentityAccepted {
					return
				}
				use.NotBeforeMs, use.ExpiresAtMs = now.UnixMilli(), now.Add(time.Minute).UnixMilli()
				if refusal := nhiMustUse(t, store, use); refusal != service.NonHumanIdentityAccepted {
					t.Errorf("a use refused for its window spent its jti: %q", refusal)
				}
			})
		}
	})

	t.Run("NonHumanIdentitySecurity_JTIIsSpentOncePerIdentity", func(t *testing.T) {
		r := driver.NewRepo(t)
		store := nhiStore(t, r)
		owner := nhiPerson(t, r, "owner@example.com")
		identity, other := nhiIdentity(t, r, owner), nhiIdentity(t, r, owner)
		first, second := nhiAddKey(t, store, identity, "first"), nhiAddKey(t, store, identity, "second")
		otherKey := nhiAddKey(t, store, other, "other")

		use := nhiUse(identity, first.ID)
		if refusal := nhiMustUse(t, store, use); refusal != service.NonHumanIdentityAccepted {
			t.Fatalf("first use = %q", refusal)
		}
		if refusal := nhiMustUse(t, store, use); refusal != service.NonHumanIdentityRefusedReplayed {
			t.Errorf("replay = %q, want %q", refusal, service.NonHumanIdentityRefusedReplayed)
		}
		sameJTIOtherKey := use
		sameJTIOtherKey.KeyID = second.ID
		if refusal := nhiMustUse(t, store, sameJTIOtherKey); refusal != service.NonHumanIdentityRefusedReplayed {
			t.Errorf("the same jti from the identity's other key = %q, want %q", refusal, service.NonHumanIdentityRefusedReplayed)
		}
		otherIdentity := use
		otherIdentity.IdentityID, otherIdentity.KeyID = other, otherKey.ID
		if refusal := nhiMustUse(t, store, otherIdentity); refusal != service.NonHumanIdentityAccepted {
			t.Errorf("another identity's use of the same jti = %q, want it accepted: one identity cannot spend another's", refusal)
		}
	})

	t.Run("NonHumanIdentitySecurity_ConcurrentReplaysHaveOneWinner", func(t *testing.T) {
		r := driver.NewRepo(t)
		store := nhiStore(t, r)
		identity := nhiIdentity(t, r, nhiPerson(t, r, "owner@example.com"))
		key := nhiAddKey(t, store, identity, "key")
		use := nhiUse(identity, key.ID)
		results := nhiRace(t, 16, func(int) (service.NonHumanIdentityRefusal, error) {
			return store.UseNonHumanIdentityAssertion(context.Background(), use)
		})
		if accepted := nhiCount(results, service.NonHumanIdentityAccepted); accepted != 1 {
			t.Fatalf("%d of 16 concurrent uses of one jti were accepted, want exactly 1 (%v)", accepted, results)
		}
	})

	t.Run("NonHumanIdentitySecurity_ConcurrentAddsCannotPassTheKeyLimit", func(t *testing.T) {
		r := driver.NewRepo(t)
		store := nhiStore(t, r)
		identity := nhiIdentity(t, r, nhiPerson(t, r, "owner@example.com"))
		var mu sync.Mutex
		added := 0
		nhiRace(t, 8, func(i int) (service.NonHumanIdentityRefusal, error) {
			_, err := store.AddNonHumanIdentityKey(context.Background(), nhiNewKey(t, identity, fmt.Sprintf("race-%d", i)), time.Hour)
			switch {
			case err == nil:
				mu.Lock()
				added++
				mu.Unlock()
			case !errors.Is(err, service.ErrNonHumanIdentityKeyLimit):
				return "", err
			}
			return "", nil
		})
		if added != service.MaxActiveNonHumanIdentityKeys {
			t.Fatalf("%d concurrent adds succeeded, want %d", added, service.MaxActiveNonHumanIdentityKeys)
		}
		if n := nhiWorkingKeys(t, store, identity); n != service.MaxActiveNonHumanIdentityKeys {
			t.Fatalf("%d keys work, want %d", n, service.MaxActiveNonHumanIdentityKeys)
		}
	})

	t.Run("NonHumanIdentitySecurity_PublicKeyIsEnrolledOnceForGood", func(t *testing.T) {
		ctx := context.Background()
		r := driver.NewRepo(t)
		store := nhiStore(t, r)
		owner := nhiPerson(t, r, "owner@example.com")
		identity, other := nhiIdentity(t, r, owner), nhiIdentity(t, r, owner)
		key := nhiAddKey(t, store, identity, "key")

		copied := nhiNewKey(t, other, "copied")
		copied.PublicKey = key.PublicKey
		if _, err := store.AddNonHumanIdentityKey(ctx, copied, time.Hour); !errors.Is(err, service.ErrAlreadyExists) {
			t.Errorf("another identity enrolling the same public key = %v, want ErrAlreadyExists", err)
		}
		if _, err := store.RevokeNonHumanIdentityKey(ctx, identity, key.ID, service.NonHumanIdentityKeyCompromised); err != nil {
			t.Fatalf("RevokeNonHumanIdentityKey: %v", err)
		}
		again := nhiNewKey(t, identity, "again")
		again.PublicKey = key.PublicKey
		if _, err := store.AddNonHumanIdentityKey(ctx, again, time.Hour); !errors.Is(err, service.ErrAlreadyExists) {
			t.Errorf("re-enrolling a compromised key = %v, want ErrAlreadyExists", err)
		}

		// With the identity at its limit, the limit is what is reported.
		nhiAddKey(t, store, identity, "second")
		nhiAddKey(t, store, identity, "third")
		duplicate := nhiNewKey(t, identity, "duplicate")
		duplicate.PublicKey = key.PublicKey
		if _, err := store.AddNonHumanIdentityKey(ctx, duplicate, time.Hour); !errors.Is(err, service.ErrNonHumanIdentityKeyLimit) {
			t.Errorf("a duplicate key at the limit = %v, want ErrNonHumanIdentityKeyLimit", err)
		}
	})

	t.Run("NonHumanIdentitySecurity_AddRefusesWhatIsNotAKey", func(t *testing.T) {
		ctx := context.Background()
		r := driver.NewRepo(t)
		store := nhiStore(t, r)
		identity := nhiIdentity(t, r, nhiPerson(t, r, "owner@example.com"))
		for _, tc := range []struct {
			name     string
			edit     func(k *service.NonHumanIdentityKey)
			lifetime time.Duration
		}{
			{"empty_key_id", func(k *service.NonHumanIdentityKey) { k.ID = "" }, time.Hour},
			{"empty_identity_id", func(k *service.NonHumanIdentityKey) { k.IdentityID = "" }, time.Hour},
			{"zero_lifetime", func(*service.NonHumanIdentityKey) {}, 0},
			{"negative_lifetime", func(*service.NonHumanIdentityKey) {}, -time.Hour},
		} {
			key := nhiNewKey(t, identity, tc.name)
			tc.edit(key)
			if _, err := store.AddNonHumanIdentityKey(ctx, key, tc.lifetime); !errors.Is(err, service.ErrInvalidArgument) {
				t.Errorf("%s: AddNonHumanIdentityKey = %v, want ErrInvalidArgument", tc.name, err)
			}
		}
		if n := nhiWorkingKeys(t, store, identity); n != 0 {
			t.Errorf("%d keys were stored", n)
		}
	})

	t.Run("NonHumanIdentitySecurity_RevokingAStoppedKeyStillEndsItsSessions", func(t *testing.T) {
		ctx := context.Background()
		r := driver.NewRepo(t)
		store := nhiStore(t, r)
		identity := nhiIdentity(t, r, nhiPerson(t, r, "owner@example.com"))

		// Expired: the key stopped by itself, its session did not.
		expiring, err := store.AddNonHumanIdentityKey(ctx, nhiNewKey(t, identity, "expiring"), 50*time.Millisecond)
		if err != nil {
			t.Fatalf("AddNonHumanIdentityKey: %v", err)
		}
		expiredSession := nhiOpenSession(t, store, identity, expiring.ID, "sid-expired-key")
		time.Sleep(300 * time.Millisecond)
		revocation, err := store.RevokeNonHumanIdentityKey(ctx, identity, expiring.ID, service.NonHumanIdentityKeyCompromised)
		if err != nil {
			t.Fatalf("RevokeNonHumanIdentityKey(expired): %v", err)
		}
		if revocation.Changed {
			t.Errorf("revoking an expired key reports Changed")
		}
		if !slices.Contains(revocation.EndedSessions, expiredSession.SID) {
			t.Errorf("revoking an expired key ended %v, want its session %s", revocation.EndedSessions, expiredSession.SID)
		}
		nhiRequireSessionRevoked(t, r, expiredSession.SID)

		// Revoked already: a session opened under it since is ended too.
		revoked := nhiAddKey(t, store, identity, "revoked")
		if _, err = store.RevokeNonHumanIdentityKey(ctx, identity, revoked.ID, service.NonHumanIdentityKeyRevoked); err != nil {
			t.Fatalf("RevokeNonHumanIdentityKey: %v", err)
		}
		late := nhiOpenSession(t, store, identity, revoked.ID, "sid-after-revocation")
		revocation, err = store.RevokeNonHumanIdentityKey(ctx, identity, revoked.ID, service.NonHumanIdentityKeyCompromised)
		if err != nil {
			t.Fatalf("RevokeNonHumanIdentityKey(again): %v", err)
		}
		if revocation.Changed || revocation.Key.RevocationReason != service.NonHumanIdentityKeyRevoked {
			t.Errorf("re-revoking changed the key: Changed=%v reason=%q", revocation.Changed, revocation.Key.RevocationReason)
		}
		if !slices.Contains(revocation.EndedSessions, late.SID) {
			t.Errorf("re-revoking ended %v, want %s", revocation.EndedSessions, late.SID)
		}
		nhiRequireSessionRevoked(t, r, late.SID)
	})

	t.Run("NonHumanIdentitySecurity_RotationAddsAKeyOnlyToTheSigner", func(t *testing.T) {
		ctx := context.Background()
		r := driver.NewRepo(t)
		store := nhiStore(t, r)
		owner := nhiPerson(t, r, "owner@example.com")
		signer, victim := nhiIdentity(t, r, owner), nhiIdentity(t, r, owner)
		key := nhiAddKey(t, store, signer, "key")

		for _, tc := range []struct {
			name string
			edit func(n *service.NonHumanIdentityKey)
		}{
			{"next_for_another_identity", func(n *service.NonHumanIdentityKey) { n.IdentityID, n.CreatedBy = victim, victim }},
			{"next_for_another_identity_created_by_the_signer", func(n *service.NonHumanIdentityKey) { n.IdentityID = victim }},
			{"next_created_by_someone_else", func(n *service.NonHumanIdentityKey) { n.CreatedBy = owner }},
		} {
			rotation := nhiRotation(t, signer, key.ID)
			tc.edit(rotation.Next)
			rotated, refusal, err := store.RotateNonHumanIdentityKey(ctx, rotation)
			if err == nil && refusal == service.NonHumanIdentityAccepted {
				t.Errorf("%s: rotation accepted, added %+v", tc.name, rotated.Next)
			}
			if n := nhiWorkingKeys(t, store, victim); n != 0 {
				t.Fatalf("%s: a rotation signed by one identity gave another %d keys", tc.name, n)
			}
			if refusal := nhiMustUse(t, store, rotation.Use); refusal != service.NonHumanIdentityAccepted {
				t.Errorf("%s: the refused rotation spent its jti: %q", tc.name, refusal)
			}
		}
	})

	t.Run("NonHumanIdentitySecurity_RefusedRotationLeavesItsJTIUnused", func(t *testing.T) {
		ctx := context.Background()
		r := driver.NewRepo(t)
		store := nhiStore(t, r)
		identity := nhiIdentity(t, r, nhiPerson(t, r, "owner@example.com"))
		key := nhiAddKey(t, store, identity, "key")
		rotation := nhiRotation(t, identity, key.ID)
		rotation.Next.PublicKey = key.PublicKey
		if _, refusal, err := store.RotateNonHumanIdentityKey(ctx, rotation); err != nil || refusal != service.NonHumanIdentityRefusedKeyExists {
			t.Fatalf("rotation to a held key = %q, %v; want %q", refusal, err, service.NonHumanIdentityRefusedKeyExists)
		}
		if got, _ := store.GetNonHumanIdentityKey(ctx, key.ID); got == nil || got.ExpiresAtMs != key.ExpiresAtMs {
			t.Errorf("a refused rotation moved the signing key's expiry: %+v", got)
		}
		if refusal := nhiMustUse(t, store, rotation.Use); refusal != service.NonHumanIdentityAccepted {
			t.Errorf("the refused rotation spent its jti: %q", refusal)
		}
	})

	t.Run("NonHumanIdentitySecurity_ConcurrentRotationsHaveOneWinner", func(t *testing.T) {
		r := driver.NewRepo(t)
		store := nhiStore(t, r)
		identity := nhiIdentity(t, r, nhiPerson(t, r, "owner@example.com"))
		key := nhiAddKey(t, store, identity, "key")
		rotations := make([]service.NonHumanIdentityKeyRotation, 8)
		for i := range rotations {
			rotations[i] = nhiRotation(t, identity, key.ID)
		}
		results := nhiRace(t, len(rotations), func(i int) (service.NonHumanIdentityRefusal, error) {
			_, refusal, err := store.RotateNonHumanIdentityKey(context.Background(), rotations[i])
			return refusal, err
		})
		if accepted := nhiCount(results, service.NonHumanIdentityAccepted); accepted != 1 {
			t.Fatalf("%d of 8 concurrent rotations were accepted, want exactly 1 (%v)", accepted, results)
		}
		if n := nhiWorkingKeys(t, store, identity); n != service.MaxActiveNonHumanIdentityKeys {
			t.Fatalf("%d keys work after the race, want %d", n, service.MaxActiveNonHumanIdentityKeys)
		}
	})

	t.Run("NonHumanIdentitySecurity_RotationIsRateLimited", func(t *testing.T) {
		ctx := context.Background()
		r := driver.NewRepo(t)
		store := nhiStore(t, r)
		identity := nhiIdentity(t, r, nhiPerson(t, r, "owner@example.com"))
		key := nhiAddKey(t, store, identity, "key")
		rotated, refusal, err := store.RotateNonHumanIdentityKey(ctx, nhiRotation(t, identity, key.ID))
		if err != nil || refusal != service.NonHumanIdentityAccepted {
			t.Fatalf("first rotation = %q, %v", refusal, err)
		}
		if _, err = store.RevokeNonHumanIdentityKey(ctx, identity, key.ID, service.NonHumanIdentityKeyRevoked); err != nil {
			t.Fatalf("RevokeNonHumanIdentityKey: %v", err)
		}
		// Room for a key again, but not a day since the last rotation.
		if _, refusal, err = store.RotateNonHumanIdentityKey(ctx, nhiRotation(t, identity, rotated.Next.ID)); err != nil || refusal != service.NonHumanIdentityRefusedRotatedRecently {
			t.Fatalf("second rotation within the interval = %q, %v; want %q", refusal, err, service.NonHumanIdentityRefusedRotatedRecently)
		}
	})

	t.Run("NonHumanIdentitySecurity_IdsAndSidsComeBackAscending", func(t *testing.T) {
		ctx := context.Background()
		r := driver.NewRepo(t)
		store := nhiStore(t, r)
		owner := nhiPerson(t, r, "owner@example.com")
		identity := nhiIdentity(t, r, owner)
		key := nhiAddKey(t, store, identity, "key")
		var want []string
		for _, sid := range []string{"sid-m", "sid-c", "sid-x", "sid-a", "sid-q", "sid-f", "sid-z", "sid-b"} {
			nhiOpenSession(t, store, identity, key.ID, sid)
			want = append(want, sid)
		}
		slices.Sort(want)
		revocation, err := store.RevokeNonHumanIdentityKey(ctx, identity, key.ID, service.NonHumanIdentityKeyRevoked)
		if err != nil {
			t.Fatalf("RevokeNonHumanIdentityKey: %v", err)
		}
		if !slices.Equal(revocation.EndedSessions, want) {
			t.Errorf("RevokeNonHumanIdentityKey ended %v, want %v", revocation.EndedSessions, want)
		}

		other := nhiIdentity(t, r, owner)
		otherKey := nhiAddKey(t, store, other, "other")
		for _, sid := range []string{"sid-9", "sid-1", "sid-5", "sid-3", "sid-7"} {
			nhiOpenSession(t, store, other, otherKey.ID, sid)
		}
		sids, err := store.RevokeNonHumanIdentitySessions(ctx, other, "")
		if err != nil {
			t.Fatalf("RevokeNonHumanIdentitySessions: %v", err)
		}
		if !slices.Equal(sids, []string{"sid-1", "sid-3", "sid-5", "sid-7", "sid-9"}) {
			t.Errorf("RevokeNonHumanIdentitySessions = %v, want ascending", sids)
		}

		identities := []string{identity, other}
		for range 10 {
			identities = append(identities, nhiIdentity(t, r, owner))
		}
		slices.Sort(identities)
		suspended, err := store.SuspendNonHumanIdentities(ctx, owner)
		if err != nil {
			t.Fatalf("SuspendNonHumanIdentities: %v", err)
		}
		if !slices.Equal(suspended, identities) {
			t.Errorf("SuspendNonHumanIdentities = %v, want %v", suspended, identities)
		}
	})

	t.Run("NonHumanIdentitySecurity_SuspensionEndsSessionsAndUseByOwner", func(t *testing.T) {
		ctx := context.Background()
		r := driver.NewRepo(t)
		store := nhiStore(t, r)
		owner, bystander := nhiPerson(t, r, "owner@example.com"), nhiPerson(t, r, "bystander@example.com")
		identity, untouched := nhiIdentity(t, r, owner), nhiIdentity(t, r, bystander)
		key, untouchedKey := nhiAddKey(t, store, identity, "key"), nhiAddKey(t, store, untouched, "untouched")
		session := nhiOpenSession(t, store, identity, key.ID, "sid-suspended")
		untouchedSession := nhiOpenSession(t, store, untouched, untouchedKey.ID, "sid-untouched")

		suspended, err := store.SuspendNonHumanIdentities(ctx, owner)
		if err != nil {
			t.Fatalf("SuspendNonHumanIdentities: %v", err)
		}
		if !slices.Equal(suspended, []string{identity}) {
			t.Fatalf("suspended %v, want only the owner's identity", suspended)
		}
		nhiRequireSessionRevoked(t, r, session.SID)
		if got, err := store.RenewNonHumanIdentitySession(ctx, identity, session.SID); err != nil || got != nil {
			t.Errorf("a suspended identity renewed: %+v, %v", got, err)
		}
		if refusal := nhiMustUse(t, store, nhiUse(identity, key.ID)); refusal != service.NonHumanIdentityRefusedIdentityInactive {
			t.Errorf("a suspended identity signed: %q", refusal)
		}
		nhiRequireSessionLive(t, r, untouchedSession.SID)
		if refusal := nhiMustUse(t, store, nhiUse(untouched, untouchedKey.ID)); refusal != service.NonHumanIdentityAccepted {
			t.Errorf("another owner's identity was stopped: %q", refusal)
		}
		if human, err := r.GetUser(ctx, owner); err != nil || !isActiveForTest(human) {
			t.Errorf("the kill switch suspended the owner: %+v, %v", human, err)
		}
	})

	t.Run("NonHumanIdentitySecurity_SessionBelongsToItsIdentityAndItsLimits", func(t *testing.T) {
		ctx := context.Background()
		r := driver.NewRepo(t)
		store := nhiStore(t, r)
		owner := nhiPerson(t, r, "owner@example.com")
		identity, other := nhiIdentity(t, r, owner), nhiIdentity(t, r, owner)
		key, otherKey := nhiAddKey(t, store, identity, "key"), nhiAddKey(t, store, other, "other")
		session := nhiOpenSession(t, store, identity, key.ID, "sid-own")

		if got, err := store.RenewNonHumanIdentitySession(ctx, other, session.SID); err != nil || got != nil {
			t.Errorf("another identity renewed the session: %+v, %v", got, err)
		}
		if got, err := store.RevokeNonHumanIdentitySessions(ctx, other, session.SID); err != nil || len(got) != 0 {
			t.Errorf("another identity revoked the session: %v, %v", got, err)
		}
		nhiRequireSessionLive(t, r, session.SID)
		if _, err := store.CreateNonHumanIdentitySession(ctx, &service.NonHumanIdentitySession{SID: session.SID, IdentityID: other, KeyID: otherKey.ID}, service.NonHumanIdentitySessionLimits{}); !errors.Is(err, service.ErrAlreadyExists) {
			t.Errorf("a second session under a held sid = %v, want ErrAlreadyExists", err)
		}

		renewed, err := store.RenewNonHumanIdentitySession(ctx, identity, session.SID)
		if err != nil || renewed == nil {
			t.Fatalf("RenewNonHumanIdentitySession = %+v, %v", renewed, err)
		}
		if renewed.ExpiresAtMs != session.ExpiresAtMs {
			t.Errorf("renewal moved the absolute deadline from %d to %d", session.ExpiresAtMs, renewed.ExpiresAtMs)
		}

		idle, err := store.CreateNonHumanIdentitySession(ctx, &service.NonHumanIdentitySession{SID: "sid-idle", IdentityID: identity, KeyID: key.ID}, service.NonHumanIdentitySessionLimits{Idle: 100 * time.Millisecond, Absolute: time.Hour})
		if err != nil {
			t.Fatalf("CreateNonHumanIdentitySession(idle): %v", err)
		}
		absolute, err := store.CreateNonHumanIdentitySession(ctx, &service.NonHumanIdentitySession{SID: "sid-absolute", IdentityID: identity, KeyID: key.ID}, service.NonHumanIdentitySessionLimits{Idle: time.Hour, Absolute: 100 * time.Millisecond})
		if err != nil {
			t.Fatalf("CreateNonHumanIdentitySession(absolute): %v", err)
		}
		time.Sleep(300 * time.Millisecond)
		for _, sid := range []string{idle.SID, absolute.SID} {
			if got, err := store.RenewNonHumanIdentitySession(ctx, identity, sid); err != nil || got != nil {
				t.Errorf("%s renewed past its limit: %+v, %v", sid, got, err)
			}
		}
		listed, err := store.ListNonHumanIdentitySessions(ctx, identity)
		if err != nil {
			t.Fatalf("ListNonHumanIdentitySessions: %v", err)
		}
		for _, s := range listed {
			if s.SID == idle.SID || s.SID == absolute.SID {
				t.Errorf("a session past its limit is listed live: %s", s.SID)
			}
		}

		if err := r.RevokeSession(ctx, session.SID, time.Now().UnixMilli()); err != nil {
			t.Fatalf("RevokeSession: %v", err)
		}
		if got, err := store.RenewNonHumanIdentitySession(ctx, identity, session.SID); err != nil || got != nil {
			t.Errorf("a session revoked as a human's is (RevokeSession) renewed: %+v, %v", got, err)
		}
	})

	t.Run("NonHumanIdentitySecurity_DormancyCountsActivityNotWrites", func(t *testing.T) {
		ctx := context.Background()
		r := driver.NewRepo(t)
		store := nhiStore(t, r)
		owner := nhiPerson(t, r, "owner@example.com")
		renamed, active := nhiIdentity(t, r, owner), nhiIdentity(t, r, owner)
		activeKey := nhiAddKey(t, store, active, "key")
		time.Sleep(400 * time.Millisecond)

		if err := r.UpdateUser(ctx, renamed, map[string]any{"name": "Renamed by its owner"}); err != nil {
			t.Fatalf("UpdateUser(name): %v", err)
		}
		if refusal := nhiMustUse(t, store, nhiUse(active, activeKey.ID)); refusal != service.NonHumanIdentityAccepted {
			t.Fatalf("use = %q", refusal)
		}
		sweep, err := store.SweepNonHumanIdentities(ctx, service.NonHumanIdentitySweepPolicy{Dormant: 200 * time.Millisecond, OrphanGrace: time.Hour}, service.MaxNonHumanIdentitySweepLimit)
		if err != nil {
			t.Fatalf("SweepNonHumanIdentities: %v", err)
		}
		if !slices.Contains(sweep.Dormant, renamed) {
			t.Errorf("an identity idle since creation but renamed was not found dormant: %+v", sweep)
		}
		if slices.Contains(sweep.Dormant, active) {
			t.Errorf("an identity that just signed in was found dormant: %+v", sweep)
		}
	})

	t.Run("NonHumanIdentitySecurity_ReactivationRestartsDormancyNotOrphanhood", func(t *testing.T) {
		ctx := context.Background()
		r := driver.NewRepo(t)
		store := nhiStore(t, r)
		owner, leaver := nhiPerson(t, r, "owner@example.com"), nhiPerson(t, r, "leaver@example.com")
		dormant, orphan := nhiIdentity(t, r, owner), nhiIdentity(t, r, leaver)
		time.Sleep(400 * time.Millisecond)
		if err := r.DeleteUser(ctx, leaver); err != nil {
			t.Fatalf("DeleteUser(owner): %v", err)
		}
		policy := service.NonHumanIdentitySweepPolicy{Dormant: 200 * time.Millisecond, OrphanGrace: 0}
		first, err := store.SweepNonHumanIdentities(ctx, policy, service.MaxNonHumanIdentitySweepLimit)
		if err != nil {
			t.Fatalf("SweepNonHumanIdentities: %v", err)
		}
		if !slices.Contains(first.Dormant, dormant) || !slices.Contains(first.Orphaned, orphan) {
			t.Fatalf("first sweep = %+v, want %s dormant and %s orphaned", first, dormant, orphan)
		}
		if slices.Contains(first.Dormant, orphan) {
			t.Errorf("an identity both orphaned and dormant was reported twice: %+v", first)
		}

		for _, id := range []string{dormant, orphan} {
			if err := r.UpdateUser(ctx, id, map[string]any{"status": service.StatusActive}); err != nil {
				t.Fatalf("UpdateUser(reactivate): %v", err)
			}
		}
		second, err := store.SweepNonHumanIdentities(ctx, policy, service.MaxNonHumanIdentitySweepLimit)
		if err != nil {
			t.Fatalf("SweepNonHumanIdentities: %v", err)
		}
		if slices.Contains(second.Dormant, dormant) {
			t.Errorf("a reactivated identity was found dormant at once: %+v", second)
		}
		if !slices.Contains(second.Orphaned, orphan) {
			t.Errorf("an orphan reactivated without a transfer escaped the orphan rule: %+v", second)
		}
	})

	t.Run("NonHumanIdentitySecurity_TransferEndsOrphanhood", func(t *testing.T) {
		ctx := context.Background()
		r := driver.NewRepo(t)
		store := nhiStore(t, r)
		leaver, heir := nhiPerson(t, r, "leaver@example.com"), nhiPerson(t, r, "heir@example.com")
		identity := nhiIdentity(t, r, leaver)
		if err := r.DeleteUser(ctx, leaver); err != nil {
			t.Fatalf("DeleteUser(owner): %v", err)
		}
		states, err := store.GetNonHumanIdentityStates(ctx, []string{identity})
		if err != nil || states[identity].UnownedSinceMs == 0 {
			t.Fatalf("deleting the owner did not mark the identity unowned: %+v, %v", states[identity], err)
		}
		if ok, err := r.SetAgentOwnership(ctx, identity, leaver, heir, "", time.Now().UnixMilli()); err != nil || !ok {
			t.Fatalf("SetAgentOwnership = %v, %v", ok, err)
		}
		sweep, err := store.SweepNonHumanIdentities(ctx, service.NonHumanIdentitySweepPolicy{OrphanGrace: 0}, service.MaxNonHumanIdentitySweepLimit)
		if err != nil {
			t.Fatalf("SweepNonHumanIdentities: %v", err)
		}
		if slices.Contains(sweep.Orphaned, identity) {
			t.Errorf("an identity transferred to a new owner was suspended as an orphan")
		}
	})

	t.Run("NonHumanIdentitySecurity_OneLimitBoundsASweep", func(t *testing.T) {
		ctx := context.Background()
		r := driver.NewRepo(t)
		store := nhiStore(t, r)
		owner, leaver := nhiPerson(t, r, "owner@example.com"), nhiPerson(t, r, "leaver@example.com")
		for range 3 {
			nhiIdentity(t, r, owner)
			nhiIdentity(t, r, leaver)
		}
		time.Sleep(400 * time.Millisecond)
		if err := r.DeleteUser(ctx, leaver); err != nil {
			t.Fatalf("DeleteUser(owner): %v", err)
		}
		policy := service.NonHumanIdentitySweepPolicy{Dormant: 200 * time.Millisecond, OrphanGrace: 0}
		sweep, err := store.SweepNonHumanIdentities(ctx, policy, 4)
		if err != nil {
			t.Fatalf("SweepNonHumanIdentities: %v", err)
		}
		if n := len(sweep.Dormant) + len(sweep.Orphaned); n != 4 {
			t.Errorf("a sweep limited to 4 suspended %d: %+v", n, sweep)
		}
		for _, limit := range []int{0, -1, service.MaxNonHumanIdentitySweepLimit + 1} {
			if _, err := store.SweepNonHumanIdentities(ctx, policy, limit); !errors.Is(err, service.ErrInvalidArgument) {
				t.Errorf("limit %d = %v, want ErrInvalidArgument", limit, err)
			}
		}
	})
}

// ── Helpers ────────────────────────────────────────────────────────────

func nhiStore(t *testing.T, r service.Repository) service.NonHumanIdentityRepository {
	t.Helper()
	store, ok := r.(service.NonHumanIdentityRepository)
	if !ok {
		t.Skipf("missing: %T implements service.NonHumanIdentityRepository (stores to-do B)", r)
	}
	return store
}

func nhiPerson(t *testing.T, r service.Repository, email string) string {
	t.Helper()
	id, err := r.CreateUser(context.Background(), &service.User{Status: service.StatusActive, Role: "member", Email: email, Kind: service.UserKindPerson})
	if err != nil {
		t.Fatalf("CreateUser(person): %v", err)
	}
	return id
}

func nhiIdentity(t *testing.T, r service.Repository, ownerID string) string {
	t.Helper()
	id, err := r.CreateUser(context.Background(), &service.User{Status: service.StatusActive, Role: "member", Name: "Build runner", Kind: service.UserKindAgent, OwnerUserID: ownerID})
	if err != nil {
		t.Fatalf("CreateUser(non-human identity): %v", err)
	}
	return id
}

var nhiKeySeq struct {
	sync.Mutex
	n int
}

// nhiNewKey is a fresh P-256 key for identityID, not yet stored, with an id
// no other test shares.
func nhiNewKey(t *testing.T, identityID, name string) *service.NonHumanIdentityKey {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	nhiKeySeq.Lock()
	nhiKeySeq.n++
	id := fmt.Sprintf("nhikey-%s-%d", name, nhiKeySeq.n)
	nhiKeySeq.Unlock()
	return &service.NonHumanIdentityKey{ID: id, IdentityID: identityID, Name: name, Algorithm: service.NonHumanIdentityKeyES256, PublicKey: der, CreatedBy: service.NonHumanIdentityKeyCreatedByOperator}
}

func nhiAddKey(t *testing.T, store service.NonHumanIdentityRepository, identityID, name string) *service.NonHumanIdentityKey {
	t.Helper()
	key, err := store.AddNonHumanIdentityKey(context.Background(), nhiNewKey(t, identityID, name), time.Hour)
	if err != nil {
		t.Fatalf("AddNonHumanIdentityKey(%s): %v", name, err)
	}
	return key
}

func nhiOpenSession(t *testing.T, store service.NonHumanIdentityRepository, identityID, keyID, sid string) *service.NonHumanIdentitySession {
	t.Helper()
	session, err := store.CreateNonHumanIdentitySession(context.Background(), &service.NonHumanIdentitySession{SID: sid, IdentityID: identityID, KeyID: keyID}, service.NonHumanIdentitySessionLimits{Idle: time.Hour, Absolute: 24 * time.Hour})
	if err != nil {
		t.Fatalf("CreateNonHumanIdentitySession(%s): %v", sid, err)
	}
	return session
}

// nhiJTI is a fresh one-time id.
func nhiJTI() string { return rand.Text() + rand.Text() }

// nhiUse is a use of a fresh assertion that is good now.
func nhiUse(identityID, keyID string) service.NonHumanIdentityAssertionUse {
	now := time.Now()
	return service.NonHumanIdentityAssertionUse{IdentityID: identityID, KeyID: keyID, JWTID: nhiJTI(), NotBeforeMs: now.Add(-time.Second).UnixMilli(), ExpiresAtMs: now.Add(time.Minute).UnixMilli()}
}

func nhiRotation(t *testing.T, identityID, keyID string) service.NonHumanIdentityKeyRotation {
	t.Helper()
	next := nhiNewKey(t, identityID, "next")
	next.CreatedBy = identityID
	return service.NonHumanIdentityKeyRotation{Use: nhiUse(identityID, keyID), Next: next, Lifetime: time.Hour, Overlap: time.Hour}
}

func nhiMustUse(t *testing.T, store service.NonHumanIdentityRepository, use service.NonHumanIdentityAssertionUse) service.NonHumanIdentityRefusal {
	t.Helper()
	refusal, err := store.UseNonHumanIdentityAssertion(context.Background(), use)
	if err != nil {
		t.Fatalf("UseNonHumanIdentityAssertion: %v", err)
	}
	return refusal
}

func nhiWorkingKeys(t *testing.T, store service.NonHumanIdentityRepository, identityID string) int {
	t.Helper()
	keys, err := store.ListNonHumanIdentityKeys(context.Background(), identityID)
	if err != nil {
		t.Fatalf("ListNonHumanIdentityKeys: %v", err)
	}
	working := 0
	for _, k := range keys {
		if k.RevokedAtMs == 0 {
			working++
		}
	}
	return working
}

// nhiRace runs n calls of fn at once, released together, and returns their
// results; an error from any fails the test.
func nhiRace(t *testing.T, n int, fn func(i int) (service.NonHumanIdentityRefusal, error)) []service.NonHumanIdentityRefusal {
	t.Helper()
	results := make([]service.NonHumanIdentityRefusal, n)
	errs := make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			results[i], errs[i] = fn(i)
		}()
	}
	close(start)
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatalf("race: %v", err)
	}
	return results
}

func nhiCount(results []service.NonHumanIdentityRefusal, want service.NonHumanIdentityRefusal) int {
	n := 0
	for _, r := range results {
		if r == want {
			n++
		}
	}
	return n
}

func nhiRequireSessionRevoked(t *testing.T, r service.Repository, sid string) {
	t.Helper()
	record, err := r.GetSessionBySid(context.Background(), sid)
	if err != nil && !errors.Is(err, service.ErrNotFound) {
		t.Fatalf("GetSessionBySid(%s): %v", sid, err)
	}
	if record != nil && record.RevokedAtMs == 0 {
		t.Errorf("session %s is still live", sid)
	}
}

func nhiRequireSessionLive(t *testing.T, r service.Repository, sid string) {
	t.Helper()
	record, err := r.GetSessionBySid(context.Background(), sid)
	if err != nil || record == nil || record.RevokedAtMs != 0 {
		t.Errorf("session %s is not live: %+v, %v", sid, record, err)
	}
}

func isActiveForTest(u *service.User) bool {
	return u != nil && (u.Status == "" || u.Status == service.StatusActive)
}
