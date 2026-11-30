package conformance

import (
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
// Time passes by the driver's Elapse hook, never by waiting, and every time a
// case hands the store is read from the driver's Now.
func runNonHumanIdentitySecurityConformance(t *testing.T, driver Driver) {
	t.Helper()
	const day = 24 * time.Hour
	// sessionLimits are what a sign-in opens a session with.
	sessionLimits := service.NonHumanIdentitySessionLimits{Idle: time.Hour, Absolute: day}

	t.Run("NonHumanIdentitySecurity_ForeignProjectIdentityIsNotFoundAnywhere", func(t *testing.T) {
		home := newNonHumanEnv(t, driver)
		foreign := home.other("proj-nhi-foreign")
		owner := foreign.foreignHuman(home)
		victim := foreign.foreignTo(home, func() string { return foreign.nonHumanIdentity(owner) })
		key := foreign.addKey(victim, time.Hour)
		session := foreign.createSession(victim, key.ID, "foreign-sid", sessionLimits)
		if err := foreign.store.SetNonHumanIdentityAllowedNetworks(foreign.ctx, victim, []string{"192.0.2.0/24"}); err != nil {
			t.Fatalf("SetNonHumanIdentityAllowedNetworks(foreign): %v", err)
		}
		ctx, store := home.ctx, home.store

		if _, err := store.AddNonHumanIdentityKey(ctx, home.newKey(victim), time.Hour); !errors.Is(err, service.ErrNotFound) {
			t.Errorf("AddNonHumanIdentityKey(foreign identity) = %v, want ErrNotFound", err)
		}
		if _, err := store.CreateNonHumanIdentitySession(ctx, &service.NonHumanIdentitySession{SID: "planted-sid", IdentityID: victim, KeyID: key.ID}, service.NonHumanIdentitySessionLimits{}); !errors.Is(err, service.ErrNotFound) {
			t.Errorf("CreateNonHumanIdentitySession(foreign identity) = %v, want ErrNotFound", err)
		}
		if err := store.SetNonHumanIdentityAllowedNetworks(ctx, victim, []string{"0.0.0.0/0"}); !errors.Is(err, service.ErrNotFound) {
			t.Errorf("SetNonHumanIdentityAllowedNetworks(foreign identity) = %v, want ErrNotFound", err)
		}
		if got, err := store.GetNonHumanIdentityKey(ctx, key.ID); err != nil || got != nil {
			t.Errorf("GetNonHumanIdentityKey(foreign key) = %+v, %v; want nil", got, err)
		}
		if got, err := store.ListNonHumanIdentityKeys(ctx, victim); err != nil || len(got) != 0 {
			t.Errorf("ListNonHumanIdentityKeys(foreign identity) = %d keys, %v; want none", len(got), err)
		}
		if _, err := store.RevokeNonHumanIdentityKey(ctx, victim, key.ID, service.NonHumanIdentityKeyCompromised); !errors.Is(err, service.ErrNotFound) {
			t.Errorf("RevokeNonHumanIdentityKey(foreign key) = %v, want ErrNotFound", err)
		}
		use := foreign.freshUse(victim, key.ID)
		if refusal := home.use(use); refusal != service.NonHumanIdentityRefusedKeyUnknown {
			t.Errorf("UseNonHumanIdentityAssertion(foreign key) = %q, want %q", refusal, service.NonHumanIdentityRefusedKeyUnknown)
		}
		if _, refusal, err := store.RotateNonHumanIdentityKey(ctx, home.freshRotation(victim, key.ID)); err == nil && refusal != service.NonHumanIdentityRefusedKeyUnknown {
			t.Errorf("RotateNonHumanIdentityKey(foreign key) = %q, want %q or an error", refusal, service.NonHumanIdentityRefusedKeyUnknown)
		}
		if got, err := store.RenewNonHumanIdentitySession(ctx, victim, session.SID); err != nil || got != nil {
			t.Errorf("RenewNonHumanIdentitySession(foreign session) = %+v, %v; want nil", got, err)
		}
		if got, err := store.ListNonHumanIdentitySessions(ctx, victim); err != nil || len(got) != 0 {
			t.Errorf("ListNonHumanIdentitySessions(foreign identity) = %d, %v; want none", len(got), err)
		}
		if got, err := store.RevokeNonHumanIdentitySessions(ctx, victim, ""); err != nil || len(got) != 0 {
			t.Errorf("RevokeNonHumanIdentitySessions(foreign identity) = %v, %v; want none", got, err)
		}
		if state := home.state(victim); len(state.AllowedNetworks) != 0 {
			t.Errorf("GetNonHumanIdentityStates(foreign identity) = %+v, want the zero state", state)
		}
		if got, err := store.SuspendNonHumanIdentities(ctx, owner, service.NonHumanIdentityAuthorityProjectAdmin); err != nil || len(got) != 0 {
			t.Errorf("SuspendNonHumanIdentities(foreign owner) = %v, %v; want none", got, err)
		}

		// Nothing in the foreign project moved.
		if stored := foreign.user(victim); !stored.IsActiveNonHumanIdentity() {
			t.Fatalf("the foreign identity is no longer active: %+v", stored)
		}
		if refusal := foreign.use(use); refusal != service.NonHumanIdentityAccepted {
			t.Errorf("the foreign key stopped working, or its jti was spent from another project: %q", refusal)
		}
		if got, err := foreign.store.ListNonHumanIdentityKeys(foreign.ctx, victim); err != nil || len(got) != 1 {
			t.Errorf("the foreign identity has %d keys, %v; want its one", len(got), err)
		}
		foreign.wantSessionRevoked(session.SID, false)
	})

	t.Run("NonHumanIdentitySecurity_KeySignsOnlyForItsIdentity", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		owner := e.human()
		victim, attacker := e.nonHumanIdentity(owner), e.nonHumanIdentity(owner)
		attackerKey := e.addKey(attacker, time.Hour)
		e.addKey(victim, time.Hour)

		e.wantRefusal(service.NonHumanIdentityRefusedKeyUnknown, e.freshUse(victim, attackerKey.ID))
		if _, refusal, err := e.store.RotateNonHumanIdentityKey(e.ctx, e.freshRotation(victim, attackerKey.ID)); err == nil && refusal != service.NonHumanIdentityRefusedKeyUnknown {
			t.Errorf("a rotation of one identity signed with another's key = %q, want %q", refusal, service.NonHumanIdentityRefusedKeyUnknown)
		}
		if _, err := e.store.RevokeNonHumanIdentityKey(e.ctx, victim, attackerKey.ID, service.NonHumanIdentityKeyRevoked); !errors.Is(err, service.ErrNotFound) {
			t.Errorf("revoking another identity's key = %v, want ErrNotFound", err)
		}
		if got := e.key(attackerKey.ID); got == nil || got.RevokedAtMs != 0 {
			t.Errorf("another identity's key changed: %+v", got)
		}
	})

	t.Run("NonHumanIdentitySecurity_OnlyAnActiveNonHumanIdentitySigns", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		owner := e.human()

		// A key on a human's account, if a store takes it at all, signs nothing.
		human := e.human()
		if key, err := e.store.AddNonHumanIdentityKey(e.ctx, e.newKey(human), time.Hour); err == nil {
			e.wantRefusal(service.NonHumanIdentityRefusedIdentityInactive, e.freshUse(human, key.ID))
		}

		identity := e.nonHumanIdentity(owner)
		key := e.addKey(identity, time.Hour)
		for _, status := range []string{service.StatusDeactivated, "suspended", service.StatusPendingDeletion} {
			if err := e.repo.UpdateUser(e.ctx, identity, map[string]any{"status": status}); err != nil {
				t.Fatalf("UpdateUser(status %s): %v", status, err)
			}
			use := e.freshUse(identity, key.ID)
			if refusal := e.use(use); refusal != service.NonHumanIdentityRefusedIdentityInactive {
				t.Errorf("status %s: use = %q, want %q", status, refusal, service.NonHumanIdentityRefusedIdentityInactive)
			}
			if err := e.repo.UpdateUser(e.ctx, identity, map[string]any{"status": service.StatusActive}); err != nil {
				t.Fatalf("UpdateUser(active): %v", err)
			}
			if refusal := e.use(use); refusal != service.NonHumanIdentityAccepted {
				t.Errorf("status %s: the refused use spent its jti: %q", status, refusal)
			}
		}
	})

	t.Run("NonHumanIdentitySecurity_WindowIsJudgedOnTheStoreClock", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		identity := e.identity()
		key := e.addKey(identity, time.Hour)
		now := e.now()
		lead := service.NonHumanIdentityAssertionLead.Milliseconds()
		const margin = 2_000 // the store's clock and this reading differ by milliseconds

		for _, tc := range []struct {
			name      string
			notBefore int64
			expires   int64
			want      service.NonHumanIdentityRefusal
		}{
			{"issued_an_hour_ahead", now + time.Hour.Milliseconds(), now + time.Hour.Milliseconds() + 60_000, service.NonHumanIdentityRefusedOutsideWindow},
			{"issued_beyond_the_lead", now + lead + margin, now + lead + 30_000, service.NonHumanIdentityRefusedOutsideWindow},
			{"expired_a_moment_ago", now - 60_000, now - margin, service.NonHumanIdentityRefusedOutsideWindow},
			{"expired_a_day_ago", now - day.Milliseconds(), now - day.Milliseconds() + 60_000, service.NonHumanIdentityRefusedOutsideWindow},
			{"issued_within_the_lead", now + lead - margin, now + 60_000, service.NonHumanIdentityAccepted},
		} {
			t.Run(tc.name, func(t *testing.T) {
				use := service.NonHumanIdentityAssertionUse{IdentityID: identity, KeyID: key.ID, JWTID: "window-" + tc.name, NotBeforeMs: tc.notBefore, ExpiresAtMs: tc.expires}
				e.wantRefusal(tc.want, use)
				if tc.want == service.NonHumanIdentityAccepted {
					return
				}
				use.NotBeforeMs, use.ExpiresAtMs = now-margin, now+60_000
				if refusal := e.use(use); refusal != service.NonHumanIdentityAccepted {
					t.Errorf("a use refused for its window spent its jti: %q", refusal)
				}
			})
		}
	})

	t.Run("NonHumanIdentitySecurity_JTIIsSpentOncePerIdentity", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		owner := e.human()
		identity, other := e.nonHumanIdentity(owner), e.nonHumanIdentity(owner)
		first, second := e.addKey(identity, time.Hour), e.addKey(identity, time.Hour)
		otherKey := e.addKey(other, time.Hour)

		use := e.freshUse(identity, first.ID)
		e.wantRefusal(service.NonHumanIdentityAccepted, use)
		e.wantRefusal(service.NonHumanIdentityRefusedReplayed, use)
		sameJTIOtherKey := use
		sameJTIOtherKey.KeyID = second.ID
		e.wantRefusal(service.NonHumanIdentityRefusedReplayed, sameJTIOtherKey)
		otherIdentity := use
		otherIdentity.IdentityID, otherIdentity.KeyID = other, otherKey.ID
		// Another identity's use of the same jti is accepted: one identity cannot spend another's.
		e.wantRefusal(service.NonHumanIdentityAccepted, otherIdentity)
	})

	t.Run("NonHumanIdentitySecurity_ConcurrentReplaysHaveOneWinner", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		identity := e.identity()
		key := e.addKey(identity, time.Hour)
		use := e.freshUse(identity, key.ID)
		const racers = 16
		results := raceAll(t, racers, func(int) (service.NonHumanIdentityRefusal, error) {
			return e.store.UseNonHumanIdentityAssertion(e.ctx, use)
		})
		if accepted := countRefusals(results, service.NonHumanIdentityAccepted); accepted != 1 {
			t.Fatalf("%d of %d concurrent uses of one jti were accepted, want exactly 1 (%v)", accepted, racers, results)
		}
	})

	t.Run("NonHumanIdentitySecurity_ConcurrentAddsCannotPassTheKeyLimit", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		identity := e.identity()
		keys := make([]*service.NonHumanIdentityKey, 8)
		for i := range keys {
			keys[i] = e.newKey(identity)
		}
		var mu sync.Mutex
		added := 0
		raceAll(t, len(keys), func(i int) (service.NonHumanIdentityRefusal, error) {
			_, err := e.store.AddNonHumanIdentityKey(e.ctx, keys[i], time.Hour)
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
		if n := e.workingKeys(identity); n != service.MaxActiveNonHumanIdentityKeys {
			t.Fatalf("%d keys work, want %d", n, service.MaxActiveNonHumanIdentityKeys)
		}
	})

	t.Run("NonHumanIdentitySecurity_PublicKeyIsEnrolledOnceForGood", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		owner := e.human()
		identity, other := e.nonHumanIdentity(owner), e.nonHumanIdentity(owner)
		key := e.addKey(identity, time.Hour)

		copied := e.newKey(other)
		copied.PublicKey = key.PublicKey
		_, err := e.store.AddNonHumanIdentityKey(e.ctx, copied, time.Hour)
		wantErr(t, "another identity enrolling the same public key", err, service.ErrAlreadyExists)
		if _, err = e.store.RevokeNonHumanIdentityKey(e.ctx, identity, key.ID, service.NonHumanIdentityKeyCompromised); err != nil {
			t.Fatalf("RevokeNonHumanIdentityKey: %v", err)
		}
		again := e.newKey(identity)
		again.PublicKey = key.PublicKey
		_, err = e.store.AddNonHumanIdentityKey(e.ctx, again, time.Hour)
		wantErr(t, "re-enrolling a compromised key", err, service.ErrAlreadyExists)

		// With the identity at its limit, the limit is what is reported.
		e.addKey(identity, time.Hour)
		e.addKey(identity, time.Hour)
		duplicate := e.newKey(identity)
		duplicate.PublicKey = key.PublicKey
		_, err = e.store.AddNonHumanIdentityKey(e.ctx, duplicate, time.Hour)
		wantErr(t, "a duplicate key at the limit", err, service.ErrNonHumanIdentityKeyLimit)
	})

	t.Run("NonHumanIdentitySecurity_AddRefusesWhatIsNotAKey", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		identity := e.identity()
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
			key := e.newKey(identity)
			tc.edit(key)
			_, err := e.store.AddNonHumanIdentityKey(e.ctx, key, tc.lifetime)
			wantErr(t, tc.name, err, service.ErrInvalidArgument)
		}
		if n := e.workingKeys(identity); n != 0 {
			t.Errorf("%d keys were stored", n)
		}
	})

	t.Run("NonHumanIdentitySecurity_RevokingAStoppedKeyStillEndsItsSessions", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		identity := e.identity()

		// Expired: the key stopped by itself, its session did not.
		expiring := e.addKey(identity, time.Hour)
		expiredSession := e.createSession(identity, expiring.ID, "sid-expired-key", service.NonHumanIdentitySessionLimits{Absolute: day})
		e.elapse(2 * time.Hour)
		revocation, err := e.store.RevokeNonHumanIdentityKey(e.ctx, identity, expiring.ID, service.NonHumanIdentityKeyCompromised)
		if err != nil {
			t.Fatalf("RevokeNonHumanIdentityKey(expired): %v", err)
		}
		if revocation.Changed {
			t.Errorf("revoking an expired key reports Changed")
		}
		if !slices.Contains(revocation.EndedSessions, expiredSession.SID) {
			t.Errorf("revoking an expired key ended %v, want its session %s", revocation.EndedSessions, expiredSession.SID)
		}
		e.wantSessionRevoked(expiredSession.SID, true)

		// Revoked already: no session opens under it at all, and re-revoking
		// keeps the first revocation's reason.
		revoked := e.addKey(identity, time.Hour)
		if _, err = e.store.RevokeNonHumanIdentityKey(e.ctx, identity, revoked.ID, service.NonHumanIdentityKeyRevoked); err != nil {
			t.Fatalf("RevokeNonHumanIdentityKey: %v", err)
		}
		_, err = e.store.CreateNonHumanIdentitySession(e.ctx, &service.NonHumanIdentitySession{SID: "sid-after-revocation", IdentityID: identity, KeyID: revoked.ID}, sessionLimits)
		wantErr(t, "a session under a revoked key", err, service.ErrNonHumanIdentityKeyNotLive)
		revocation, err = e.store.RevokeNonHumanIdentityKey(e.ctx, identity, revoked.ID, service.NonHumanIdentityKeyCompromised)
		if err != nil {
			t.Fatalf("RevokeNonHumanIdentityKey(again): %v", err)
		}
		if revocation.Changed || revocation.Key.RevocationReason != service.NonHumanIdentityKeyRevoked {
			t.Errorf("re-revoking changed the key: Changed=%v reason=%q", revocation.Changed, revocation.Key.RevocationReason)
		}
		if len(revocation.EndedSessions) != 0 {
			t.Errorf("re-revoking ended %v, want none: no session opened under the revoked key", revocation.EndedSessions)
		}
	})

	t.Run("NonHumanIdentitySecurity_RotationAddsAKeyOnlyToTheSigner", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		owner := e.human()
		signer, victim := e.nonHumanIdentity(owner), e.nonHumanIdentity(owner)
		key := e.addKey(signer, time.Hour)

		for _, tc := range []struct {
			name string
			edit func(n *service.NonHumanIdentityKey)
		}{
			{"next_for_another_identity", func(n *service.NonHumanIdentityKey) { n.IdentityID, n.CreatedBy = victim, victim }},
			{"next_for_another_identity_created_by_the_signer", func(n *service.NonHumanIdentityKey) { n.IdentityID = victim }},
			{"next_created_by_someone_else", func(n *service.NonHumanIdentityKey) { n.CreatedBy = owner }},
		} {
			rotation := e.freshRotation(signer, key.ID)
			tc.edit(rotation.Next)
			rotated, refusal, err := e.store.RotateNonHumanIdentityKey(e.ctx, rotation)
			if err == nil && refusal == service.NonHumanIdentityAccepted {
				t.Errorf("%s: rotation accepted, added %+v", tc.name, rotated.Next)
			}
			if err != nil {
				wantErr(t, tc.name, err, service.ErrInvalidArgument)
			}
			if n := e.workingKeys(victim); n != 0 {
				t.Fatalf("%s: a rotation signed by one identity gave another %d keys", tc.name, n)
			}
			e.wantRefusal(service.NonHumanIdentityAccepted, rotation.Use) // the refused rotation spent no jti
		}
	})

	t.Run("NonHumanIdentitySecurity_RefusedRotationLeavesItsJTIUnused", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		identity := e.identity()
		key := e.addKey(identity, time.Hour)
		rotation := e.freshRotation(identity, key.ID)
		rotation.Next.PublicKey = key.PublicKey
		if _, refusal := e.rotate(rotation); refusal != service.NonHumanIdentityRefusedKeyExists {
			t.Fatalf("rotation to a held key = %q, want %q", refusal, service.NonHumanIdentityRefusedKeyExists)
		}
		if got := e.key(key.ID); got == nil || got.ExpiresAtMs != key.ExpiresAtMs {
			t.Errorf("a refused rotation moved the signing key's expiry: %+v", got)
		}
		e.wantRefusal(service.NonHumanIdentityAccepted, rotation.Use)
	})

	t.Run("NonHumanIdentitySecurity_ConcurrentRotationsHaveOneWinner", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		identity := e.identity()
		key := e.addKey(identity, time.Hour)
		rotations := make([]service.NonHumanIdentityKeyRotation, 8)
		for i := range rotations {
			rotations[i] = e.freshRotation(identity, key.ID)
		}
		results := raceAll(t, len(rotations), func(i int) (service.NonHumanIdentityRefusal, error) {
			_, refusal, err := e.store.RotateNonHumanIdentityKey(e.ctx, rotations[i])
			return refusal, err
		})
		if accepted := countRefusals(results, service.NonHumanIdentityAccepted); accepted != 1 {
			t.Fatalf("%d of %d concurrent rotations were accepted, want exactly 1 (%v)", accepted, len(rotations), results)
		}
		if n := e.workingKeys(identity); n != service.MaxActiveNonHumanIdentityKeys {
			t.Fatalf("%d keys work after the race, want %d", n, service.MaxActiveNonHumanIdentityKeys)
		}
	})

	t.Run("NonHumanIdentitySecurity_RotationIsRateLimited", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		identity := e.identity()
		key := e.addKey(identity, time.Hour)
		rotated, refusal := e.rotate(e.freshRotation(identity, key.ID))
		if refusal != service.NonHumanIdentityAccepted {
			t.Fatalf("first rotation = %q", refusal)
		}
		if _, err := e.store.RevokeNonHumanIdentityKey(e.ctx, identity, key.ID, service.NonHumanIdentityKeyRevoked); err != nil {
			t.Fatalf("RevokeNonHumanIdentityKey: %v", err)
		}
		// Room for a key again, but not a day since the last rotation.
		if _, refusal = e.rotate(e.freshRotation(identity, rotated.Next.ID)); refusal != service.NonHumanIdentityRefusedRotatedRecently {
			t.Fatalf("second rotation within the interval = %q, want %q", refusal, service.NonHumanIdentityRefusedRotatedRecently)
		}
	})

	t.Run("NonHumanIdentitySecurity_IdsAndSidsComeBackAscending", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		owner := e.human()
		identity := e.nonHumanIdentity(owner)
		key := e.addKey(identity, time.Hour)
		var want []string
		for _, sid := range []string{"sid-m", "sid-c", "sid-x", "sid-a", "sid-q", "sid-f", "sid-z", "sid-b"} {
			e.createSession(identity, key.ID, sid, sessionLimits)
			want = append(want, sid)
		}
		slices.Sort(want)
		revocation, err := e.store.RevokeNonHumanIdentityKey(e.ctx, identity, key.ID, service.NonHumanIdentityKeyRevoked)
		if err != nil {
			t.Fatalf("RevokeNonHumanIdentityKey: %v", err)
		}
		wantIDs(t, "RevokeNonHumanIdentityKey ended", revocation.EndedSessions, want)

		other := e.nonHumanIdentity(owner)
		otherKey := e.addKey(other, time.Hour)
		for _, sid := range []string{"sid-9", "sid-1", "sid-5", "sid-3", "sid-7"} {
			e.createSession(other, otherKey.ID, sid, sessionLimits)
		}
		sids, err := e.store.RevokeNonHumanIdentitySessions(e.ctx, other, "")
		if err != nil {
			t.Fatalf("RevokeNonHumanIdentitySessions: %v", err)
		}
		wantIDs(t, "RevokeNonHumanIdentitySessions", sids, []string{"sid-1", "sid-3", "sid-5", "sid-7", "sid-9"})

		identities := []string{identity, other}
		for range 10 {
			identities = append(identities, e.nonHumanIdentity(owner))
		}
		slices.Sort(identities)
		suspended, err := e.store.SuspendNonHumanIdentities(e.ctx, owner, service.NonHumanIdentityAuthorityProjectAdmin)
		if err != nil {
			t.Fatalf("SuspendNonHumanIdentities: %v", err)
		}
		wantIDs(t, "SuspendNonHumanIdentities", suspended, identities)
	})

	t.Run("NonHumanIdentitySecurity_SuspensionEndsSessionsAndUseByOwner", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		owner, bystander := e.human(), e.human()
		identity, untouched := e.nonHumanIdentity(owner), e.nonHumanIdentity(bystander)
		key, untouchedKey := e.addKey(identity, time.Hour), e.addKey(untouched, time.Hour)
		session := e.createSession(identity, key.ID, "sid-suspended", sessionLimits)
		untouchedSession := e.createSession(untouched, untouchedKey.ID, "sid-untouched", sessionLimits)

		suspended, err := e.store.SuspendNonHumanIdentities(e.ctx, owner, service.NonHumanIdentityAuthorityProjectAdmin)
		if err != nil {
			t.Fatalf("SuspendNonHumanIdentities: %v", err)
		}
		wantIDs(t, "suspended", suspended, []string{identity})
		e.wantSessionRevoked(session.SID, true)
		if got, err := e.store.RenewNonHumanIdentitySession(e.ctx, identity, session.SID); err != nil || got != nil {
			t.Errorf("a suspended identity renewed: %+v, %v", got, err)
		}
		e.wantRefusal(service.NonHumanIdentityRefusedIdentityInactive, e.freshUse(identity, key.ID))
		e.wantSessionRevoked(untouchedSession.SID, false)
		e.wantRefusal(service.NonHumanIdentityAccepted, e.freshUse(untouched, untouchedKey.ID))
		if human := e.user(owner); human.Status != service.StatusActive {
			t.Errorf("the kill switch suspended the owner: %+v", human)
		}
	})

	t.Run("NonHumanIdentitySecurity_SessionBelongsToItsIdentityAndItsLimits", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		owner := e.human()
		identity, other := e.nonHumanIdentity(owner), e.nonHumanIdentity(owner)
		key, otherKey := e.addKey(identity, 24*time.Hour), e.addKey(other, time.Hour)
		session := e.createSession(identity, key.ID, "sid-own", sessionLimits)

		if got, err := e.store.RenewNonHumanIdentitySession(e.ctx, other, session.SID); err != nil || got != nil {
			t.Errorf("another identity renewed the session: %+v, %v", got, err)
		}
		if got, err := e.store.RevokeNonHumanIdentitySessions(e.ctx, other, session.SID); err != nil || len(got) != 0 {
			t.Errorf("another identity revoked the session: %v, %v", got, err)
		}
		e.wantSessionRevoked(session.SID, false)
		_, err := e.store.CreateNonHumanIdentitySession(e.ctx, &service.NonHumanIdentitySession{SID: session.SID, IdentityID: other, KeyID: otherKey.ID}, service.NonHumanIdentitySessionLimits{})
		wantErr(t, "a second session under a held sid", err, service.ErrAlreadyExists)

		renewed, err := e.store.RenewNonHumanIdentitySession(e.ctx, identity, session.SID)
		if err != nil || renewed == nil {
			t.Fatalf("RenewNonHumanIdentitySession = %+v, %v", renewed, err)
		}
		if renewed.ExpiresAtMs != session.ExpiresAtMs {
			t.Errorf("renewal moved the absolute deadline from %d to %d", session.ExpiresAtMs, renewed.ExpiresAtMs)
		}

		idle := e.createSession(identity, key.ID, "sid-idle", service.NonHumanIdentitySessionLimits{Idle: 10 * time.Minute, Absolute: time.Hour})
		absolute := e.createSession(identity, key.ID, "sid-absolute", service.NonHumanIdentitySessionLimits{Idle: time.Hour, Absolute: 10 * time.Minute})
		e.elapse(15 * time.Minute)
		for _, sid := range []string{idle.SID, absolute.SID} {
			if got, err := e.store.RenewNonHumanIdentitySession(e.ctx, identity, sid); err != nil || got != nil {
				t.Errorf("%s renewed past its limit: %+v, %v", sid, got, err)
			}
		}
		listed, err := e.store.ListNonHumanIdentitySessions(e.ctx, identity)
		if err != nil {
			t.Fatalf("ListNonHumanIdentitySessions: %v", err)
		}
		for _, s := range listed {
			if s.SID == idle.SID || s.SID == absolute.SID {
				t.Errorf("a session past its limit is listed live: %s", s.SID)
			}
		}

		if err := e.repo.RevokeSession(e.ctx, session.SID, e.now()); err != nil {
			t.Fatalf("RevokeSession: %v", err)
		}
		if got, err := e.store.RenewNonHumanIdentitySession(e.ctx, identity, session.SID); err != nil || got != nil {
			t.Errorf("a session revoked as a human's is (RevokeSession) renewed: %+v, %v", got, err)
		}
	})

	t.Run("NonHumanIdentitySecurity_DormancyCountsActivityNotWrites", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		owner := e.human()
		renamed, active := e.nonHumanIdentity(owner), e.nonHumanIdentity(owner)
		activeKey := e.addKey(active, 90*day)
		e.elapse(31 * day)

		if err := e.repo.UpdateUser(e.ctx, renamed, map[string]any{"name": "Renamed by its owner"}); err != nil {
			t.Fatalf("UpdateUser(name): %v", err)
		}
		e.wantRefusal(service.NonHumanIdentityAccepted, e.freshUse(active, activeKey.ID))
		sweep := e.sweep(service.NonHumanIdentitySweepPolicy{Dormant: 30 * day, OrphanGrace: time.Hour}, service.MaxNonHumanIdentitySweepLimit)
		if !slices.Contains(sweep.Dormant, renamed) {
			t.Errorf("an identity idle since creation but renamed was not found dormant: %+v", sweep)
		}
		if slices.Contains(sweep.Dormant, active) {
			t.Errorf("an identity that just signed in was found dormant: %+v", sweep)
		}
	})

	t.Run("NonHumanIdentitySecurity_ReactivationRestartsDormancyNotOrphanhood", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		owner, leaver := e.human(), e.human()
		dormant, orphan := e.nonHumanIdentity(owner), e.nonHumanIdentity(leaver)
		e.elapse(31 * day)
		if err := e.repo.DeleteUser(e.ctx, leaver); err != nil {
			t.Fatalf("DeleteUser(owner): %v", err)
		}
		policy := service.NonHumanIdentitySweepPolicy{Dormant: 30 * day, OrphanGrace: 0}
		first := e.sweep(policy, service.MaxNonHumanIdentitySweepLimit)
		if !slices.Contains(first.Dormant, dormant) || !slices.Contains(first.Orphaned, orphan) {
			t.Fatalf("first sweep = %+v, want %s dormant and %s orphaned", first, dormant, orphan)
		}
		if slices.Contains(first.Dormant, orphan) {
			t.Errorf("an identity both orphaned and dormant was reported twice: %+v", first)
		}

		for _, id := range []string{dormant, orphan} {
			if err := e.repo.UpdateUser(e.ctx, id, map[string]any{"status": service.StatusActive}); err != nil {
				t.Fatalf("UpdateUser(reactivate): %v", err)
			}
		}
		second := e.sweep(policy, service.MaxNonHumanIdentitySweepLimit)
		if slices.Contains(second.Dormant, dormant) {
			t.Errorf("a reactivated identity was found dormant at once: %+v", second)
		}
		if !slices.Contains(second.Orphaned, orphan) {
			t.Errorf("an orphan reactivated without a transfer escaped the orphan rule: %+v", second)
		}
	})

	t.Run("NonHumanIdentitySecurity_TransferEndsOrphanhood", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		leaver, heir := e.human(), e.human()
		identity := e.nonHumanIdentity(leaver)
		if err := e.repo.DeleteUser(e.ctx, leaver); err != nil {
			t.Fatalf("DeleteUser(owner): %v", err)
		}
		if e.state(identity).UnownedSinceMs == 0 {
			t.Fatal("deleting the owner did not mark the identity unowned")
		}
		if ok, err := e.repo.SetNonHumanIdentityOwnership(e.ctx, identity, leaver, heir, "", e.now()); err != nil || !ok {
			t.Fatalf("SetNonHumanIdentityOwnership = %v, %v", ok, err)
		}
		sweep := e.sweep(service.NonHumanIdentitySweepPolicy{OrphanGrace: 0}, service.MaxNonHumanIdentitySweepLimit)
		if slices.Contains(sweep.Orphaned, identity) {
			t.Errorf("an identity transferred to a new owner was suspended as an orphan")
		}
	})

	t.Run("NonHumanIdentitySecurity_OneLimitBoundsASweep", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		owner, leaver := e.human(), e.human()
		for range 3 {
			e.nonHumanIdentity(owner)
			e.nonHumanIdentity(leaver)
		}
		e.elapse(31 * day)
		if err := e.repo.DeleteUser(e.ctx, leaver); err != nil {
			t.Fatalf("DeleteUser(owner): %v", err)
		}
		policy := service.NonHumanIdentitySweepPolicy{Dormant: 30 * day, OrphanGrace: 0}
		sweep := e.sweep(policy, 4)
		if n := len(sweep.Dormant) + len(sweep.Orphaned); n != 4 {
			t.Errorf("a sweep limited to 4 suspended %d: %+v", n, sweep)
		}
		for _, limit := range []int{0, -1, service.MaxNonHumanIdentitySweepLimit + 1} {
			_, err := e.store.SweepNonHumanIdentities(e.ctx, policy, limit)
			wantErr(t, fmt.Sprintf("limit %d", limit), err, service.ErrInvalidArgument)
		}
	})
}

// freshUse is a use of an assertion that is good now, with a jti no other use
// of e has.
func (e *nonHumanEnv) freshUse(identityID, keyID string) service.NonHumanIdentityAssertionUse {
	e.n++
	return e.assertion(identityID, keyID, fmt.Sprintf("fresh-%d", e.n))
}

// freshRotation is a rotation signed by keyID whose assertion has a jti no
// other use of e has.
func (e *nonHumanEnv) freshRotation(identityID, keyID string) service.NonHumanIdentityKeyRotation {
	e.n++
	return e.rotation(identityID, keyID, fmt.Sprintf("fresh-%d", e.n))
}

// workingKeys is how many keys of the identity are not revoked.
func (e *nonHumanEnv) workingKeys(identityID string) int {
	e.t.Helper()
	keys, err := e.store.ListNonHumanIdentityKeys(e.ctx, identityID)
	if err != nil {
		e.t.Fatalf("ListNonHumanIdentityKeys: %v", err)
	}
	working := 0
	for _, k := range keys {
		if k.RevokedAtMs == 0 {
			working++
		}
	}
	return working
}

// raceAll runs n calls of fn at once, released together, and returns their
// results; an error from any fails the test.
func raceAll(t *testing.T, n int, fn func(i int) (service.NonHumanIdentityRefusal, error)) []service.NonHumanIdentityRefusal {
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

func countRefusals(results []service.NonHumanIdentityRefusal, want service.NonHumanIdentityRefusal) int {
	n := 0
	for _, r := range results {
		if r == want {
			n++
		}
	}
	return n
}
