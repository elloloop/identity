package conformance

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/elloloop/identity/internal/service"
)

// runNonHumanSuspensionAuthority pins what a store records of who suspended an
// identity, and the conditional reactivation that reads it (ADR-0025, the
// authority that suspended an identity). The authority is written in the same
// statement as the suspension, raised by a higher one, cleared when the
// identity is active again, and a reactivation by a lower one writes nothing.
func runNonHumanSuspensionAuthority(t *testing.T, driver Driver) {
	t.Helper()
	const (
		sweep    = service.NonHumanIdentityAuthoritySweep
		owner    = service.NonHumanIdentityAuthorityOwner
		tenant   = service.NonHumanIdentityAuthorityTenantAdmin
		admin    = service.NonHumanIdentityAuthorityProjectAdmin
		operator = service.NonHumanIdentityAuthorityOperator
	)
	ranked := []service.NonHumanIdentityAuthority{sweep, owner, tenant, admin, operator}

	suspend := func(e *nonHumanEnv, id string, by service.NonHumanIdentityAuthority) bool {
		e.t.Helper()
		changed, err := e.store.SuspendNonHumanIdentity(e.ctx, id, by)
		if err != nil {
			e.t.Fatalf("SuspendNonHumanIdentity(%q, %v): %v", id, by, err)
		}
		return changed
	}
	reactivate := func(e *nonHumanEnv, id string, by service.NonHumanIdentityAuthority) bool {
		e.t.Helper()
		changed, err := e.store.ReactivateNonHumanIdentity(e.ctx, id, by)
		if err != nil {
			e.t.Fatalf("ReactivateNonHumanIdentity(%q, %v): %v", id, by, err)
		}
		return changed
	}
	wantBy := func(e *nonHumanEnv, id string, want service.NonHumanIdentityAuthority) {
		e.t.Helper()
		if got := e.state(id).SuspendedBy; got != want {
			e.t.Fatalf("identity %q suspended by %v, want %v", id, got, want)
		}
	}

	t.Run("TheSuspensionRecordsItsAuthority", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		wantBy(e, id, service.NonHumanIdentityAuthorityNone)
		if !suspend(e, id, owner) {
			t.Fatal("SuspendNonHumanIdentity of an active identity reported no change")
		}
		e.wantStatus(id, service.StatusDeactivated)
		wantBy(e, id, owner)
		if suspend(e, id, owner) {
			t.Fatal("suspending an identity with the authority it was suspended with reported a change")
		}
		if suspend(e, id, sweep) {
			t.Fatal("a lower authority reported a change")
		}
		wantBy(e, id, owner)
	})

	t.Run("AHigherAuthorityRaisesWhatItIs", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		key := e.addKey(id, time.Hour)
		e.createSession(id, key.ID, "sid-raised", service.NonHumanIdentitySessionLimits{})
		suspend(e, id, owner)
		e.elapse(time.Minute)
		if !suspend(e, id, admin) {
			t.Fatal("a project admin suspending an identity its owner suspended reported no change")
		}
		wantBy(e, id, admin)
		e.wantStatus(id, service.StatusDeactivated)
		e.wantSessionRevoked("sid-raised", true)
		if reactivate(e, id, owner) {
			t.Fatal("the owner reactivated what a project admin suspended")
		}
		e.wantStatus(id, service.StatusDeactivated)
	})

	t.Run("TheKillSwitchRecordsAndRaises", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		holder := e.human()
		active, byOwner, byAdmin := e.nonHumanIdentity(holder), e.nonHumanIdentity(holder), e.nonHumanIdentity(holder)
		suspend(e, byOwner, owner)
		suspend(e, byAdmin, admin)

		got, err := e.store.SuspendNonHumanIdentities(e.ctx, holder, admin)
		if err != nil {
			t.Fatalf("SuspendNonHumanIdentities: %v", err)
		}
		wantIDs(t, "the admin's switch changed", got, ascending(active, byOwner))
		for _, id := range []string{active, byOwner, byAdmin} {
			wantBy(e, id, admin)
		}

		got, err = e.store.SuspendNonHumanIdentities(e.ctx, "", operator)
		if err != nil {
			t.Fatalf("SuspendNonHumanIdentities(project): %v", err)
		}
		wantIDs(t, "the operator's switch changed", got, ascending(active, byOwner, byAdmin))
		for _, id := range []string{active, byOwner, byAdmin} {
			wantBy(e, id, operator)
		}
		if got, err = e.store.SuspendNonHumanIdentities(e.ctx, "", operator); err != nil || len(got) != 0 {
			t.Fatalf("a second switch of the same authority = (%v, %v), want none", got, err)
		}
	})

	t.Run("AnyKillSwitchRaisesAnIdentityDeactivatedWithNoAuthority", func(t *testing.T) {
		for _, by := range ranked {
			e := newNonHumanEnv(t, driver)
			holder := e.human()
			plain, other := e.nonHumanIdentity(holder), e.nonHumanIdentity(holder)
			e.deactivate(plain) // a plain status write records no authority, as an account deactivated under v5 has none
			wantBy(e, plain, service.NonHumanIdentityAuthorityNone)

			got, err := e.store.SuspendNonHumanIdentities(e.ctx, "", by)
			if err != nil {
				t.Fatalf("SuspendNonHumanIdentities(%v): %v", by, err)
			}
			wantIDs(t, by.String()+" switch changed", got, ascending(plain, other))
			wantBy(e, plain, by)
			if by.Outranks(owner) && reactivate(e, plain, owner) {
				t.Fatalf("the owner lifted the %v switch from an identity deactivated with no authority", by)
			}
		}
	})

	t.Run("ReactivationNeedsAtLeastTheAuthority", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		for _, suspendedBy := range ranked {
			for _, by := range ranked {
				id := e.identity()
				suspend(e, id, suspendedBy)
				want := by >= suspendedBy
				if got := reactivate(e, id, by); got != want {
					t.Fatalf("suspended by %v, reactivated by %v = %v, want %v", suspendedBy, by, got, want)
				}
				if want {
					e.wantStatus(id, service.StatusActive)
					wantBy(e, id, service.NonHumanIdentityAuthorityNone)
				} else {
					e.wantStatus(id, service.StatusDeactivated)
					wantBy(e, id, suspendedBy)
				}
			}
		}
	})

	t.Run("ReactivationStartsTheDormancyClockAgain", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		suspend(e, id, owner)
		e.elapse(time.Hour)
		reactivate(e, id, owner)
		e.near("LastActiveAtMs", e.state(id).LastActiveAtMs, e.now())
	})

	t.Run("ReactivationRefusesWhatIsNotSuspended", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		if reactivate(e, id, operator) {
			t.Fatal("an active identity was reported reactivated")
		}
		if reactivate(e, e.human(), operator) {
			t.Fatal("a human account was reported reactivated")
		}
		if reactivate(e, "no-such-identity", operator) {
			t.Fatal("an unknown id was reported reactivated")
		}
		if suspend(e, "no-such-identity", operator) {
			t.Fatal("an unknown id was reported suspended")
		}
		humanID := e.human()
		if suspend(e, humanID, operator) {
			t.Fatal("a human account was reported suspended")
		}
		e.wantStatus(humanID, service.StatusActive)
	})

	t.Run("AnyOtherReactivationClearsTheAuthority", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		suspend(e, id, operator)
		e.reactivate(id) // a plain status write, as the admin service's ReactivateUser makes
		wantBy(e, id, service.NonHumanIdentityAuthorityNone)
		suspend(e, id, owner)
		wantBy(e, id, owner)
	})

	t.Run("TheSweepSuspendsAsTheSweep", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		e.elapse(48 * time.Hour)
		wantIDs(t, "dormant", e.sweep(service.NonHumanIdentitySweepPolicy{Dormant: 24 * time.Hour}, 100).Dormant, []string{id})
		wantBy(e, id, sweep)
		if !reactivate(e, id, owner) {
			t.Fatal("the owner could not lift the sweep's suspension")
		}
		suspend(e, id, owner)
		e.elapse(48 * time.Hour)
		wantIDs(t, "the sweep does not touch what is suspended", e.sweep(service.NonHumanIdentitySweepPolicy{Dormant: 24 * time.Hour}, 100).Dormant, nil)
		wantBy(e, id, owner)
	})

	t.Run("AnAuthorityThatCannotActIsRefused", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		for _, by := range []service.NonHumanIdentityAuthority{service.NonHumanIdentityAuthorityNone, operator + 1, -1} {
			_, err := e.store.SuspendNonHumanIdentity(e.ctx, id, by)
			wantErr(t, "SuspendNonHumanIdentity", err, service.ErrInvalidArgument)
			_, err = e.store.SuspendNonHumanIdentities(e.ctx, "", by)
			wantErr(t, "SuspendNonHumanIdentities", err, service.ErrInvalidArgument)
			_, err = e.store.ReactivateNonHumanIdentity(e.ctx, id, by)
			wantErr(t, "ReactivateNonHumanIdentity", err, service.ErrInvalidArgument)
		}
		e.wantStatus(id, service.StatusActive)
	})

	t.Run("AnIdentityOfAnotherProjectIsNotReactivated", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		other := e.other("authority-b")
		foreign := other.identity()
		suspend(other, foreign, owner)
		if reactivate(e, foreign, operator) {
			t.Fatal("another project's identity was reported reactivated")
		}
		other.wantStatus(foreign, service.StatusDeactivated)
	})

	t.Run("OneOfConcurrentReactivationsWins", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		suspend(e, id, owner)
		const racers = 8
		var wins atomic.Int32
		var wg sync.WaitGroup
		for range racers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				changed, err := e.store.ReactivateNonHumanIdentity(e.ctx, id, owner)
				if err != nil {
					t.Errorf("ReactivateNonHumanIdentity: %v", err)
					return
				}
				if changed {
					wins.Add(1)
				}
			}()
		}
		wg.Wait()
		if got := wins.Load(); got != 1 {
			t.Fatalf("%d of %d concurrent reactivations of one suspension reported a change, want 1", got, racers)
		}
		e.wantStatus(id, service.StatusActive)
	})

	t.Run("AReactivationNeverUndoesAHigherSuspension", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		for range 10 {
			id := e.identity()
			suspend(e, id, owner)
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				if _, err := e.store.ReactivateNonHumanIdentity(e.ctx, id, owner); err != nil {
					t.Errorf("ReactivateNonHumanIdentity: %v", err)
				}
			}()
			go func() {
				defer wg.Done()
				if _, err := e.store.SuspendNonHumanIdentity(e.ctx, id, admin); err != nil {
					t.Errorf("SuspendNonHumanIdentity: %v", err)
				}
			}()
			wg.Wait()
			// Whichever ran first, the project admin's suspension is the last
			// word: the owner's reactivation was either refused by it, or came
			// before it.
			e.wantStatus(id, service.StatusDeactivated)
			wantBy(e, id, admin)
		}
	})
}
