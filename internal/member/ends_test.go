package member

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestSetEnd(t *testing.T) {
	t.Parallel()
	const later, over = placesNow + 9*placesDay, placesNow - placesDay
	cases := map[string]struct {
		role   string
		before []func(*identity.TenantMembership)
		ends   int64
		// paused says that the place is over with it.
		paused bool
		// same says that nothing changes.
		same bool
	}{
		"a guest who had none":       {role: identity.RoleGuest, ends: later},
		"a member":                   {role: identity.RoleMember, ends: later},
		"an owner who is not alone":  {role: identity.RoleOwner, ends: later},
		"longer than the rule gives": {role: identity.RoleGuest, before: []func(*identity.TenantMembership){placesEnd(placesNow+placesDay, over)}, ends: later},
		"never":                      {role: identity.RoleGuest, before: []func(*identity.TenantMembership){placesEnd(placesNow+placesDay, over)}, ends: 0},
		"the day the rule gives, by hand now": {
			role: identity.RoleGuest, before: []func(*identity.TenantMembership){placesEnd(later, over)}, ends: later,
		},
		"never, where the rule gives none": {role: identity.RoleGuest, before: []func(*identity.TenantMembership){placesEnd(0, over)}, ends: 0},
		"the same by hand again":           {role: identity.RoleGuest, before: []func(*identity.TenantMembership){placesEnd(later, 0)}, ends: later, same: true},
		"never again":                      {role: identity.RoleMember, ends: 0, same: true},
		"a day that is past":               {role: identity.RoleGuest, ends: over, paused: true},
		"this moment":                      {role: identity.RoleMember, ends: placesNow, paused: true},
		"later, for one whose end came": {
			role: identity.RoleGuest, before: []func(*identity.TenantMembership){placesIn(identity.PlacePaused, identity.PausedEnded), placesEnd(over, over-1)}, ends: later,
		},
		"a past day, for one who is suspended": {
			role: identity.RoleGuest, before: []func(*identity.TenantMembership){placesIn(identity.PlaceSuspended, "")}, ends: over,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newIncompanyWorld(t)
			acme := w.company("acme")
			alice, bob := w.person("alice", "alice@example.com"), w.person("bob", "bob@example.com")
			w.place(acme, alice, identity.RoleOwner)
			want := w.place(acme, bob, c.role, c.before...)

			m, err := w.s.SetEnd(w.as(alice), acme, bob, c.ends)
			require.NoError(t, err)
			told := w.took()
			if c.same {
				assert.Equal(t, want, m.TenantMembership)
				assert.Equal(t, placesTold{}, told)
				return
			}
			want.EndsAtMs, want.EndCountsFromMs, want.UpdatedAtMs = c.ends, 0, placesNow
			if c.paused {
				want.Status, want.PausedReason = identity.PlacePaused, identity.PausedEnded
			}
			assert.Equal(t, want, m.TenantMembership)
			w.is(want)
			if c.paused {
				assert.Equal(t, []string{"member.ended acme bob " + c.role}, told.events)
				assert.Equal(t, []string{"acme bob paused " + c.role + " paused reason=ended"}, told.lines)
				assert.Equal(t, []string{"apps acme bob paused", "visits acme/bob", "stopped acme bob"}, told.asked)
				return
			}
			assert.Empty(t, told.events)
			assert.Empty(t, told.asked)
			assert.Equal(t, []string{fmt.Sprintf("acme bob end_set %s %s ends_at_ms=%d", c.role, want.Status, c.ends)}, told.lines)
		})
	}

	refused := map[string]struct {
		who    string
		ends   int64
		code   connect.Code
		reason refusal.Reason
	}{
		"before all time":                 {"bob", -1, connect.CodeInvalidArgument, refusal.PlaceEndInvalid},
		"somebody who is out":             {"cora", later, connect.CodeNotFound, refusal.MemberUnknown},
		"nobody":                          {"nobody", later, connect.CodeNotFound, refusal.MemberUnknown},
		"a day for the last who owns it":  {"alice", later, connect.CodeFailedPrecondition, refusal.MemberLastOwner},
		"a past day for the last of them": {"alice", over, connect.CodeFailedPrecondition, refusal.MemberLastOwner},
	}
	for name, c := range refused {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newIncompanyWorld(t)
			acme := w.company("acme")
			alice, bob, cora := w.person("alice", "alice@example.com"), w.person("bob", "bob@example.com"), w.person("cora", "cora@example.com")
			owner, guest := w.place(acme, alice, identity.RoleOwner), w.place(acme, bob, identity.RoleGuest)
			out := w.place(acme, cora, identity.RoleGuest, placesIn(identity.PlaceInactive, ""))

			m, err := w.s.SetEnd(w.as(alice), acme, w.id(c.who), c.ends)
			placesRefused(t, err, c.code, c.reason)
			assert.Empty(t, m)
			w.is(owner)
			w.is(guest)
			w.is(out)
			assert.Equal(t, placesTold{}, w.took())
		})
	}
}

func TestGuestsEnd(t *testing.T) {
	t.Parallel()
	w := newIncompanyWorld(t)
	acme, beta := w.company("acme"), w.company("beta")
	long, short := placesNow-40*placesDay, placesNow-placesDay
	cora, bob, dana := w.person("cora", "cora@example.com"), w.person("bob", "bob@example.com"), w.person("dana", "dana@example.com")
	old, fresh := w.place(acme, cora, identity.RoleGuest, placesEnd(0, long)), w.place(acme, bob, identity.RoleGuest, placesEnd(0, short))
	member := w.place(acme, dana, identity.RoleMember)
	other := w.place(beta, cora, identity.RoleGuest, placesEnd(0, long))

	over, err := w.s.GuestsEnd(w.ctx, acme, 30)
	require.NoError(t, err)
	assert.Equal(t, 1, over, "one who came forty days ago")
	old.EndsAtMs, old.UpdatedAtMs = placesNow, placesNow
	fresh.EndsAtMs, fresh.UpdatedAtMs = short+30*placesDay, placesNow
	w.is(old)
	w.is(fresh)
	w.is(member)
	w.is(other)
	assert.Equal(t, placesTold{}, w.took(), "nobody is paused and nobody is told here")

	over, err = w.s.GuestsEnd(w.ctx, acme, 0)
	require.NoError(t, err)
	assert.Zero(t, over)
	old.EndsAtMs, fresh.EndsAtMs = 0, 0
	w.is(old)
	w.is(fresh)

	_, err = w.s.GuestsEnd(w.ctx, acme, -1)
	placesFault(t, err)
	w.is(fresh)
}

// incompanyStuck ends the visits of every company but one, whose visits cannot be ended.
type incompanyStuck struct {
	Visits
	tenantID string
}

func (v incompanyStuck) EndPlace(ctx context.Context, membershipID string) (int, error) {
	if strings.HasPrefix(membershipID, v.tenantID+"/") {
		return 0, errPlaces
	}
	return v.Visits.EndPlace(ctx, membershipID)
}

func TestSweepEnded(t *testing.T) {
	t.Parallel()
	const over = placesNow - placesDay

	t.Run("in every company that has any", func(t *testing.T) {
		t.Parallel()
		w := newIncompanyWorld(t)
		acme, beta := w.company("acme"), w.company("beta")
		bob, cora := w.person("bob", "bob@example.com"), w.person("cora", "cora@example.com")
		first, second := w.place(acme, bob, identity.RoleGuest, placesEnd(over, 0)), w.place(beta, bob, identity.RoleMember, placesEnd(placesNow, 0))
		later := w.place(acme, cora, identity.RoleGuest, placesEnd(placesNow+1, 0))
		never := w.place(beta, cora, identity.RoleGuest)

		ended, err := w.s.SweepEnded(w.ctx)
		require.NoError(t, err)
		assert.Equal(t, 2, ended)
		first.Status, first.PausedReason, first.UpdatedAtMs = identity.PlacePaused, identity.PausedEnded, placesNow
		second.Status, second.PausedReason, second.UpdatedAtMs = identity.PlacePaused, identity.PausedEnded, placesNow
		w.is(first)
		w.is(second)
		w.is(later)
		w.is(never)
		assert.Equal(t, []string{"member.ended acme bob guest", "member.ended beta bob member"}, w.took().events)

		ended, err = w.s.SweepEnded(w.ctx)
		require.NoError(t, err)
		assert.Zero(t, ended)
		assert.Equal(t, placesTold{}, w.took())
	})

	t.Run("a company that fails holds up no other", func(t *testing.T) {
		t.Parallel()
		w := newIncompanyWorld(t)
		acme, beta := w.company("acme"), w.company("beta")
		bob := w.person("bob", "bob@example.com")
		stays := w.place(acme, bob, identity.RoleGuest, placesEnd(over, 0))
		w.place(beta, bob, identity.RoleGuest, placesEnd(placesNow, 0))
		w.s.d.Visits = incompanyStuck{Visits: w.s.d.Visits, tenantID: acme}

		ended, err := w.s.SweepEnded(w.ctx)
		require.ErrorIs(t, err, errPlaces)
		assert.Equal(t, 1, ended)
		w.is(stays)
		assert.Equal(t, identity.PlacePaused, w.read(beta, bob).Status)
		lines := w.logs.FilterMessage("places_not_ended").All()
		if assert.Len(t, lines, 1) {
			assert.Equal(t, acme, lines[0].ContextMap()["tenant_id"])
		}
	})

	t.Run("the last who owns a company stays, and is not counted", func(t *testing.T) {
		t.Parallel()
		w := newIncompanyWorld(t)
		acme, alice := w.company("acme"), w.person("alice", "alice@example.com")
		want := w.place(acme, alice, identity.RoleOwner, placesEnd(over, 0))

		ended, err := w.s.SweepEnded(w.ctx)
		require.NoError(t, err)
		assert.Zero(t, ended)
		want.EndsAtMs, want.UpdatedAtMs = 0, placesNow
		w.is(want)
	})
}

func TestEndOne(t *testing.T) {
	t.Parallel()
	const over = placesNow - placesDay
	end := func(w *incompanyWorld, place identity.TenantMembership) error {
		return w.db.InTx(w.ctx, func(ctx context.Context) error {
			if _, err := w.tenants.Lock(ctx, place.TenantID); err != nil {
				return err
			}
			return w.s.endOne(ctx, place, place)
		})
	}

	t.Run("a guest", func(t *testing.T) {
		t.Parallel()
		w := newIncompanyWorld(t)
		acme, beta := w.company("acme"), w.company("beta")
		bob := w.person("bob", "bob@example.com")
		want, other := w.place(acme, bob, identity.RoleGuest, placesEnd(over, over-1)), w.place(beta, bob, identity.RoleGuest)
		sid := w.signIn(bob, "phone", incompanyCode(w.id("bob@example.com")))

		require.NoError(t, end(w, want))
		want.Status, want.PausedReason, want.UpdatedAtMs = identity.PlacePaused, identity.PausedEnded, placesNow
		w.is(want)
		w.is(other)
		assert.Empty(t, w.ended(sid))
		assert.Equal(t, []string{"bob@example.com"}, w.has(bob))
		told := w.took()
		assert.Equal(t, []string{"apps acme bob paused", "visits acme/bob", "stopped acme bob"}, told.asked)
		assert.Equal(t, []string{"member.ended acme bob guest"}, told.events)
	})

	t.Run("one of two who own it", func(t *testing.T) {
		t.Parallel()
		w := newIncompanyWorld(t)
		acme := w.company("acme")
		alice, bob := w.person("alice", "alice@example.com"), w.person("bob", "bob@example.com")
		w.place(acme, alice, identity.RoleOwner)
		place := w.place(acme, bob, identity.RoleOwner, placesEnd(over, 0))

		require.NoError(t, end(w, place))
		assert.Equal(t, identity.PlacePaused, w.read(acme, bob).Status)
		assert.Contains(t, w.took().asked, "leaves acme bob")
	})

	t.Run("the last who owns it", func(t *testing.T) {
		t.Parallel()
		w := newIncompanyWorld(t)
		acme := w.company("acme")
		alice, bob := w.person("alice", "alice@example.com"), w.person("bob", "bob@example.com")
		w.place(acme, bob, identity.RoleOwner, placesIn(identity.PlaceSuspended, ""))
		want := w.place(acme, alice, identity.RoleOwner, placesEnd(over, 0))

		require.NoError(t, end(w, want))
		want.EndsAtMs, want.UpdatedAtMs = 0, placesNow
		w.is(want)
		told := w.took()
		assert.Empty(t, told.events)
		assert.Empty(t, told.asked)
		assert.Equal(t, []string{"acme alice end_set owner active ends_at_ms=0"}, told.lines)
	})

	t.Run("its news cannot be written", func(t *testing.T) {
		t.Parallel()
		w := newIncompanyWorld(t)
		acme, bob := w.company("acme"), w.person("bob", "bob@example.com")
		place := w.place(acme, bob, identity.RoleGuest, placesEnd(over, 0))
		w.fails["write"] = errPlaces
		require.ErrorIs(t, end(w, place), errPlaces)
		w.is(place)
	})
}
