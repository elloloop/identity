package member

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// endsSoonWorld is an incompanyWorld that keeps, whole, what is written and told about places that end soon.
type endsSoonWorld struct {
	*incompanyWorld
	// stuck is the company nothing can be told about.
	stuck string

	kept   sync.Mutex
	events []identity.Event
	told   []identity.Told
}

func newEndsSoonWorld(t *testing.T, change ...func(*pgxpool.Config)) *endsSoonWorld {
	t.Helper()
	w := &endsSoonWorld{incompanyWorld: newIncompanyWorld(t, change...)}
	w.s.d.Events, w.s.d.Teller = endsSoonEvents{Events: w.s.d.Events, w: w}, endsSoonTeller{w: w}
	return w
}

// endsSoonProgram is the context of a call by a program of the project, which needs no place in the company.
func endsSoonProgram(ctx context.Context) context.Context {
	return identity.WithCaller(ctx, identity.Caller{Credential: "sync", ProjectID: identity.ProjectOf(ctx).ID})
}

type endsSoonEvents struct {
	identity.Events
	w *endsSoonWorld
}

func (e endsSoonEvents) Write(ctx context.Context, events ...identity.Event) error {
	if err := e.Events.Write(ctx, events...); err != nil {
		return err
	}
	store.After(ctx, func(context.Context) {
		e.w.kept.Lock()
		defer e.w.kept.Unlock()
		e.w.events = append(e.w.events, events...)
	})
	return nil
}

type endsSoonTeller struct {
	identity.Teller
	w *endsSoonWorld
}

func (e endsSoonTeller) Tell(ctx context.Context, kind string, about identity.Told) error {
	if !store.Inside(ctx) || kind != "place_ends_soon" {
		return fmt.Errorf("%s was told, or told outside the transaction of its change", kind)
	}
	if about.TenantID == e.w.stuck {
		return errPlaces
	}
	store.After(ctx, func(context.Context) {
		e.w.kept.Lock()
		defer e.w.kept.Unlock()
		e.w.told = append(e.w.told, about)
	})
	return nil
}

// sweeps runs the sweep and returns whom it told, each as their company, who they are and in how many days it ends.
func (w *endsSoonWorld) sweeps() []string {
	w.t.Helper()
	n, err := w.s.SweepEndingSoon(w.ctx)
	require.NoError(w.t, err)
	told := w.tookSoon()
	assert.Len(w.t, told, n, "it says how many it told")
	return told
}

func (w *endsSoonWorld) tookSoon() []string {
	w.t.Helper()
	w.kept.Lock()
	defer w.kept.Unlock()
	require.Len(w.t, w.events, len(w.told), "one event for each message")
	var out []string
	for i, event := range w.events {
		told := w.told[i]
		assert.NotEmpty(w.t, event.ID)
		assert.Equal(w.t, event.ID, told.EventID)
		assert.Equal(w.t, [3]string{event.ProjectID, event.TenantID, event.UserID}, [3]string{told.ProjectID, told.TenantID, told.UserID})
		assert.Equal(w.t, strconv.Itoa(event.Count), told.Fields["count"])
		out = append(out, w.short(fmt.Sprintf("%s %s %d", event.TenantID, event.UserID, event.Count)))
	}
	w.events, w.told = nil, nil
	return out
}

// guest gives somebody a place as a guest since long ago, which ends in so many days, set by hand.
func (w *endsSoonWorld) guest(tenantID, userID string, days int64) identity.TenantMembership {
	w.t.Helper()
	return w.place(tenantID, userID, identity.RoleGuest, placesEnd(placesNow+days*placesDay, 0), endsSoonSince(placesNow-60*placesDay))
}

func endsSoonSince(atMs int64) func(*identity.TenantMembership) {
	return func(place *identity.TenantMembership) { place.CreatedAtMs = atMs }
}

func endsSoonTold(place *identity.TenantMembership) { place.EndsToldAtMs = placesNow - placesDay }

func TestSweepEndingSoon(t *testing.T) {
	t.Parallel()

	t.Run("each guest once, in every company", func(t *testing.T) {
		t.Parallel()
		w := newEndsSoonWorld(t)
		acme, beta := w.company("acme"), w.company("beta")
		bob, cora, dana := w.person("bob", "bob@example.com"), w.person("cora", "cora@example.com"), w.person("dana", "dana@example.com")
		first, second := w.guest(acme, bob, 7), w.guest(beta, bob, 2)
		later, member := w.guest(acme, cora, 8), w.place(acme, dana, identity.RoleMember, placesEnd(placesNow+placesDay, 0))

		n, err := w.s.SweepEndingSoon(w.ctx)
		require.NoError(t, err)
		assert.Equal(t, 2, n)
		if assert.Len(t, w.events, 2) {
			event := w.events[1]
			assert.NotEmpty(t, event.ID)
			assert.Equal(t, identity.Event{
				ID: event.ID, Type: "member.ends_soon", ProjectID: w.project, TenantID: acme, UserID: bob, Role: identity.RoleGuest,
				Address: "bob@example.com", Count: 7,
			}, event)
			assert.Equal(t, identity.Told{
				ProjectID: w.project, EventID: event.ID, UserID: bob, TenantID: acme,
				Fields: map[string]string{"count": "7", "until": strconv.FormatInt(first.EndsAtMs, 10)},
			}, w.told[1])
		}
		assert.Equal(t, []string{"beta bob 2", "acme bob 7"}, w.tookSoon(), "whose place ends first is told first")
		first.EndsToldAtMs, second.EndsToldAtMs = placesNow, placesNow
		for _, place := range []identity.TenantMembership{first, second, later, member} {
			w.is(place)
		}
		assert.Empty(t, w.took().lines, "nobody changed anything")

		assert.Empty(t, w.sweeps())
		w.clock.Add(placesDay)
		assert.Equal(t, []string{"acme cora 7"}, w.sweeps())
		w.clock.Add(placesDay)
		assert.Empty(t, w.sweeps())
	})

	t.Run("a day that has begun counts", func(t *testing.T) {
		t.Parallel()
		w := newEndsSoonWorld(t)
		acme := w.company("acme")
		for name, atMs := range map[string]int64{"bob": 1, "cora": placesDay, "dana": placesDay + 1} {
			w.place(acme, w.person(name, name+"@example.com"), identity.RoleGuest, placesEnd(placesNow+atMs, 0), endsSoonSince(1))
		}
		assert.Equal(t, []string{"acme bob 1", "acme cora 1", "acme dana 2"}, w.sweeps())
	})

	t.Run("whoever cannot come in hears it once they can", func(t *testing.T) {
		t.Parallel()
		w := newEndsSoonWorld(t)
		acme, beta := w.company("acme"), w.company("beta")
		bob, cora := w.person("bob", "bob@example.com"), w.person("cora", "cora@example.com")
		w.guest(acme, bob, 5)
		w.place(beta, cora, identity.RoleGuest, placesEnd(placesNow+5*placesDay, 0), endsSoonSince(1), placesOff(identity.SuspendedByPerson))
		w.turn(acme, "suspended")
		assert.Empty(t, w.sweeps())

		_, err := w.tenants.Move(w.ctx, acme, "suspended", "claimed", placesNow)
		require.NoError(t, err)
		assert.Equal(t, []string{"acme bob 5"}, w.sweeps())
	})

	t.Run("an address that is somebody else's by now is not named", func(t *testing.T) {
		t.Parallel()
		w := newEndsSoonWorld(t)
		acme := w.company("acme")
		bob := w.person("bob", "bob@example.com")
		w.person("cora", "cora@example.com")
		w.place(acme, bob, identity.RoleGuest, placesEnd(placesNow+placesDay, 0), endsSoonSince(1),
			func(place *identity.TenantMembership) { place.IdentifierID = w.id("cora@example.com") })
		n, err := w.s.SweepEndingSoon(w.ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		if assert.Len(t, w.events, 1) {
			assert.Empty(t, w.events[0].Address)
		}
	})

	t.Run("a company that fails holds up no other", func(t *testing.T) {
		t.Parallel()
		w := newEndsSoonWorld(t)
		acme, beta := w.company("acme"), w.company("beta")
		bob := w.person("bob", "bob@example.com")
		stays := w.guest(acme, bob, 1)
		w.guest(beta, bob, 2)
		w.stuck = acme

		n, err := w.s.SweepEndingSoon(w.ctx)
		require.ErrorIs(t, err, errPlaces)
		assert.Equal(t, 1, n)
		assert.Equal(t, []string{"beta bob 2"}, w.tookSoon())
		w.is(stays)
		lines := w.logs.FilterMessage("place_ends_not_told").All()
		if assert.Len(t, lines, 1) {
			assert.Equal(t, acme, lines[0].ContextMap()["tenant_id"])
			assert.Equal(t, w.project, lines[0].ContextMap()["project_id"])
			assert.NotContains(t, fmt.Sprint(lines[0].ContextMap()), "bob")
		}

		w.stuck = ""
		assert.Equal(t, []string{"acme bob 1"}, w.sweeps(), "it is told once that works")
	})

	t.Run("nothing is told of an event that is not written", func(t *testing.T) {
		t.Parallel()
		w := newEndsSoonWorld(t)
		stays := w.guest(w.company("acme"), w.person("bob", "bob@example.com"), 1)
		w.fails["write"] = errPlaces
		n, err := w.s.SweepEndingSoon(w.ctx)
		require.ErrorIs(t, err, errPlaces)
		assert.Zero(t, n)
		assert.Empty(t, w.tookSoon())
		w.is(stays)
	})

	t.Run("no more than a hundred of one company at once", func(t *testing.T) {
		t.Parallel()
		w := newEndsSoonWorld(t)
		acme := w.company("acme")
		for n := range toldAtOnce + 1 {
			w.guest(acme, w.person(fmt.Sprintf("guest-%03d", n), fmt.Sprintf("guest-%03d@example.com", n)), 3)
		}
		assert.Len(t, w.sweeps(), toldAtOnce)
		assert.Equal(t, []string{"acme guest-100 3"}, w.sweeps())
		assert.Empty(t, w.sweeps())
	})

	t.Run("another project's", func(t *testing.T) {
		t.Parallel()
		w := newEndsSoonWorld(t)
		w.guest(w.company("acme"), w.person("bob", "bob@example.com"), 1)
		n, err := w.s.SweepEndingSoon(identity.WithProject(w.ctx, identity.Project{ID: "another"}))
		require.NoError(t, err)
		assert.Zero(t, n)
		assert.Empty(t, w.tookSoon())
	})
}

// Of two servers that sweep at once, one tells and the other finds nobody.
func TestSweepEndingSoonTwice(t *testing.T) {
	t.Parallel()
	w := newEndsSoonWorld(t, placesConns)
	acme := w.company("acme")
	want := map[string]bool{}
	for n := range 5 {
		name := fmt.Sprintf("guest-%d", n)
		w.guest(acme, w.person(name, name+"@example.com"), 3)
		want["acme "+name+" 3"] = true
	}
	require.NoError(t, w.inOrder(
		func(ctx context.Context) error {
			n, err := w.s.tellEnding(ctx, acme)
			assert.Equal(t, 5, n)
			return err
		},
		func(ctx context.Context) error {
			n, err := w.s.tellEnding(ctx, acme)
			assert.Zero(t, n, "the first told them")
			return err
		},
	))
	got := map[string]bool{}
	told := w.tookSoon()
	for _, one := range told {
		got[one] = true
	}
	assert.Len(t, told, 5)
	assert.Equal(t, want, got)
}

// An admin who moves the end while somebody is about to be told of it, and the sweep: whichever is first, the guest
// hears of the end they have.
func TestSweepEndingSoonWhileTheEndMoves(t *testing.T) {
	t.Parallel()
	moves := func(w *endsSoonWorld, tenantID, userID string, days int64) func(ctx context.Context) error {
		return func(ctx context.Context) error {
			_, err := w.s.SetEnd(endsSoonProgram(ctx), tenantID, userID, placesNow+days*placesDay)
			return err
		}
	}
	sweeps := func(w *endsSoonWorld, tenantID string) func(ctx context.Context) error {
		return func(ctx context.Context) error {
			_, err := w.s.tellEnding(ctx, tenantID)
			return err
		}
	}
	t.Run("the admin first", func(t *testing.T) {
		t.Parallel()
		w := newEndsSoonWorld(t, placesConns)
		acme, bob := w.company("acme"), w.person("bob", "bob@example.com")
		w.guest(acme, bob, 3)
		require.NoError(t, w.inOrder(moves(w, acme, bob, 30), sweeps(w, acme)))
		assert.Empty(t, w.tookSoon())
	})
	t.Run("the sweep first", func(t *testing.T) {
		t.Parallel()
		w := newEndsSoonWorld(t, placesConns)
		acme, bob := w.company("acme"), w.person("bob", "bob@example.com")
		w.guest(acme, bob, 3)
		require.NoError(t, w.inOrder(sweeps(w, acme), moves(w, acme, bob, 5)))
		assert.Equal(t, []string{"acme bob 3"}, w.tookSoon())
		assert.Equal(t, []string{"acme bob 5"}, w.sweeps())
	})
}

func TestAnEndThatMovesIsToldAgain(t *testing.T) {
	t.Parallel()
	const near = placesNow + 3*placesDay
	since := placesNow - 60*placesDay
	cases := map[string]struct {
		before []func(*identity.TenantMembership)
		moves  func(w *endsSoonWorld, tenantID, userID string) error
		// told says whether the mark is still there.
		told bool
	}{
		"by hand": {
			before: []func(*identity.TenantMembership){placesEnd(near, 0)},
			moves: func(w *endsSoonWorld, tenantID, userID string) error {
				_, err := w.s.SetEnd(endsSoonProgram(w.ctx), tenantID, userID, near+placesDay)
				return err
			},
		},
		"by hand to the day the rule gave": {
			before: []func(*identity.TenantMembership){placesEnd(near, since)},
			moves: func(w *endsSoonWorld, tenantID, userID string) error {
				_, err := w.s.SetEnd(endsSoonProgram(w.ctx), tenantID, userID, near)
				return err
			},
			told: true,
		},
		"by the rule": {
			before: []func(*identity.TenantMembership){placesEnd(near, since)},
			moves: func(w *endsSoonWorld, tenantID, _ string) error {
				_, err := w.s.GuestsEnd(w.ctx, tenantID, 64)
				return err
			},
		},
		"by the rule to the same day": {
			before: []func(*identity.TenantMembership){placesEnd(near, since)},
			moves: func(w *endsSoonWorld, tenantID, _ string) error {
				_, err := w.s.GuestsEnd(w.ctx, tenantID, 63)
				return err
			},
			told: true,
		},
		"as they become a member": {
			before: []func(*identity.TenantMembership){placesEnd(near, since)},
			moves: func(w *endsSoonWorld, tenantID, userID string) error {
				_, err := w.s.SetRole(w.ctx, tenantID, userID, identity.RoleMember, nil)
				return err
			},
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newEndsSoonWorld(t)
			acme, bob := w.company("acme"), w.person("bob", "bob@example.com")
			place := w.place(acme, bob, identity.RoleGuest, append(c.before, endsSoonSince(since), endsSoonTold)...)
			require.NoError(t, c.moves(w, acme, bob))
			want := int64(0)
			if c.told {
				want = place.EndsToldAtMs
			}
			assert.Equal(t, want, w.read(acme, bob).EndsToldAtMs)
		})
	}

	t.Run("and the guest hears of it", func(t *testing.T) {
		t.Parallel()
		w := newEndsSoonWorld(t)
		acme, bob := w.company("acme"), w.person("bob", "bob@example.com")
		w.guest(acme, bob, 3)
		assert.Equal(t, []string{"acme bob 3"}, w.sweeps())
		for _, days := range []int64{5, 30, 1} {
			_, err := w.s.SetEnd(endsSoonProgram(w.ctx), acme, bob, placesNow+days*placesDay)
			require.NoError(t, err)
			if days > 7 {
				assert.Empty(t, w.sweeps())
				continue
			}
			assert.Equal(t, []string{fmt.Sprintf("acme bob %d", days)}, w.sweeps())
			assert.Empty(t, w.sweeps())
		}
	})
}

func TestEndingAt(t *testing.T) {
	t.Parallel()
	was := identity.TenantMembership{ID: "a", EndsAtMs: 10, EndCountsFromMs: 5, EndsToldAtMs: 7}
	assert.Equal(t, identity.TenantMembership{ID: "a", EndsAtMs: 11, EndCountsFromMs: 5}, endingAt(was, 11, 5))
	assert.Equal(t, identity.TenantMembership{ID: "a"}, endingAt(was, 0, 0))
	assert.Equal(t, identity.TenantMembership{ID: "a", EndsAtMs: 10, EndsToldAtMs: 7}, endingAt(was, 10, 0))
}

// A place that begins again keeps the date it first began.
func TestAPlaceThatBeginsAgainForAShortTime(t *testing.T) {
	t.Parallel()
	const long = placesNow - 100*placesDay
	old := identity.TenantMembership{
		ID: "a", Role: identity.RoleGuest, Status: identity.PlacePaused, PausedReason: identity.PausedEnded, CreatedAtMs: long,
		EndsAtMs: placesNow - placesDay, EndsToldAtMs: placesNow - 8*placesDay,
	}
	for name, c := range map[string]struct {
		byHandMs, byRuleMs int64
		told               int64
	}{
		"by hand, for less than two weeks": {byHandMs: placesNow + 14*placesDay - 1, told: placesNow},
		"by hand, for two weeks":           {byHandMs: placesNow + 14*placesDay},
		"by the rule, for a week":          {byRuleMs: placesNow + 7*placesDay},
		"for ever":                         {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := identity.NewPlace{Role: identity.RoleGuest, Source: identity.ByInvitation, EndsAtMs: c.byHandMs}
			next, change, err := joined(&old, p, max(c.byHandMs, c.byRuleMs), placesNow)
			require.NoError(t, err)
			assert.Equal(t, changeRestored, change)
			assert.Equal(t, long, next.CreatedAtMs)
			assert.Equal(t, c.told, next.EndsToldAtMs)
		})
	}

	t.Run("nobody is told of it", func(t *testing.T) {
		t.Parallel()
		w := newEndsSoonWorld(t)
		acme, bob := w.company("acme"), w.person("bob", "bob@example.com")
		place := w.guest(acme, bob, 5)
		place = withEnd(place, identity.NewPlace{EndsAtMs: place.EndsAtMs + 1}, place.EndsAtMs+1, placesNow)
		changed, err := w.s.d.Memberships.Update(w.ctx, place, place.Status)
		require.NoError(t, err)
		require.True(t, changed)
		assert.Empty(t, w.sweeps())
	})
}

func TestDaysUntil(t *testing.T) {
	t.Parallel()
	for ms, days := range map[int64]int{1: 1, dayMs - 1: 1, dayMs: 1, dayMs + 1: 2, 7 * dayMs: 7} {
		assert.Equal(t, days, daysUntil(placesNow+ms, placesNow), ms)
	}
}

func TestCompanyByCompany(t *testing.T) {
	t.Parallel()
	w := newIncompanyWorld(t)
	second := errors.New("the second")
	done, err := w.s.companyByCompany(w.ctx, []string{"a", "b", "c", "d"}, "not_done", func(_ context.Context, tenantID string) (int, error) {
		switch tenantID {
		case "b":
			return 5, errPlaces
		case "c":
			return 0, second
		}
		return 2, nil
	})
	require.ErrorIs(t, err, errPlaces)
	require.NotErrorIs(t, err, second)
	assert.ErrorContains(t, err, "company b")
	assert.Equal(t, 4, done, "what a company that failed says does not count")
	assert.Len(t, w.logs.FilterMessage("not_done").All(), 2)
}
