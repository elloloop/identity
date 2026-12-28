package member

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

func TestAPausedGuestIsAskedForAndLetIn(t *testing.T) {
	t.Parallel()
	b := newIncompanyWorld(t)
	acme, beta := b.company("acme"), b.company("beta")
	b.domain(beta, "beta.example")
	alice := b.person("alice", "alice@example.com")
	b.place(acme, alice, identity.RoleOwner)
	bob := b.person("bob", "bob@beta.example", "bob@example.com")
	want := b.place(acme, bob, identity.RoleGuest, placesDuties(identity.DutyDomains), incompanyOn(b.id("bob@beta.example")))
	listed := func() store.Member {
		members, _, err := b.s.ListMembers(b.as(alice), MembersAsked{TenantID: acme})
		require.NoError(t, err)
		require.Len(t, members, 2)
		return members[1].Member
	}

	// The company whose address it is takes it back.
	taken, err := b.s.Address(b.ctx, beta, "bob@beta.example", takenAddress, "an admin")
	require.NoError(t, err)
	require.Equal(t, 1, taken.PlacesPaused)
	b.took()
	paused := listed()
	assert.Equal(t, identity.PlacePaused, paused.Status)
	assert.Equal(t, identity.PausedTakenBack, paused.PausedReason)
	assert.Empty(t, paused.AskedThrough, "nobody asked for anything yet")

	// The guest asks to come back by another address of theirs.
	sid := b.signIn(bob, "phone", incompanyCode(b.id("bob@example.com")))
	place, err := b.s.SetAddress(b.by(bob, sid), acme, b.id("bob@example.com"))
	require.NoError(t, err)
	assert.True(t, place.Paused)
	assert.Equal(t, placesTold{lines: []string{"acme bob asked guest paused identifier_id=bob@example.com"}}, b.took())
	asked := listed()
	assert.Equal(t, identity.PlacePaused, asked.Status)
	assert.Equal(t, "bob@example.com", asked.AskedThrough)

	// The company takes no such address from a guest, so saying yes is refused, and the guest goes on asking.
	b.ruled(acme, incompanyTakes(identity.AddressOnOurDomains))
	_, err = b.s.RestoreMember(b.as(alice), acme, bob)
	placesRefused(t, err, connect.CodeFailedPrecondition, refusal.PlaceAddressNotTaken)
	assert.Equal(t, asked, listed())
	assert.Equal(t, placesTold{}, b.took())

	// It does now.
	b.ruled(acme, incompanyTakes(identity.AddressAny))
	member, err := b.s.RestoreMember(b.as(alice), acme, bob)
	require.NoError(t, err)
	assert.Equal(t, member, listed())
	assert.Equal(t, "bob@example.com", member.Through, "which is where they are told")
	assert.Empty(t, member.AskedThrough)
	want.IdentifierID, want.UpdatedAtMs = b.id("bob@example.com"), placesNow
	b.is(want)
	assert.Equal(t, []string{"member.restored acme bob guest"}, b.took().events)
}

func TestAGuestsDayComesWhileTheServiceIsDown(t *testing.T) {
	t.Parallel()
	const day = placesNow + placesDay

	// guests adds so many guests to a company whose places end in the course of one day, and returns their accounts.
	guests := func(b *incompanyWorld, company string, many int) []string {
		userIDs := make([]string, many)
		for i := range userIDs {
			name := fmt.Sprintf("%s-guest-%d", company, i)
			userIDs[i] = b.person(name, name+"@example.com")
			b.place(b.id(company), userIDs[i], identity.RoleGuest, placesEnd(day+int64(i), placesNow))
		}
		return userIDs
	}

	t.Run("a week later every one is paused, and told once", func(t *testing.T) {
		t.Parallel()
		b := newIncompanyWorld(t)
		companies := map[string][]string{}
		var expected []string
		for company, many := range map[string]int{"acme": 120, "beta": 80, "gamma": 50} {
			b.place(b.company(company), b.person(company+"-owner", company+"-owner@example.com"), identity.RoleOwner, placesEnd(day, 0))
			companies[company] = guests(b, company, many)
			for _, userID := range companies[company] {
				expected = append(expected, "member.ended "+company+" "+b.short(userID)+" guest")
			}
		}
		b.clock.Add(8 * placesDay)

		// In the first run one company's guests cannot be let out, and they wait for the next.
		visits := b.s.d.Visits
		b.s.d.Visits = incompanyStuck{Visits: visits, tenantID: b.id("beta")}
		ended, err := b.s.SweepEnded(b.ctx)
		require.ErrorIs(t, err, errPlaces)
		assert.Equal(t, 170, ended)
		b.s.d.Visits = visits
		for _, waiting := range []int{80, 0} {
			ended, err = b.s.SweepEnded(b.ctx)
			require.NoError(t, err)
			assert.Equal(t, waiting, ended)
		}

		assert.ElementsMatch(t, expected, b.took().events)
		for company, userIDs := range companies {
			for i, userID := range userIDs {
				place := b.read(b.id(company), userID)
				require.Equal(t, identity.PlacePaused, place.Status)
				require.Equal(t, identity.PausedEnded, place.PausedReason)
				require.Equal(t, day+int64(i), place.EndsAtMs, "the company sees by it when the place was over")
			}
			owner := b.read(b.id(company), b.id(company+"-owner"))
			assert.Equal(t, identity.PlaceActive, owner.Status, "a company is never left without an owner")
			assert.Zero(t, owner.EndsAtMs)
		}
	})

	t.Run("two sweeps at once pause each once", func(t *testing.T) {
		t.Parallel()
		b := newIncompanyWorld(t, placesConns)
		for _, company := range []string{"acme", "beta", "gamma"} {
			b.company(company)
			guests(b, company, 10)
		}
		b.clock.Add(8 * placesDay)
		ended := make([]int, 2)
		sweep := func(i int) func() error {
			return func() (err error) {
				ended[i], err = b.s.SweepEnded(b.ctx)
				return err
			}
		}
		for _, err := range placesAtOnce(sweep(0), sweep(1)) {
			require.NoError(t, err)
		}
		assert.Equal(t, 30, ended[0]+ended[1])
		events := b.took().events
		assert.Len(t, events, 30)
		slices.Sort(events)
		assert.Len(t, slices.Compact(events), 30)
	})

	const later = placesNow + 100*placesDay
	due := func(t *testing.T) (b *incompanyWorld, alice, bob string) {
		t.Helper()
		b = newIncompanyWorld(t, placesConns)
		alice = b.person("alice", "alice@example.com")
		b.place(b.company("acme"), alice, identity.RoleOwner)
		bob = guests(b, "acme", 1)[0]
		b.clock.Add(8 * placesDay)
		return b, alice, bob
	}

	t.Run("a renewal a moment before the sweep", func(t *testing.T) {
		t.Parallel()
		b, _, bob := due(t)
		ended := -1
		require.NoError(t, b.inOrder(func(ctx context.Context) error {
			_, err := b.s.SetEnd(identity.WithCaller(ctx, identity.CallerOf(b.as(b.id("alice")))), b.id("acme"), bob, later)
			return err
		}, func(ctx context.Context) (err error) {
			ended, err = b.s.SweepEnded(ctx)
			return err
		}))
		assert.Zero(t, ended)
		place := b.read(b.id("acme"), bob)
		assert.Equal(t, identity.PlaceActive, place.Status)
		assert.EqualValues(t, later, place.EndsAtMs)
		assert.Empty(t, b.took().events)
	})

	t.Run("a renewal a moment after the sweep", func(t *testing.T) {
		t.Parallel()
		b, alice, bob := due(t)
		var renewed store.Member
		require.NoError(t, b.inOrder(func(ctx context.Context) error {
			ended, err := b.s.SweepEnded(ctx)
			assert.Equal(t, 1, ended)
			return err
		}, func(ctx context.Context) (err error) {
			renewed, err = b.s.SetEnd(identity.WithCaller(ctx, identity.CallerOf(b.as(b.id("alice")))), b.id("acme"), bob, later)
			return err
		}))
		assert.Equal(t, identity.PlacePaused, renewed.Status, "the admin sees that it is over, and opens it")
		assert.EqualValues(t, later, renewed.EndsAtMs)

		opened, err := b.s.RestoreMember(b.as(alice), b.id("acme"), bob)
		require.NoError(t, err)
		assert.Equal(t, identity.PlaceActive, opened.Status)
		assert.EqualValues(t, later, opened.EndsAtMs)
		assert.Equal(t, []string{"member.ended acme acme-guest-0 guest", "member.restored acme acme-guest-0 guest"}, b.took().events)
	})
}

func TestAChangedRuleMovesTheEndsItMade(t *testing.T) {
	t.Parallel()
	const came, renewed, byHand = placesNow - 40*placesDay, placesNow - placesDay, placesNow + 5*placesDay
	b := newIncompanyWorld(t)
	acme, alice := b.company("acme"), b.person("alice", "alice@example.com")
	b.place(acme, alice, identity.RoleOwner)
	names := []string{"early", "renewed", "by-hand", "never", "gone"}
	for i, change := range []func(*identity.TenantMembership){
		placesEnd(0, came), placesEnd(0, renewed), placesEnd(0, came), placesEnd(0, came), placesEnd(0, renewed),
	} {
		b.place(acme, b.person(names[i], names[i]+"@example.com"), identity.RoleGuest, change)
	}
	for name, endsAtMs := range map[string]int64{"by-hand": byHand, "never": 0} {
		_, err := b.s.SetEnd(b.as(alice), acme, b.id(name), endsAtMs)
		require.NoError(t, err)
	}
	b.state(b.id("gone@example.com"), identity.IdentifierTakenBack)
	paused, err := b.s.Pause(b.ctx, identity.Places{IdentifierID: b.id("gone@example.com")}, pausedTakenBack)
	require.NoError(t, err)
	require.Equal(t, 1, paused)
	b.took()

	ends := func() []int64 {
		all := make([]int64, len(names))
		for i, name := range names {
			all[i] = b.read(acme, b.id(name)).EndsAtMs
		}
		return all
	}
	// rule saves for how many days a guest of the company stays, and returns how many are over with it.
	rule := func(days int32) int {
		b.ruled(acme, func(rule *identity.TenantRule) { rule.GuestsEndAfterDays = days })
		over, err := b.s.GuestsEnd(b.ctx, acme, days)
		require.NoError(t, err)
		return over
	}
	closed := func(name string) string {
		ids, err := b.ids.Of(b.ctx, b.id(name))
		require.NoError(t, err)
		tenantRule, err := b.s.d.Rules.Of(b.ctx, acme)
		require.NoError(t, err)
		return door.Closed(identity.Visitor{
			UserID: b.id(name), Membership: *b.read(acme, b.id(name)), Rule: tenantRule, Project: identity.ProjectOf(b.ctx).Ways,
			Identifiers: ids, NowMs: b.clock.Load(),
		})
	}
	assert.Equal(t, []int64{0, 0, byHand, 0, 0}, ends())

	assert.Zero(t, rule(90))
	assert.Equal(t, []int64{came + 90*placesDay, renewed + 90*placesDay, byHand, 0, renewed + 90*placesDay}, ends())
	assert.Empty(t, closed("early"))

	assert.Equal(t, 1, rule(30))
	assert.Equal(t, []int64{placesNow, renewed + 30*placesDay, byHand, 0, renewed + 30*placesDay}, ends())
	assert.Equal(t, door.Ended, closed("early"), "before anything was swept")
	assert.Empty(t, closed("renewed"))
	assert.Equal(t, door.AddressGone, closed("gone"))
	assert.Equal(t, placesTold{}, b.took())
	ended, err := b.s.SweepEnded(b.ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, ended)

	assert.Zero(t, rule(0))
	assert.Equal(t, []int64{placesNow, 0, byHand, 0, 0}, ends())
	assert.Equal(t, door.Ended, closed("early"), "a longer rule lets nobody in again")
	opened, err := b.s.RestoreMember(b.as(alice), acme, b.id("early"))
	require.NoError(t, err)
	assert.Equal(t, identity.PlaceActive, opened.Status)
	assert.Zero(t, opened.EndsAtMs)
	assert.Empty(t, closed("early"))
}

func TestWhatACompanySeesOfItsMembers(t *testing.T) {
	t.Parallel()
	addresses := []string{"bob@acme.example", "bob@beta.example", "bob@example.com", "bob@mail.example"}
	// among returns which of the addresses something says.
	among := func(t *testing.T, said any) []string {
		t.Helper()
		text, err := json.Marshal(said)
		require.NoError(t, err)
		return slices.DeleteFunc(slices.Clone(addresses), func(address string) bool { return !strings.Contains(string(text), address) })
	}

	for name, isListed := range map[string]bool{"in a project that lists addresses": true, "in a project that lists none": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newIncompanyWorld(t)
			if !isListed {
				b.ctx = incompanyUnlisted(b.ctx)
			}
			alice, bob := b.person("alice", "alice@example.com"), b.person("bob")
			ids := make([]string, len(addresses))
			for i, address := range addresses {
				ids[i] = b.named(bob, identity.KindEmail, address, address, func(row *identity.Identifier) {
					row.ID = b.id("name-" + strconv.Itoa(i)) // An id that says no address, as those of the service say none.
				})
			}
			companies := []string{b.company("acme"), b.company("beta"), b.company("gamma")}
			b.domain(companies[0], "acme.example")
			for i, company := range companies {
				b.place(company, alice, identity.RoleOwner)
				b.place(company, bob, identity.RoleGuest, incompanyOn(ids[i]))
			}

			// Bob belongs to the third company by the last of the four from now on.
			sid := b.signIn(bob, "phone", incompanyCode(ids[3]))
			moved, err := b.s.SetAddress(b.by(bob, sid), companies[2], ids[3])
			require.NoError(t, err)
			shown := func(address string) []string {
				if !isListed {
					return []string{}
				}
				return []string{address}
			}
			assert.Equal(t, shown(addresses[3]), among(t, moved))

			for i, address := range []string{addresses[0], addresses[1], addresses[3]} {
				company, admin := companies[i], b.as(alice)
				for _, call := range []func() (store.Member, error){
					func() (store.Member, error) { return b.s.SuspendMember(admin, company, bob) },
					func() (store.Member, error) { return b.s.RestoreMember(admin, company, bob) },
					func() (store.Member, error) { return b.s.SetEnd(admin, company, bob, placesNow+placesDay) },
					func() (store.Member, error) { return b.s.Member(admin, company, bob) },
				} {
					member, err := call()
					require.NoError(t, err)
					assert.Equal(t, shown(address), among(t, member))
				}
				members, _, err := b.s.ListMembers(admin, MembersAsked{TenantID: company})
				require.NoError(t, err)
				assert.Equal(t, shown(address), among(t, members))
				place, err := b.s.Place(admin, company, bob)
				require.NoError(t, err)
				assert.Empty(t, among(t, place))
			}
			for _, company := range companies {
				taken, err := b.s.RemoveMember(b.as(alice), company, bob)
				require.NoError(t, err)
				assert.Empty(t, among(t, taken))
			}

			assert.Empty(t, among(t, b.took().lines), "an audit line names an address by its id")
			for _, line := range b.logs.All() {
				assert.Empty(t, among(t, fmt.Sprint(line.Message, line.ContextMap())))
			}
		})
	}
}
