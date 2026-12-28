package member

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

func TestAPlaceThroughItsWholeLife(t *testing.T) {
	t.Parallel()

	const (
		hour          = int64(60 * 60 * 1000)
		first, second = "alice@acme.example", "alice@example.com"
	)
	b := newPlacesBench(t)
	acme, alice, bob := b.company("acme"), b.person("alice", first, second), b.person("bob")
	b.domain(acme, "acme.example")
	b.ruled(acme, func(r *identity.TenantRule) { r.GuestsEndAfterDays = 30 })
	b.place(acme, bob, identity.RoleOwner)

	joins := func(source, role string) error {
		_, err := b.s.Join(b.as(alice), identity.NewPlace{
			TenantID: acme, UserID: alice, IdentifierID: b.id(first), Source: source, Role: role,
		})
		return err
	}
	pauses := func(reason string) func() error {
		return func() error {
			_, err := b.s.Pause(b.ctx, identity.Places{IdentifierID: b.id(second)}, reason)
			return err
		}
	}
	restores := func(reason string) func() error {
		return func() error {
			_, err := b.s.Restore(b.ctx, identity.Places{IdentifierID: b.id(second)}, reason)
			return err
		}
	}

	// step makes a change twice: once it changes the place and tells it, and the second time nothing.
	want := &identity.TenantMembership{}
	step := func(what string, do func() error, change func(m *identity.TenantMembership), told placesTold) {
		now := b.clock.Add(hour)
		require.NoError(t, do(), what)
		change(want)
		want.UpdatedAtMs = now
		b.is(*want)
		assert.Equal(t, told, b.took(), what)

		b.clock.Add(hour)
		require.NoError(t, do(), "%s, again", what)
		b.is(*want)
		assert.Empty(t, b.took(), "%s, again", what)
	}

	step("a guest joins", func() error { return joins(identity.ByInvitation, identity.RoleGuest) },
		func(m *identity.TenantMembership) {
			given, now := b.read(acme, alice), b.clock.Load()
			require.NotNil(t, given)
			*m = identity.TenantMembership{
				ID: given.ID, ProjectID: b.project, TenantID: acme, UserID: alice, IdentifierID: b.id(first), Source: identity.ByInvitation,
				Role: identity.RoleGuest, Status: identity.PlaceActive, RoleGrantedBy: alice, Duties: []string{},
				EndsAtMs: now + 30*placesDay, EndCountsFromMs: now, CreatedAtMs: now,
			}
		},
		placesTold{events: []string{"member.joined acme alice guest"}, lines: []string{"acme alice joined guest active"}})
	step("becomes a member",
		func() error {
			_, err := b.s.SetRole(b.as(bob), acme, alice, identity.RoleMember, nil)
			return err
		},
		func(m *identity.TenantMembership) {
			m.Role, m.RoleGrantedBy, m.EndsAtMs, m.EndCountsFromMs = identity.RoleMember, bob, 0, 0
		},
		placesTold{
			asked: []string{"recheck alice access_changed"},
			lines: []string{"acme alice role_changed member active duties= from=guest to=member"},
		})
	step("moves to another address", func() error { return b.s.Move(b.as(alice), acme, alice, b.id(second)) },
		func(m *identity.TenantMembership) { m.IdentifierID = b.id(second) },
		placesTold{lines: []string{"acme alice moved member active from=" + first + " to=" + second}})
	step("is paused", pauses(identity.PausedTakenBack), placesIn(identity.PlacePaused, identity.PausedTakenBack),
		placesTold{
			asked:  []string{"apps acme alice paused", "visits " + want.ID, "stopped acme alice"},
			events: []string{"member.paused acme alice member"},
			lines:  []string{"acme alice paused member paused reason=address_taken_back"},
		})
	step("comes back", restores(identity.PausedTakenBack), placesIn(identity.PlaceActive, ""),
		placesTold{
			events: []string{"member.restored acme alice member"}, lines: []string{"acme alice restored member active"},
		})
	step("is paused for another reason", pauses(identity.PausedSwitchedOff), placesIn(identity.PlacePaused, identity.PausedSwitchedOff),
		placesTold{
			asked:  []string{"apps acme alice paused", "visits " + want.ID, "stopped acme alice"},
			events: []string{"member.paused acme alice member"},
			lines:  []string{"acme alice paused member paused reason=address_suspended"},
		})
	step("is suspended while paused", func() error { return b.s.Stop(b.as(bob), acme, alice) }, placesOff(identity.SuspendedByPerson),
		placesTold{
			asked:  []string{"apps acme alice suspended", "visits " + want.ID, "stopped acme alice"},
			events: []string{"member.suspended acme alice member"},
			lines:  []string{"acme alice suspended member suspended"},
		})
	n, err := b.s.Restore(b.ctx, identity.Places{UserID: alice}, identity.PausedSwitchedOff)
	require.NoError(t, err)
	assert.Zero(t, n, "the address alone lifts no suspension")

	step("is suspended no more, and paused still",
		func() error {
			place := b.read(acme, alice)
			if place.Status != identity.PlaceSuspended {
				return nil
			}
			place.Status, place.SuspendedBy, place.UpdatedAtMs = identity.PlacePaused, "", b.clock.Load()
			_, err := b.s.d.Memberships.Update(b.ctx, *place, identity.PlaceSuspended)
			return err
		},
		func(m *identity.TenantMembership) { m.Status, m.SuspendedBy = identity.PlacePaused, "" }, placesTold{})
	step("is opened again", restores(identity.PausedSwitchedOff), placesIn(identity.PlaceActive, ""),
		placesTold{
			events: []string{"member.restored acme alice member"}, lines: []string{"acme alice restored member active"},
		})

	require.NoError(t, b.s.End(b.as(bob), acme, alice))
	assert.Nil(t, b.read(acme, alice))
	assert.True(t, b.removed(acme, alice))
	assert.Equal(t, placesTold{
		asked: []string{
			"apps acme alice left", "visits " + want.ID, "lines acme alice", "groups acme alice", "asks acme alice",
			"recheck alice access_changed", "owned acme alice",
		},
		events: []string{"member.removed acme alice member"}, lines: []string{"acme alice removed member active"},
	}, b.took())
	require.NoError(t, b.s.End(b.as(bob), acme, alice))
	assert.Empty(t, b.took())

	placesRefused(t, joins(identity.ByDomain, identity.RoleMember), connect.CodePermissionDenied, refusal.MemberRemoved)
	assert.Nil(t, b.read(acme, alice))
	assert.Empty(t, b.took())

	require.NoError(t, joins(identity.ByInvitation, identity.RoleMember))
	assert.False(t, b.removed(acme, alice))
	assert.Equal(t, []string{"member.joined acme alice member"}, b.took().events)
	require.NoError(t, joins(identity.ByDomain, identity.RoleMember), "the domain lets them in again too")
	assert.Empty(t, b.took())
}

// A place that ends takes the groups and the questions of its holder with it, and one that is only stopped keeps both.
func TestWhoComesBackBeginsWithoutTheirGroups(t *testing.T) {
	t.Parallel()
	b := newPlacesBench(t)
	groups, asks := store.NewGroups(b.db), store.NewProgramAsks(b.db)
	b.s.d.Groups, b.s.d.Asks = groups, asks
	acme, beta := b.company("acme"), b.company("beta")
	alice, bob := b.person("alice", "alice@example.com"), b.person("bob", "bob@example.com")
	for _, company := range []string{acme, beta} {
		b.place(company, alice, identity.RoleMember)
		b.place(company, bob, identity.RoleOwner)
		added, err := groups.Add(b.ctx, store.Group{
			ID: company + "-crew", ProjectID: b.project, TenantID: company, Name: "Crew", CreatedAtMs: placesNow, UpdatedAtMs: placesNow,
		})
		require.NoError(t, err)
		require.True(t, added)
		for _, userID := range []string{alice, bob} {
			put, err := groups.Put(b.ctx, company+"-crew", userID, placesNow)
			require.NoError(t, err)
			require.True(t, put)
			_, err = b.db.Exec(b.ctx, `
				INSERT INTO program_asks (project_id, tenant_id, client_id, user_id, asked_at_ms) VALUES ($1, $2, 'agent', $3, 1)`,
				b.project, company, userID)
			require.NoError(t, err)
		}
	}
	// left lists who is in the group of a company, and who asked it for a program.
	left := func(company string) (in, asked []string) {
		in, err := groups.Members(b.ctx, company+"-crew")
		require.NoError(t, err)
		rows, err := b.db.Query(b.ctx, `SELECT user_id FROM program_asks WHERE project_id = $1 AND tenant_id = $2 ORDER BY user_id`,
			b.project, company)
		require.NoError(t, err)
		asked, err = pgx.CollectRows(rows, pgx.RowTo[string])
		require.NoError(t, err)
		return in, asked
	}
	both := []string{alice, bob}
	keeps := func(company string, want []string, what string) {
		in, asked := left(company)
		assert.ElementsMatch(t, want, in, what)
		assert.ElementsMatch(t, want, asked, what)
	}

	by := identity.Places{TenantID: acme, UserID: alice}
	_, err := b.s.Pause(b.ctx, by, identity.PausedSwitchedOff)
	require.NoError(t, err)
	keeps(acme, both, "paused")
	_, err = b.s.Restore(b.ctx, by, identity.PausedSwitchedOff)
	require.NoError(t, err)
	require.NoError(t, b.s.Stop(b.as(bob), acme, alice))
	keeps(acme, both, "suspended")

	require.NoError(t, b.s.End(b.as(bob), acme, alice))
	keeps(acme, []string{bob}, "gone")
	keeps(beta, both, "the other company")

	_, err = b.s.Join(b.as(bob), identity.NewPlace{
		TenantID: acme, UserID: alice, IdentifierID: b.id("alice@example.com"), Source: identity.ByAdding, Role: identity.RoleMember,
	})
	require.NoError(t, err)
	keeps(acme, []string{bob}, "back")
	keeps(beta, both, "the other company still")
}

func TestACompanyKeepsAnOwner(t *testing.T) {
	t.Parallel()

	const rounds = 100
	// owned gives a company two owners, Alice and Bob.
	owned := func(b *placesBench, name string) string {
		tenantID := b.company(name)
		b.place(tenantID, b.id("alice"), identity.RoleOwner)
		b.place(tenantID, b.id("bob"), identity.RoleOwner)
		return tenantID
	}
	newBench := func(t *testing.T) *placesBench {
		t.Helper()
		b := newPlacesBench(t)
		b.person("alice", "alice@example.com")
		b.person("bob", "bob@example.com")
		return b
	}
	owners := func(b *placesBench, tenantID string) []string {
		ids, err := b.s.d.Memberships.Owners(b.ctx, b.project, tenantID, placesNow)
		require.NoError(b.t, err)
		return ids
	}
	ends := func(b *placesBench, by, tenantID, name string) error {
		return b.s.End(b.as(b.id(by)), tenantID, b.id(name))
	}
	lowers := func(b *placesBench, tenantID, name string) error {
		_, err := b.s.SetRole(b.ctx, tenantID, b.id(name), identity.RoleMember, nil)
		return err
	}
	stops := func(b *placesBench, tenantID, name string) error { return b.s.Stop(b.ctx, tenantID, b.id(name)) }

	pairs := map[string]struct {
		first, second func(b *placesBench, tenantID string) error
	}{
		"each ends the other's place": {
			first:  func(b *placesBench, tenantID string) error { return ends(b, "alice", tenantID, "bob") },
			second: func(b *placesBench, tenantID string) error { return ends(b, "bob", tenantID, "alice") },
		},
		"one leaves while the other is lowered": {
			first:  func(b *placesBench, tenantID string) error { return ends(b, "alice", tenantID, "alice") },
			second: func(b *placesBench, tenantID string) error { return lowers(b, tenantID, "bob") },
		},
		"one is suspended while the other leaves": {
			first:  func(b *placesBench, tenantID string) error { return stops(b, tenantID, "alice") },
			second: func(b *placesBench, tenantID string) error { return ends(b, "bob", tenantID, "bob") },
		},
	}
	for name, tc := range pairs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newBench(t)
			for i := range rounds {
				tenantID := owned(b, "acme"+strconv.Itoa(i))
				placesOneRefused(t, placesAtOnce(
					func() error { return tc.first(b, tenantID) }, func() error { return tc.second(b, tenantID) }))
				require.Len(t, owners(b, tenantID), 1)
			}
		})
	}

	t.Run("both addresses are taken back", func(t *testing.T) {
		t.Parallel()
		b := newBench(t)
		for i := range rounds {
			tenantID := owned(b, "acme"+strconv.Itoa(i))
			var paused [2]int
			pause := func(at int, address string) func() error {
				return func() (err error) {
					paused[at], err = b.s.Pause(b.ctx, identity.Places{TenantID: tenantID, IdentifierID: b.id(address)}, identity.PausedTakenBack)
					return err
				}
			}
			for _, err := range placesAtOnce(pause(0, "alice@example.com"), pause(1, "bob@example.com")) {
				require.NoError(t, err)
			}
			require.Equal(t, 1, paused[0]+paused[1])
			require.Len(t, owners(b, tenantID), 1)
		}
	})
	t.Run("one call pauses everybody", func(t *testing.T) {
		t.Parallel()
		b := newBench(t)
		tenantID := owned(b, "acme")
		n, err := b.s.Pause(b.ctx, identity.Places{TenantID: tenantID}, identity.PausedNotTaken)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		assert.Len(t, owners(b, tenantID), 1)
	})

	// Bob is an owner in the table, and one who cannot answer for the company.
	out := map[string]func(b *placesBench, tenantID string){
		"an owner whose account cannot sign in": func(b *placesBench, tenantID string) {
			b.place(tenantID, b.id("bob"), identity.RoleOwner)
			b.close(b.id("bob"))
		},
		"an owner whose day is past": func(b *placesBench, tenantID string) {
			b.place(tenantID, b.id("bob"), identity.RoleOwner, placesEnd(placesNow, 0))
		},
	}
	for name, bob := range out {
		t.Run(name+" counts for nothing", func(t *testing.T) {
			t.Parallel()
			b := newBench(t)
			acme := b.company("acme")
			alice := b.place(acme, b.id("alice"), identity.RoleOwner)
			bob(b, acme)
			for _, err := range []error{ends(b, "alice", acme, "alice"), lowers(b, acme, "alice"), stops(b, acme, "alice")} {
				placesRefused(t, err, connect.CodeFailedPrecondition, refusal.MemberLastOwner)
			}
			b.is(alice)
			assert.Empty(t, b.took())
		})
	}

	t.Run("the last one goes on without an address", func(t *testing.T) {
		t.Parallel()
		b := newBench(t)
		acme, alice := b.company("acme"), b.id("alice")
		place := b.place(acme, alice, identity.RoleOwner)
		b.address(alice, "alice@other.example", identity.IdentifierActive)
		require.NoError(t, b.db.InTx(b.ctx, func(ctx context.Context) error {
			if _, err := b.users.Lock(ctx, alice); err != nil {
				return err
			}
			if _, err := b.ids.End(ctx, []string{place.IdentifierID}, takenAddress, acme, placesNow); err != nil {
				return err
			}
			n, err := b.s.Pause(ctx, identity.Places{IdentifierID: place.IdentifierID}, identity.PausedTakenBack)
			assert.Zero(t, n)
			return err
		}))
		b.is(place)
		live, err := b.ids.Of(b.ctx, alice)
		require.NoError(t, err)
		assert.False(t, slices.ContainsFunc(live, func(i identity.Identifier) bool { return i.ID == place.IdentifierID }),
			"what it hangs on is no address of theirs any more")

		require.NoError(t, b.s.Move(b.as(alice), acme, alice, b.id("alice@other.example")))
		place.IdentifierID, place.UpdatedAtMs = b.id("alice@other.example"), placesNow
		b.is(place)
	})
}

func TestThePlacesOfTwoCompaniesNeverWaitForEachOther(t *testing.T) {
	t.Parallel()

	// The company that controls the addresses is locked before the other in one case, and after it in the second.
	for _, controller := range []string{"acme", "gamma"} {
		t.Run(controller, func(t *testing.T) {
			t.Parallel()
			b := newPlacesBench(t, placesConns)
			beta, ours := b.company("beta"), b.company(controller)
			b.domain(ours, "acme.example")
			for i := range 50 {
				round := strconv.Itoa(i)
				b.ruled(ours, func(r *identity.TenantRule) { r.GuestsElsewhere = identity.GuestsElsewhereAnywhere })
				comes := b.person("comes"+round, "comes"+round+"@acme.example")
				loses := b.person("loses"+round, "loses"+round+"@acme.example")
				works := b.person("works"+round, "works"+round+"@acme.example")
				b.place(beta, loses, identity.RoleGuest)

				joins := func(tenantID, name, source, role string) error {
					_, err := b.s.Join(b.ctx, identity.NewPlace{
						TenantID: tenantID, UserID: b.id(name), IdentifierID: b.id(name + "@acme.example"), Source: source, Role: role,
					})
					return err
				}
				pauses := func(ctx context.Context, name, reason string) error {
					_, err := b.s.Pause(ctx, identity.Places{IdentifierID: b.id(name + "@acme.example"), NotTenantID: ours}, reason)
					return err
				}
				// holds locks accounts and then both companies, as the parts that change several places do.
				holds := func(do func(ctx context.Context) error, userIDs ...string) error {
					return b.db.InTx(b.ctx, func(ctx context.Context) error {
						_, people := b.users.Lock(ctx, userIDs...)
						_, companies := b.tenants.Lock(ctx, ours, beta)
						if err := errors.Join(people, companies); err != nil {
							return err
						}
						return do(ctx)
					})
				}
				errs := placesAtOnce(
					func() error { return joins(beta, "comes"+round, identity.ByInvitation, identity.RoleGuest) },
					func() error {
						return holds(func(ctx context.Context) error {
							err := b.rule(ctx, ours, func(r *identity.TenantRule) { r.GuestsElsewhere = identity.GuestsElsewhereNowhere })
							if err != nil {
								return err
							}
							if err := pauses(ctx, "comes"+round, identity.PausedNotTaken); err != nil {
								return err
							}
							return pauses(ctx, "loses"+round, identity.PausedNotTaken)
						}, comes, loses)
					},
					func() error {
						return holds(func(ctx context.Context) error {
							if _, err := b.ids.End(ctx, []string{b.id("loses" + round + "@acme.example")}, takenAddress, ours, placesNow); err != nil {
								return err
							}
							return pauses(ctx, "loses"+round, identity.PausedTakenBack)
						}, loses)
					},
					func() error { return joins(ours, "works"+round, identity.ByDomain, identity.RoleMember) },
				)
				if errs[0] != nil {
					placesRefused(t, errs[0], connect.CodeFailedPrecondition, refusal.GuestsNotLetElsewhere)
				}
				for _, err := range errs[1:] {
					require.NoError(t, err)
				}

				came := b.read(beta, comes)
				require.Equal(t, errs[0] == nil, came != nil)
				if came != nil {
					require.Equal(t, identity.PlacePaused, came.Status, "it came before the rule, which found it")
				}
				require.Equal(t, identity.PlacePaused, b.read(beta, loses).Status)
				require.Equal(t, identity.PlaceActive, b.read(ours, works).Status)
			}
		})
	}
}
