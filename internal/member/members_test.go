package member

import (
	"context"
	"encoding/json"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// incompanyUnlisted is the context of a project that shows a company no address of its members.
func incompanyUnlisted(ctx context.Context) context.Context {
	p := identity.ProjectOf(ctx)
	p.Ways.AddressesListed = false
	return identity.WithProject(ctx, p)
}

// incompanyAsks keeps by which identifier the holder of a paused place asked to come back.
func incompanyAsks(identifierID string) func(*identity.TenantMembership) {
	return func(place *identity.TenantMembership) { place.AskedIdentifierID = identifierID }
}

// incompanyOn hangs a place on one identifier of its holder's.
func incompanyOn(identifierID string) func(*identity.TenantMembership) {
	return func(place *identity.TenantMembership) { place.IdentifierID = identifierID }
}

func TestListMembers(t *testing.T) {
	t.Parallel()
	w := newIncompanyWorld(t)
	acme, beta := w.company("acme"), w.company("beta")
	alice := w.person("alice", "alice@acme.example", "alice@example.com")
	bob, cora := w.person("bob", "bob@example.com"), w.person("cora", "cora@example.com", "cora@beta.example")
	robot := w.robot("robot", alice)
	w.place(acme, alice, identity.RoleOwner)
	w.place(acme, bob, identity.RoleMember, placesIn(identity.PlaceSuspended, ""))
	w.place(acme, cora, identity.RoleGuest, placesIn(identity.PlacePaused, identity.PausedNotTaken), incompanyOn(w.id("cora@example.com")),
		incompanyAsks(w.id("cora@beta.example")))
	w.place(acme, robot, identity.RoleMember)
	w.place(beta, cora, identity.RoleOwner, incompanyOn(w.id("cora@beta.example")))

	type row struct{ who, status, through, asked, kind string }
	list := func(ctx context.Context, tenantID string) []row {
		members, _, err := w.s.ListMembers(ctx, MembersAsked{TenantID: tenantID})
		require.NoError(t, err)
		rows := []row{}
		for _, m := range members {
			rows = append(rows, row{w.short(m.UserID), m.Status, m.Through, m.AskedThrough, m.AccountKind})
		}
		return rows
	}

	assert.Equal(t, []row{
		{"alice", identity.PlaceActive, "alice@acme.example", "", identity.UserKindHuman},
		{"bob", identity.PlaceSuspended, "bob@example.com", "", identity.UserKindHuman},
		{"cora", identity.PlacePaused, "cora@example.com", "cora@beta.example", identity.UserKindHuman},
		{"robot", identity.PlaceActive, "", "", identity.UserKindNonHuman},
	}, list(w.ctx, acme), "one address each, and no other of theirs")
	assert.Equal(t, []row{{"cora", identity.PlaceActive, "cora@beta.example", "", identity.UserKindHuman}}, list(w.ctx, beta))
	assert.Empty(t, list(w.ctx, w.company("empty")))
	assert.Equal(t, []row{{"cora", identity.PlaceActive, "", "", identity.UserKindHuman}}, list(incompanyUnlisted(w.ctx), beta))
}

func TestMember(t *testing.T) {
	t.Parallel()
	w := newIncompanyWorld(t)
	acme, beta := w.company("acme"), w.company("beta")
	alice := w.person("alice", "alice@example.com")
	place := w.place(acme, alice, identity.RoleAdmin, placesDuties(identity.DutyPeople))

	got, err := w.s.Member(w.ctx, acme, alice)
	require.NoError(t, err)
	assert.Equal(t, store.Member{TenantMembership: place, Through: "alice@example.com", AccountKind: identity.UserKindHuman}, got)

	got, err = w.s.Member(incompanyUnlisted(w.ctx), acme, alice)
	require.NoError(t, err)
	assert.Empty(t, got.Through)

	_, err = w.s.Member(w.ctx, beta, alice)
	placesFault(t, err)
	_, err = w.s.Member(w.ctx, acme, w.id("nobody"))
	placesFault(t, err)
}

func TestAsListed(t *testing.T) {
	t.Parallel()
	m := store.Member{
		TenantMembership: identity.TenantMembership{UserID: "u1", IdentifierID: "i1", AskedIdentifierID: "i2"},
		Through:          "alice@example.com", AskedThrough: "alice@acme.example", AccountKind: identity.UserKindHuman, ManagedByTenant: "t1",
	}
	assert.Equal(t, m, asListed(m, true))
	hidden := m
	hidden.Through, hidden.AskedThrough = "", ""
	assert.Equal(t, hidden, asListed(m, false))
}

func TestSuspendMember(t *testing.T) {
	t.Parallel()

	t.Run("a member of two companies", func(t *testing.T) {
		t.Parallel()
		w := newIncompanyWorld(t)
		acme, beta := w.company("acme"), w.company("beta")
		alice, bob := w.person("alice", "alice@example.com"), w.person("bob", "bob@example.com")
		w.place(acme, alice, identity.RoleOwner)
		w.place(acme, bob, identity.RoleAdmin, placesDuties(identity.DutyPeople))
		other := w.place(beta, bob, identity.RoleMember)
		sid := w.signIn(bob, "phone", incompanyCode(w.id("bob@example.com")))

		m, err := w.s.SuspendMember(w.as(alice), acme, bob)
		require.NoError(t, err)
		assert.Equal(t, identity.PlaceSuspended, m.Status)
		assert.Equal(t, identity.SuspendedByPerson, m.SuspendedBy)
		assert.Equal(t, identity.RoleAdmin, m.Role, "the role they come back with")
		assert.Equal(t, []string{identity.DutyPeople}, m.Duties)
		assert.Equal(t, "bob@example.com", m.Through)
		assert.Empty(t, w.ended(sid), "the session is theirs, and opens their other companies")
		w.is(other)
		told := w.took()
		assert.Equal(t, []string{"member.suspended acme bob admin"}, told.events)
		assert.Equal(t, []string{"acme bob suspended admin suspended"}, told.lines)

		m, err = w.s.SuspendMember(w.as(alice), acme, bob)
		require.NoError(t, err)
		assert.Equal(t, identity.PlaceSuspended, m.Status)
		assert.Equal(t, placesTold{}, w.took(), "nothing is new")
	})

	t.Run("an account the company made", func(t *testing.T) {
		t.Parallel()
		w := newIncompanyWorld(t)
		acme := w.company("acme")
		alice, kim := w.person("alice", "alice@example.com"), w.madeBy(w.id("acme"), "kim", "kim")
		w.place(acme, alice, identity.RoleOwner)
		w.place(acme, kim, identity.RoleMember)
		sid := w.signIn(kim, "tablet")
		link, _ := w.invite(acme, "kim", alice, identity.RoleMember, func(inv *identity.TenantInvitation) { inv.UserID, inv.HandedOver = kim, true })

		_, err := w.s.SuspendMember(w.as(alice), acme, kim)
		require.NoError(t, err)
		assert.Equal(t, switchedOff, w.ended(sid), "nothing else opens the account")
		assert.Equal(t, identity.InvitationRevoked, w.became(link.ID))
		u, err := w.users.Get(w.ctx, kim)
		require.NoError(t, err)
		assert.EqualValues(t, 1, u.SetupEpoch, "a code that was handed over before counts no more")
	})

	refused := map[string]struct {
		who, by string
		code    connect.Code
		reason  refusal.Reason
	}{
		"themself":                          {"alice", "alice", connect.CodeInvalidArgument, refusal.MemberIsCaller},
		"nobody":                            {"nobody", "alice", connect.CodeNotFound, refusal.MemberUnknown},
		"no member":                         {"dana", "alice", connect.CodeNotFound, refusal.MemberUnknown},
		"an owner, by an admin":             {"olga", "alice", connect.CodePermissionDenied, refusal.NamedAboveCaller},
		"the last who owns it, by a system": {"olga", "", connect.CodeFailedPrecondition, refusal.MemberLastOwner},
	}
	for name, c := range refused {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newIncompanyWorld(t)
			acme := w.company("acme")
			alice, olga := w.person("alice", "alice@example.com"), w.person("olga", "olga@example.com")
			w.person("dana", "dana@example.com")
			own, last := w.place(acme, alice, identity.RoleAdmin), w.place(acme, olga, identity.RoleOwner)

			by := w.as(alice)
			if c.by == "" { // A credential of the company stands over everybody.
				by = identity.WithCaller(w.ctx, identity.Caller{Credential: "tenant_operator", ProjectID: w.project})
			}
			m, err := w.s.SuspendMember(by, acme, w.id(c.who))
			placesRefused(t, err, c.code, c.reason)
			assert.Empty(t, m)
			w.is(own)
			w.is(last)
			assert.Equal(t, placesTold{}, w.took())
		})
	}

	t.Run("something of it fails", func(t *testing.T) {
		t.Parallel()
		w := newIncompanyWorld(t)
		acme := w.company("acme")
		alice, kim := w.person("alice", "alice@example.com"), w.madeBy(w.id("acme"), "kim", "kim")
		w.place(acme, alice, identity.RoleOwner)
		place := w.place(acme, kim, identity.RoleMember)
		w.fails["end sessions"] = errPlaces

		_, err := w.s.SuspendMember(w.as(alice), acme, kim)
		require.ErrorIs(t, err, errPlaces)
		w.is(place)
		assert.Equal(t, placesTold{}, w.took())
	})
}

func TestRestoreMember(t *testing.T) {
	t.Parallel()
	const over = placesNow - placesDay
	cases := map[string]struct {
		role   string
		before []func(*identity.TenantMembership)
		// asks is the address they asked to come back by, and days how long the company's guests stay.
		asks string
		days int32
		want func(place *identity.TenantMembership, own, asked string)
		// told is the event, and line the audit line. Both are empty where nothing changes.
		told, line string
	}{
		"a suspension is lifted": {
			role: identity.RoleAdmin, before: []func(*identity.TenantMembership){placesOff(identity.SuspendedByPerson), placesDuties(identity.DutyDomains)},
			told: "member.restored acme bob admin", line: "acme bob restored admin active",
		},
		"one by the directory too": {
			role: identity.RoleMember, before: []func(*identity.TenantMembership){placesOff(identity.SuspendedByDirectory)},
			told: "member.restored acme bob member", line: "acme bob restored member active",
		},
		"a paused place opens on the address asked for": {
			role: identity.RoleGuest, before: []func(*identity.TenantMembership){placesIn(identity.PlacePaused, identity.PausedNotTaken)}, asks: "bob@beta.example",
			want: func(place *identity.TenantMembership, _, asked string) { place.IdentifierID = asked },
			told: "member.restored acme bob guest", line: "acme bob restored guest active",
		},
		"a suspended place that was paused before stays paused": {
			role: identity.RoleGuest, before: []func(*identity.TenantMembership){placesIn(identity.PlaceSuspended, identity.PausedNotTaken)}, asks: "bob@beta.example",
			want: func(place *identity.TenantMembership, _, asked string) {
				place.Status, place.PausedReason, place.AskedIdentifierID = identity.PlacePaused, identity.PausedNotTaken, asked
			},
			told: "member.paused acme bob guest", line: "acme bob paused guest paused from=suspended reason=" + identity.PausedNotTaken,
		},
		"the days of a guest whose end came begin again": {
			role: identity.RoleGuest, before: []func(*identity.TenantMembership){placesIn(identity.PlacePaused, identity.PausedEnded), placesEnd(over, 0)}, days: 30,
			want: func(place *identity.TenantMembership, _, _ string) {
				place.EndsAtMs, place.EndCountsFromMs = placesNow+30*placesDay, placesNow
			},
			told: "member.restored acme bob guest", line: "acme bob restored guest active",
		},
		"a guest whose end came, where guests may stay": {
			role: identity.RoleGuest, before: []func(*identity.TenantMembership){placesIn(identity.PlacePaused, identity.PausedEnded), placesEnd(over, over-placesDay)},
			want: func(place *identity.TenantMembership, _, _ string) {
				place.EndsAtMs, place.EndCountsFromMs = 0, placesNow
			},
			told: "member.restored acme bob guest", line: "acme bob restored guest active",
		},
		"a member whose end came has none after": {
			role: identity.RoleMember, before: []func(*identity.TenantMembership){placesIn(identity.PlacePaused, identity.PausedEnded), placesEnd(over, 0)}, days: 30,
			want: func(place *identity.TenantMembership, _, _ string) { place.EndsAtMs = 0 },
			told: "member.restored acme bob member", line: "acme bob restored member active",
		},
		"an end that is still to come stays": {
			role: identity.RoleGuest, before: []func(*identity.TenantMembership){placesIn(identity.PlaceSuspended, ""), placesEnd(placesNow+placesDay, 0)}, days: 30,
			told: "member.restored acme bob guest", line: "acme bob restored guest active",
		},
		"it is open already": {role: identity.RoleMember, days: 30},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newIncompanyWorld(t)
			acme := w.company("acme")
			w.ruled(acme, func(rule *identity.TenantRule) { rule.GuestsEndAfterDays = c.days })
			alice, bob := w.person("alice", "alice@example.com"), w.person("bob", "bob@example.com")
			w.place(acme, alice, identity.RoleAdmin, placesDuties(identity.DutyPeople, identity.DutyDomains))
			var asked string
			if c.asks != "" {
				asked = w.address(bob, c.asks, identity.IdentifierActive)
			}
			want := w.place(acme, bob, c.role, append(c.before, func(place *identity.TenantMembership) {
				place.IdentifierID, place.AskedIdentifierID = w.id("bob@example.com"), asked
			})...)
			if c.told != "" {
				want.Status, want.PausedReason, want.AskedIdentifierID, want.UpdatedAtMs = identity.PlaceActive, "", "", placesNow
				want.SuspendedBy = ""
			}
			if c.want != nil {
				c.want(&want, w.id("bob@example.com"), asked)
			}

			m, err := w.s.RestoreMember(w.as(alice), acme, bob)
			require.NoError(t, err)
			assert.Equal(t, want, m.TenantMembership)
			w.is(want)
			told := w.took()
			if c.told == "" {
				assert.Equal(t, placesTold{}, told)
				return
			}
			assert.Equal(t, []string{c.told}, told.events)
			assert.Equal(t, []string{c.line}, told.lines)
		})
	}

	t.Run("an identity that is no person, by a program", func(t *testing.T) {
		t.Parallel()
		w := newIncompanyWorld(t)
		acme := w.company("acme")
		alice := w.person("alice", "alice@example.com")
		robot := w.robot("robot", alice)
		w.place(acme, alice, identity.RoleOwner)
		w.place(acme, robot, identity.RoleMember, placesIn(identity.PlaceSuspended, ""))
		ctx := identity.WithCaller(w.ctx, identity.Caller{Credential: "sync", ProjectID: w.project})

		m, err := w.s.RestoreMember(ctx, acme, robot)
		require.NoError(t, err)
		assert.Equal(t, identity.PlaceActive, m.Status)
		assert.Empty(t, m.Through)
	})

	t.Run("by the product's own staff, who have no place there", func(t *testing.T) {
		t.Parallel()
		w := newIncompanyWorld(t)
		acme, bob := w.company("acme"), w.person("bob", "bob@example.com")
		w.place(acme, bob, identity.RoleOwner, placesIn(identity.PlaceSuspended, ""))
		ctx := identity.WithCaller(w.ctx, identity.Caller{UserID: w.person("sam", "sam@example.com"), Staff: true, ProjectID: w.project})

		m, err := w.s.RestoreMember(ctx, acme, bob)
		require.NoError(t, err)
		assert.Equal(t, identity.PlaceActive, m.Status)
	})
}

func TestRestoreMemberIsRefused(t *testing.T) {
	t.Parallel()
	ours := func(rule *identity.TenantRule) { rule.Guests = json.RawMessage(`{"address":"on_our_domains"}`) }
	paused := placesIn(identity.PlacePaused, identity.PausedNotTaken)
	cases := map[string]struct {
		// who is restored: bob, a guest, where it is empty.
		who string
		// role is what the caller has there: an admin's where it is empty.
		role   string
		place  func(*identity.TenantMembership)
		sets   func(w *incompanyWorld)
		code   connect.Code
		reason refusal.Reason
	}{
		"themself":         {who: "alice", place: paused, code: connect.CodeInvalidArgument, reason: refusal.MemberIsCaller},
		"nobody":           {who: "nobody", place: paused, code: connect.CodeNotFound, reason: refusal.MemberUnknown},
		"somebody outside": {who: "olga", place: paused, code: connect.CodeNotFound, reason: refusal.MemberUnknown},
		"somebody who was only asked in": {
			place: placesIn(identity.PlacePending, ""), code: connect.CodeNotFound, reason: refusal.MemberUnknown,
		},
		"somebody who is out": {
			place: placesIn(identity.PlaceInactive, ""), code: connect.CodeNotFound, reason: refusal.MemberUnknown,
		},
		"their address is gone, and they asked by no other": {
			place: placesIn(identity.PlacePaused, identity.PausedTakenBack),
			sets:  func(w *incompanyWorld) { w.state(w.id("bob@example.com"), identity.IdentifierTakenBack) },
			code:  connect.CodeFailedPrecondition, reason: refusal.PlaceAddressGone,
		},
		"the rule takes another kind of address": {
			place: paused, sets: func(w *incompanyWorld) { w.ruled(w.id("acme"), ours) },
			code: connect.CodeFailedPrecondition, reason: refusal.PlaceAddressNotTaken,
		},
		"the company takes no guests any more": {
			place: paused,
			sets: func(w *incompanyWorld) {
				w.ruled(w.id("acme"), func(rule *identity.TenantRule) { rule.GuestsAllowed = false })
			},
			code: connect.CodeFailedPrecondition, reason: refusal.GuestsNotTaken,
		},
		"the company of the address lets it go nowhere": {
			place: paused,
			sets: func(w *incompanyWorld) {
				w.domain(w.company("beta"), "example.com")
				w.ruled(w.id("beta"), func(rule *identity.TenantRule) { rule.GuestsElsewhere = identity.GuestsElsewhereNowhere })
			},
			code: connect.CodeFailedPrecondition, reason: refusal.GuestsNotLetElsewhere,
		},
		"an identity whose owner is out": {
			who: "robot", place: paused,
			sets: func(w *incompanyWorld) {
				w.place(w.id("acme"), w.robot("robot", w.id("olga")), identity.RoleMember, placesIn(identity.PlaceSuspended, ""))
			},
			code: connect.CodeFailedPrecondition, reason: refusal.MemberOwnerOut,
		},
		"the address they asked by was a company's word, and the domain is another's by now": {
			place: func(place *identity.TenantMembership) {
				place.Status, place.PausedReason, place.AskedIdentifierID = identity.PlacePaused, identity.PausedTakenBack, "asked"
			},
			sets: func(w *incompanyWorld) {
				w.state(w.id("bob@example.com"), identity.IdentifierTakenBack)
				w.domain(w.company("beta"), "second.example")
				w.named(w.id("bob"), identity.KindEmail, "bob@second.example", "bob@second.example", func(i *identity.Identifier) {
					i.ID, i.ProvedAtMs, i.OfferedByTenantID = "asked", 0, w.id("acme")
				})
			},
			code: connect.CodeFailedPrecondition, reason: refusal.PlaceAddressGone,
		},
		"the caller is no admin any more": {
			role: identity.RoleMember, place: paused, code: connect.CodePermissionDenied, reason: refusal.CallerTenantRole,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newIncompanyWorld(t)
			acme := w.company("acme")
			alice, bob := w.person("alice", "alice@example.com"), w.person("bob", "bob@example.com")
			w.person("olga", "olga@example.com")
			who, role := bob, identity.RoleAdmin
			if c.who != "" {
				who = w.id(c.who)
			}
			if c.role != "" {
				role = c.role
			}
			w.place(acme, alice, role)
			place := w.place(acme, bob, identity.RoleGuest, c.place)
			if c.sets != nil {
				c.sets(w)
			}

			m, err := w.s.RestoreMember(w.as(alice), acme, who)
			placesRefused(t, err, c.code, c.reason)
			assert.Empty(t, m)
			w.is(place)
			assert.Equal(t, placesTold{}, w.took())
		})
	}
}

func TestBack(t *testing.T) {
	t.Parallel()
	own, other := &identity.Identifier{ID: "own"}, &identity.Identifier{ID: "other"}
	place := func(status, reason string) identity.TenantMembership {
		return identity.TenantMembership{Role: identity.RoleGuest, Status: status, PausedReason: reason, IdentifierID: "own"}
	}
	with := func(p identity.TenantMembership, change func(*identity.TenantMembership)) identity.TenantMembership {
		change(&p)
		return p
	}
	open := with(place(identity.PlaceActive, ""), func(p *identity.TenantMembership) { p.UpdatedAtMs = placesNow })
	cases := map[string]struct {
		place identity.TenantMembership
		on    *identity.Identifier
		want  identity.TenantMembership
		gone  bool
	}{
		"suspended": {place: place(identity.PlaceSuspended, ""), on: own, want: open},
		"suspended by the directory": {
			place: with(place(identity.PlaceSuspended, ""), placesOff(identity.SuspendedByDirectory)), on: own, want: open,
		},
		"paused": {place: place(identity.PlacePaused, identity.PausedSwitchedOff), on: own, want: open},
		"paused before it was suspended, though its address is gone": {
			place: with(place(identity.PlaceSuspended, identity.PausedTakenBack), placesOff(identity.SuspendedByPerson)),
			want:  with(place(identity.PlacePaused, identity.PausedTakenBack), func(p *identity.TenantMembership) { p.UpdatedAtMs = placesNow }),
		},
		"by the address asked for": {
			place: with(place(identity.PlacePaused, identity.PausedTakenBack), func(p *identity.TenantMembership) { p.AskedIdentifierID = "other" }),
			on:    other, want: with(open, func(p *identity.TenantMembership) { p.IdentifierID = "other" }),
		},
		"the one asked for cannot carry it": {
			place: with(place(identity.PlacePaused, identity.PausedNotTaken), func(p *identity.TenantMembership) { p.AskedIdentifierID = "other" }),
			on:    own, want: open,
		},
		"nothing can carry it": {place: place(identity.PlacePaused, identity.PausedTakenBack), gone: true},
		"an identity that is no person": {
			place: with(place(identity.PlaceSuspended, ""), func(p *identity.TenantMembership) { p.IdentifierID = "" }),
			on:    &identity.Identifier{},
			want:  with(open, func(p *identity.TenantMembership) { p.IdentifierID = "" }),
		},
		"a guest whose end is this moment": {
			place: with(place(identity.PlacePaused, identity.PausedEnded), func(p *identity.TenantMembership) { p.EndsAtMs = placesNow }),
			on:    own,
			want:  with(open, func(p *identity.TenantMembership) { p.EndsAtMs, p.EndCountsFromMs = placesNow+30*placesDay, placesNow }),
		},
		"a guest whose end is to come": {
			place: with(place(identity.PlaceSuspended, ""), func(p *identity.TenantMembership) { p.EndsAtMs, p.EndCountsFromMs = placesNow+1, 7 }),
			on:    own,
			want:  with(open, func(p *identity.TenantMembership) { p.EndsAtMs, p.EndCountsFromMs = placesNow+1, 7 }),
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := back(c.place, c.on, identity.TenantRule{GuestsEndAfterDays: 30}, placesNow)
			if c.gone {
				placesRefused(t, err, connect.CodeFailedPrecondition, refusal.PlaceAddressGone)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
}

func TestComesBackOn(t *testing.T) {
	t.Parallel()
	b := newPlacesBench(t)
	acme := b.company("acme")
	b.domain(acme, "acme.example")
	b.domain(b.company("beta"), "beta.example")
	ids := []identity.Identifier{
		{ID: "own", Kind: identity.KindEmail, State: identity.IdentifierActive, ProvedAtMs: 1},
		{ID: "asked", Kind: identity.KindEmail, State: identity.IdentifierActive, ProvedAtMs: 1},
		{ID: "phone", Kind: identity.KindPhone, State: identity.IdentifierActive, ProvedAtMs: 1},
		{ID: "typed", Kind: identity.KindEmail, State: identity.IdentifierUnproved},
		{ID: "off", Kind: identity.KindEmail, State: identity.IdentifierSuspended, ProvedAtMs: 1},
		{ID: "given", Kind: identity.KindEmail, State: identity.IdentifierActive, Domain: "acme.example", OfferedByTenantID: acme},
		{ID: "given before", Kind: identity.KindEmail, State: identity.IdentifierActive, Domain: "beta.example", OfferedByTenantID: acme},
	}
	on := func(own, asked string) string {
		i, err := b.s.comesBackOn(b.ctx, identity.TenantMembership{IdentifierID: own, AskedIdentifierID: asked}, ids)
		require.NoError(t, err)
		if i == nil {
			return "none"
		}
		return i.ID
	}
	assert.Equal(t, "own", on("own", ""))
	assert.Equal(t, "asked", on("own", "asked"))
	assert.Equal(t, "asked", on("gone", "asked"))
	assert.Equal(t, "own", on("own", "gone"))
	assert.Equal(t, "own", on("own", "phone"), "a phone number carries no place")
	assert.Equal(t, "own", on("own", "typed"), "nobody proved it")
	assert.Equal(t, "own", on("own", "off"))
	assert.Equal(t, "given", on("own", "given"), "the company that controls its domain gave it")
	assert.Equal(t, "own", on("own", "given before"), "that company does not control its domain any more")
	assert.Equal(t, "typed", on("typed", ""), "the work address of somebody without a mailbox")
	assert.Equal(t, "none", on("off", ""))
	assert.Equal(t, "none", on("gone", "gone"))
	assert.Equal(t, "none", on("", ""))
}

func TestHangsOn(t *testing.T) {
	t.Parallel()
	for state, can := range map[string]bool{
		identity.IdentifierActive: true, identity.IdentifierUnproved: true, identity.IdentifierOffered: false,
		identity.IdentifierSuspended: false, identity.IdentifierTakenBack: false,
	} {
		ids := []identity.Identifier{{ID: "another", State: identity.IdentifierActive}, {ID: "own", State: state}}
		on := hangsOn(ids, "own")
		if !can {
			assert.Nil(t, on, state)
			continue
		}
		if assert.NotNil(t, on, state) {
			assert.Equal(t, "own", on.ID)
		}
	}
	assert.Nil(t, hangsOn(nil, "own"))
}

func TestRemoveMember(t *testing.T) {
	t.Parallel()

	t.Run("a guest by an address of their own", func(t *testing.T) {
		t.Parallel()
		w := newIncompanyWorld(t)
		acme, beta := w.company("acme"), w.company("beta")
		alice, bob := w.person("alice", "alice@example.com"), w.person("bob", "bob@example.com")
		w.place(acme, alice, identity.RoleOwner)
		w.place(acme, bob, identity.RoleGuest)
		other := w.place(beta, bob, identity.RoleMember)
		sid := w.signIn(bob, "phone", incompanyCode(w.id("bob@example.com")))

		taken, err := w.s.RemoveMember(w.as(alice), acme, bob)
		require.NoError(t, err)
		assert.Equal(t, identity.Taken{KeysRevoked: 1}, taken)
		assert.Nil(t, w.read(acme, bob))
		assert.True(t, w.removed(acme, bob))
		assert.Equal(t, []string{"bob@example.com"}, w.has(bob))
		assert.Empty(t, w.ended(sid))
		w.is(other)
		assert.Equal(t, []string{"member.removed acme bob guest"}, w.took().events)

		taken, err = w.s.RemoveMember(w.as(alice), acme, bob)
		require.NoError(t, err)
		assert.Equal(t, identity.Taken{}, taken)
		assert.Equal(t, placesTold{}, w.took(), "they are out already")
	})

	t.Run("by themself", func(t *testing.T) {
		t.Parallel()
		w := newIncompanyWorld(t)
		acme := w.company("acme")
		alice, bob := w.person("alice", "alice@example.com"), w.person("bob", "bob@example.com")
		w.place(acme, alice, identity.RoleOwner)
		w.place(acme, bob, identity.RoleMember)

		_, err := w.s.RemoveMember(w.as(bob), acme, bob)
		require.NoError(t, err)
		assert.Nil(t, w.read(acme, bob))
		assert.True(t, w.removed(acme, bob), "an address on a domain of the company does not bring them back")
		assert.Equal(t, []string{"acme bob left member active"}, w.took().lines)
	})

	t.Run("somebody who has an address of the company and no place", func(t *testing.T) {
		t.Parallel()
		w := newIncompanyWorld(t)
		acme := w.company("acme")
		w.domain(acme, "acme.example")
		alice, bob := w.person("alice", "alice@example.com"), w.person("bob", "bob@example.com", "bob@acme.example")
		w.place(acme, alice, identity.RoleOwner)

		taken, err := w.s.RemoveMember(w.as(alice), acme, bob)
		require.NoError(t, err)
		assert.Equal(t, 1, taken.Addresses)
		assert.Equal(t, []string{"bob@example.com"}, w.has(bob))
	})

	t.Run("somebody who never had anything there", func(t *testing.T) {
		t.Parallel()
		w := newIncompanyWorld(t)
		acme := w.company("acme")
		alice, bob := w.person("alice", "alice@example.com"), w.person("bob", "bob@example.com")
		w.place(acme, alice, identity.RoleOwner)

		taken, err := w.s.RemoveMember(w.as(alice), acme, bob)
		require.NoError(t, err)
		assert.Equal(t, identity.Taken{}, taken)
		assert.True(t, w.removed(acme, bob), "a domain of the company does not let them in later")
	})

	t.Run("nobody", func(t *testing.T) {
		t.Parallel()
		w := newIncompanyWorld(t)
		acme, alice := w.company("acme"), w.person("alice", "alice@example.com")
		w.place(acme, alice, identity.RoleOwner)

		taken, err := w.s.RemoveMember(w.as(alice), acme, w.id("nobody"))
		require.NoError(t, err)
		assert.Equal(t, identity.Taken{}, taken)
		assert.False(t, w.removed(acme, w.id("nobody")))
	})

	t.Run("an account the company made cannot take itself out", func(t *testing.T) {
		t.Parallel()
		w := newIncompanyWorld(t)
		acme := w.company("acme")
		kim := w.madeBy(acme, "kim", "kim")
		place := w.place(acme, kim, identity.RoleMember)

		_, err := w.s.RemoveMember(w.as(kim), acme, kim)
		placesRefused(t, err, connect.CodeFailedPrecondition, refusal.MemberMadeByTenant)
		w.is(place)
	})

	t.Run("the last who owns it cannot go", func(t *testing.T) {
		t.Parallel()
		w := newIncompanyWorld(t)
		acme := w.company("acme")
		w.domain(acme, "acme.example")
		alice := w.person("alice", "alice@acme.example")
		place := w.place(acme, alice, identity.RoleOwner)

		_, err := w.s.RemoveMember(w.as(alice), acme, alice)
		placesRefused(t, err, connect.CodeFailedPrecondition, refusal.MemberLastOwner)
		w.is(place)
		assert.Equal(t, []string{"alice@acme.example"}, w.has(alice))
		assert.False(t, w.removed(acme, alice))
		assert.Equal(t, placesTold{}, w.took())
	})
}
