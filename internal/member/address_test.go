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
)

// incompanyTakes is a rule by which everybody belongs by the one kind of address.
func incompanyTakes(address string) func(*identity.TenantRule) {
	part := json.RawMessage(`{"address":"` + address + `"}`)
	return func(rule *identity.TenantRule) { rule.Members, rule.Guests = part, part }
}

func TestSetAddress(t *testing.T) {
	t.Parallel()

	t.Run("an active place moves at once", func(t *testing.T) {
		t.Parallel()
		w := newIncompanyWorld(t)
		acme, beta := w.company("acme"), w.company("beta")
		bob := w.person("bob", "bob@example.com", "bob@second.example")
		want := w.place(acme, bob, identity.RoleAdmin, placesDuties(identity.DutyPeople), incompanyOn(w.id("bob@example.com")))
		other := w.place(beta, bob, identity.RoleGuest, incompanyOn(w.id("bob@example.com")))
		sid := w.signIn(bob, "phone", incompanyCode(w.id("bob@example.com")))

		got, err := w.s.SetAddress(w.by(bob, sid), acme, w.id("bob@second.example"))
		require.NoError(t, err)
		assert.Equal(t, identity.Place{TenantID: acme, Role: identity.RoleAdmin, Through: "bob@second.example"}, got)
		want.IdentifierID, want.UpdatedAtMs = w.id("bob@second.example"), placesNow
		w.is(want)
		w.is(other)
		told := w.took()
		assert.Empty(t, told.events)
		assert.Equal(t, []string{"acme bob moved admin active from=bob@example.com to=bob@second.example"}, told.lines)

		_, err = w.s.SetAddress(w.by(bob, sid), acme, w.id("bob@second.example"))
		require.NoError(t, err)
		assert.Equal(t, placesTold{}, w.took(), "it hangs on that one already")
	})

	t.Run("a paused place only asks, whatever the rule takes", func(t *testing.T) {
		t.Parallel()
		w := newIncompanyWorld(t)
		acme := w.company("acme")
		w.ruled(acme, incompanyTakes(identity.AddressOnOurDomains))
		bob := w.person("bob", "bob@example.com", "bob@second.example", "bob@third.example")
		want := w.place(acme, bob, identity.RoleGuest, placesIn(identity.PlacePaused, identity.PausedNotTaken), incompanyOn(w.id("bob@example.com")))
		sid := w.signIn(bob, "phone", incompanyCode(w.id("bob@example.com")))

		for _, address := range []string{"bob@second.example", "bob@third.example"} {
			got, err := w.s.SetAddress(w.by(bob, sid), acme, w.id(address))
			require.NoError(t, err)
			assert.Equal(t, identity.Place{
				TenantID: acme, Role: identity.RoleGuest, Through: "bob@example.com", Paused: true, PausedReason: identity.PausedNotTaken,
			}, got)
			want.AskedIdentifierID, want.UpdatedAtMs = w.id(address), placesNow
			w.is(want)
			told := w.took()
			assert.Empty(t, told.events)
			assert.Equal(t, []string{"acme bob asked guest paused identifier_id=" + address}, told.lines)
		}

		_, err := w.s.SetAddress(w.by(bob, sid), acme, w.id("bob@third.example"))
		require.NoError(t, err)
		assert.Equal(t, placesTold{}, w.took(), "they asked for that one already")
	})

	t.Run("the last who owns it may move off an address that is gone", func(t *testing.T) {
		t.Parallel()
		w := newIncompanyWorld(t)
		acme := w.company("acme")
		w.ruled(acme, incompanyTakes(identity.AddressTheOneTheyBelong))
		alice := w.person("alice", "alice@example.com", "alice@second.example")
		w.place(acme, alice, identity.RoleOwner, incompanyOn(w.id("alice@example.com")))
		w.state(w.id("alice@example.com"), identity.IdentifierTakenBack)
		sid := w.signIn(alice, "phone", incompanyCode(w.id("alice@second.example")))

		got, err := w.s.SetAddress(w.by(alice, sid), acme, w.id("alice@second.example"))
		require.NoError(t, err)
		assert.Equal(t, "alice@second.example", got.Through)
	})

	t.Run("onto an address that a company gave them, which nobody has read the mail of", func(t *testing.T) {
		t.Parallel()
		w := newIncompanyWorld(t)
		acme := w.company("acme")
		w.domain(acme, "acme.example")
		bob := w.person("bob", "bob@example.com", "bob@acme.example")
		w.gave(acme, w.id("bob@acme.example"))
		w.place(acme, bob, identity.RoleMember, incompanyOn(w.id("bob@example.com")))
		sid := w.signIn(bob, "phone", incompanyCode(w.id("bob@example.com")))

		got, err := w.s.SetAddress(w.by(bob, sid), acme, w.id("bob@acme.example"))
		require.NoError(t, err)
		assert.Equal(t, "bob@acme.example", got.Through)
	})

	t.Run("onto a sign-in at a provider", func(t *testing.T) {
		t.Parallel()
		w := newIncompanyWorld(t)
		acme, bob := w.company("acme"), w.person("bob", "bob@example.com")
		w.place(acme, bob, identity.RoleMember)
		provider := w.named(bob, identity.KindProvider, "1234", "bob@second.example")
		sid := w.signIn(bob, "phone", incompanyCode(w.id("bob@example.com")))

		got, err := w.s.SetAddress(w.by(bob, sid), acme, provider)
		require.NoError(t, err)
		assert.Equal(t, "bob@second.example", got.Through)
	})
}

func TestSetAddressIsRefused(t *testing.T) {
	t.Parallel()
	active := placesIn(identity.PlaceActive, "")
	to := "bob@second.example"
	cases := map[string]struct {
		place  func(*identity.TenantMembership)
		to     string
		sets   func(w *incompanyWorld)
		code   connect.Code
		reason refusal.Reason
	}{
		"no address at all": {place: active, to: "nothing", code: connect.CodeFailedPrecondition, reason: refusal.PlaceAddressNotOwn},
		"somebody else's":   {place: active, to: "olga@example.com", code: connect.CodeFailedPrecondition, reason: refusal.PlaceAddressNotOwn},
		"one they did not prove": {
			place: active, to: "bob@third.example",
			sets: func(w *incompanyWorld) { w.address(w.id("bob"), "bob@third.example", identity.IdentifierUnproved) },
			code: connect.CodeFailedPrecondition, reason: refusal.PlaceAddressNotOwn,
		},
		"one that a company gave them whose domain it is not any more": {
			place: active, to: to,
			sets: func(w *incompanyWorld) {
				w.domain(w.company("beta"), "second.example")
				w.gave(w.id("acme"), w.id(to))
			},
			code: connect.CodeFailedPrecondition, reason: refusal.PlaceAddressNotOwn,
		},
		"one that is switched off": {
			place: active, to: to, sets: func(w *incompanyWorld) { w.state(w.id(to), identity.IdentifierSuspended) },
			code: connect.CodeFailedPrecondition, reason: refusal.PlaceAddressNotOwn,
		},
		"a company they are not in": {
			place: placesIn(identity.PlaceInactive, ""), to: to, code: connect.CodeNotFound, reason: refusal.MemberUnknown,
		},
		"an admin suspended them": {
			place: placesIn(identity.PlaceSuspended, ""), to: to, code: connect.CodePermissionDenied, reason: refusal.MemberSuspended,
		},
		"everybody keeps the address they belong by": {
			place: active, to: to, sets: func(w *incompanyWorld) { w.ruled(w.id("acme"), incompanyTakes(identity.AddressTheOneTheyBelong)) },
			code: connect.CodeFailedPrecondition, reason: refusal.PlaceAddressFixed,
		},
		"everybody keeps it, and somebody else can say yes to one whose address is gone": {
			place: active, to: to,
			sets: func(w *incompanyWorld) {
				w.ruled(w.id("acme"), incompanyTakes(identity.AddressTheOneTheyBelong))
				w.state(w.id("bob@example.com"), identity.IdentifierTakenBack)
			},
			code: connect.CodeFailedPrecondition, reason: refusal.PlaceAddressFixed,
		},
		"the rule takes only the company's own": {
			place: active, to: to, sets: func(w *incompanyWorld) { w.ruled(w.id("acme"), incompanyTakes(identity.AddressOnOurDomains)) },
			code: connect.CodeFailedPrecondition, reason: refusal.PlaceAddressNotTaken,
		},
		"the company of the address lets it go nowhere": {
			place: active, to: to,
			sets: func(w *incompanyWorld) {
				w.domain(w.company("beta"), "second.example")
				w.ruled(w.id("beta"), func(rule *identity.TenantRule) { rule.GuestsElsewhere = identity.GuestsElsewhereNowhere })
			},
			code: connect.CodeFailedPrecondition, reason: refusal.GuestsNotLetElsewhere,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newIncompanyWorld(t)
			acme := w.company("acme")
			bob, olga := w.person("bob", "bob@example.com", to), w.person("olga", "olga@example.com")
			w.place(acme, olga, identity.RoleOwner)
			place := w.place(acme, bob, identity.RoleMember, c.place, incompanyOn(w.id("bob@example.com")))
			sid := w.signIn(bob, "phone", incompanyCode(w.id("bob@example.com")))
			if c.sets != nil {
				c.sets(w)
			}

			got, err := w.s.SetAddress(w.by(bob, sid), acme, w.id(c.to))
			placesRefused(t, err, c.code, c.reason)
			assert.Empty(t, got)
			w.is(place)
			assert.Equal(t, placesTold{}, w.took())
		})
	}
}

func TestTakes(t *testing.T) {
	t.Parallel()
	const own, ours = "bob@example.com", "bob@acme.example"
	cases := map[string]struct {
		role, on string
		rule     func(*identity.TenantRule)
		sets     func(w *incompanyWorld)
		// reason is why the place is refused, and empty where it is taken.
		reason refusal.Reason
	}{
		"any address": {role: identity.RoleMember, on: own, rule: incompanyTakes(identity.AddressAny)},
		"any address, on the domain of another company": {
			role: identity.RoleGuest, on: own, rule: incompanyTakes(identity.AddressAny),
			sets: func(w *incompanyWorld) { w.domain(w.company("beta"), "example.com") },
		},
		"the one they belong by": {role: identity.RoleMember, on: own, rule: incompanyTakes(identity.AddressTheOneTheyBelong)},
		"on our domains":         {role: identity.RoleMember, on: ours, rule: incompanyTakes(identity.AddressOnOurDomains)},
		"not on our domains": {
			role: identity.RoleMember, on: own, rule: incompanyTakes(identity.AddressOnOurDomains), reason: refusal.PlaceAddressNotTaken,
		},
		"a guest, where only members come by our domains": {
			role: identity.RoleGuest, on: own, rule: func(rule *identity.TenantRule) { rule.Members = json.RawMessage(`{"address":"on_our_domains"}`) },
		},
		"a guest, where none are taken": {
			role: identity.RoleGuest, on: own, rule: func(rule *identity.TenantRule) { rule.GuestsAllowed = false }, reason: refusal.GuestsNotTaken,
		},
		"a member, where no guests are taken": {
			role: identity.RoleMember, on: own, rule: func(rule *identity.TenantRule) { rule.GuestsAllowed = false },
		},
		"an address its company lets go nowhere": {
			role: identity.RoleGuest, on: own,
			sets: func(w *incompanyWorld) {
				w.domain(w.company("beta"), "example.com")
				w.ruled(w.id("beta"), func(rule *identity.TenantRule) { rule.GuestsElsewhere = identity.GuestsElsewhereNowhere })
			},
			reason: refusal.GuestsNotLetElsewhere,
		},
		"an address its company lets go here": {
			role: identity.RoleGuest, on: own,
			sets: func(w *incompanyWorld) {
				w.domain(w.company("beta"), "example.com")
				w.ruled(w.id("beta"), func(rule *identity.TenantRule) {
					rule.GuestsElsewhere, rule.GuestsElsewhereTenantIDs = identity.GuestsElsewhereNamed, []string{w.id("acme")}
				})
			},
		},
		"an identity that has no address": {role: identity.RoleMember, rule: incompanyTakes(identity.AddressOnOurDomains)},
		"a child of a member, by the rule for children": {
			role: identity.RoleGuest, on: own, rule: func(rule *identity.TenantRule) { rule.Children = json.RawMessage(`{"address":"on_our_domains"}`) },
			sets: func(w *incompanyWorld) { w.parents[w.id("bob")] = w.id("alice") }, reason: refusal.PlaceAddressNotTaken,
		},
		"a child of nobody there": {
			role: identity.RoleGuest, on: own, rule: func(rule *identity.TenantRule) { rule.Children = json.RawMessage(`{"address":"on_our_domains"}`) },
		},
		"a child of somebody who is suspended there": {
			role: identity.RoleGuest, on: own, rule: func(rule *identity.TenantRule) { rule.Children = json.RawMessage(`{"address":"on_our_domains"}`) },
			sets: func(w *incompanyWorld) { w.parents[w.id("bob")] = w.id("olga") },
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newIncompanyWorld(t)
			acme := w.company("acme")
			w.domain(acme, "acme.example")
			alice, olga := w.person("alice", "alice@example.com"), w.person("olga", "olga@example.com")
			w.place(acme, alice, identity.RoleOwner)
			w.place(acme, olga, identity.RoleMember, placesIn(identity.PlaceSuspended, ""))
			bob := w.person("bob", own, ours)
			if c.rule != nil {
				w.ruled(acme, c.rule)
			}
			if c.sets != nil {
				c.sets(w)
			}
			ids, err := w.ids.Of(w.ctx, bob)
			require.NoError(t, err)
			place := identity.TenantMembership{ProjectID: w.project, TenantID: acme, UserID: bob, Role: c.role, Status: identity.PlaceActive}
			domain := ""
			if c.on != "" {
				place.IdentifierID, domain = w.id(c.on), c.on[len("bob@"):]
			}

			err = w.db.InTx(w.ctx, func(ctx context.Context) error {
				h, err := w.s.hold(ctx, acme, domain)
				if err != nil {
					return err
				}
				return w.s.takes(ctx, h, place, ids)
			})
			if c.reason == "" {
				assert.NoError(t, err)
				return
			}
			placesRefused(t, err, connect.CodeFailedPrecondition, c.reason)
		})
	}

	t.Run("whose child it is cannot be read", func(t *testing.T) {
		t.Parallel()
		w := newIncompanyWorld(t)
		acme, alice, bob := w.company("acme"), w.person("alice", "alice@example.com"), w.person("bob", own)
		w.place(acme, alice, identity.RoleOwner)
		w.ruled(acme, func(rule *identity.TenantRule) { rule.Children = json.RawMessage(`{"address":"any"}`) })
		w.fails["manages"] = errPlaces
		err := w.db.InTx(w.ctx, func(ctx context.Context) error {
			h, err := w.s.hold(ctx, acme, "")
			if err != nil {
				return err
			}
			_, err = w.s.isManagedChild(ctx, h, bob)
			return err
		})
		require.ErrorIs(t, err, errPlaces, "never taken for nobody's child")
	})
}

func TestOnDomainOf(t *testing.T) {
	t.Parallel()
	domains := []identity.Domain{
		{ID: "d1", Domain: "acme.example", Status: domainVerified},
		{ID: "d2", Domain: "acme.test", Status: domainVerified, AliasOfDomainID: "d1"},
		{ID: "d3", Domain: "new.example", Status: "pending"},
	}
	for domain, ours := range map[string]bool{
		"acme.example": true, "acme.test": true, "new.example": false, "mail.acme.example": false, "example.com": false, "": false,
	} {
		assert.Equal(t, ours, onDomainOf(domains, identity.Identifier{Domain: domain}), domain)
	}
}

func TestCarrier(t *testing.T) {
	t.Parallel()
	for kind, carries := range map[string]bool{
		identity.KindEmail: true, identity.KindUsername: true, identity.KindProvider: true, identity.KindCompany: true,
		identity.KindPhone: false, "device": false, "": false,
	} {
		is := identity.Identifier{ID: "i1", Kind: kind, State: identity.IdentifierSuspended}
		got := carrier([]identity.Identifier{{ID: "i0", Kind: identity.KindEmail}, is}, "i1")
		if !carries {
			assert.Nil(t, got, kind)
			continue
		}
		if assert.NotNil(t, got, kind) {
			assert.Equal(t, is, *got)
		}
	}
	assert.Nil(t, carrier([]identity.Identifier{{ID: "i0", Kind: identity.KindEmail}}, "i1"))
	assert.Nil(t, carrier(nil, "i1"))
}
