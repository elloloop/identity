package tenant

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// ruleNow is the moment these tests happen at, and ruleDay a day of it.
const (
	ruleNow = int64(1_800_000_000_000)
	ruleDay = int64(24 * 60 * 60 * 1000)
)

// ruleSomebody is an active member of Acme, who belongs by an address on its domain that was proved after Acme verified
// it. They have no other way in, until a test gives them one.
func ruleSomebody(userID string, change ...func(v *identity.Visitor)) identity.Visitor {
	work := userID + "-work"
	v := identity.Visitor{
		UserID: userID, Kind: identity.ClaimPerson,
		Membership: identity.TenantMembership{
			ID: userID + "-at-acme", TenantID: "acme", UserID: userID, IdentifierID: work,
			Role: identity.RoleMember, Status: identity.PlaceActive,
		},
		Rule:            ruleOf(),
		Project:         ruleWays(func(w *identity.ProjectWays) { w.AttachedUnusedDays = 90 }),
		Identifiers:     []identity.Identifier{ruleAddress(work, userID+"@acme.example", "acme.example")},
		ControlledBy:    map[string]string{work: "acme"},
		ControlledSince: map[string]int64{work: ruleNow - 30*ruleDay},
		ControllerRules: map[string]identity.TenantRule{"acme": ruleOf()},
		NowMs:           ruleNow,
	}
	for _, by := range change {
		by(&v)
	}
	return v
}

func ruleAddress(id, address, domain string) identity.Identifier {
	return identity.Identifier{
		ID: id, Kind: identity.KindEmail, Value: address, Address: address, Domain: domain, Use: identity.ForSignIn,
		State: identity.IdentifierActive, ProvedAtMs: ruleNow - ruleDay, LastUsedAtMs: ruleNow - ruleDay,
	}
}

// ruleHas gives somebody credentials, each by its kind.
func ruleHas(kinds ...string) func(v *identity.Visitor) {
	return func(v *identity.Visitor) {
		for _, kind := range kinds {
			credential := identity.Credential{Kind: kind}
			if kind == door.HeldPasskey {
				credential.ID = "key"
			}
			v.Credentials = append(v.Credentials, credential)
		}
	}
}

func ruleIs(role string) func(v *identity.Visitor) {
	return func(v *identity.Visitor) { v.Membership.Role = role }
}

// rulePersonal gives somebody an address of their own beside the one at work.
func rulePersonal(v *identity.Visitor) {
	v.Identifiers = append(v.Identifiers, ruleAddress(v.UserID+"-home", v.UserID+"@example.com", "example.com"))
}

// ruleByPersonal makes somebody belong by an address of their own, and takes away the one at work.
func ruleByPersonal(v *identity.Visitor) {
	v.Identifiers = nil
	rulePersonal(v)
	v.Membership.IdentifierID = v.UserID + "-home"
	v.ControlledBy, v.ControlledSince = nil, nil
}

// ruleAt puts somebody of Acme in another company, as a guest by their address at Acme and under that company's door
// for guests.
func ruleAt(tenantID, guests string) func(v *identity.Visitor) {
	return func(v *identity.Visitor) {
		v.Membership.ID, v.Membership.TenantID, v.Membership.Role = v.UserID+"-at-"+tenantID, tenantID, identity.RoleGuest
		v.Rule = ruleOf(func(r *identity.TenantRule) { r.TenantID, r.Guests = tenantID, ruleRaw(guests) })
	}
}

// ruleMembers is a rule whose door for members says this.
func ruleMembers(text string) func(rule *identity.TenantRule) {
	return func(rule *identity.TenantRule) { rule.Members = ruleRaw(text) }
}

func TestInside(t *testing.T) {
	t.Parallel()
	guest, twoSteps := ruleIs(identity.RoleGuest), ruleMembers(`{"two_steps":true}`)
	phone := func(v *identity.Visitor) {
		v.Attached = []identity.AttachedLogin{{
			ID: "shared", TenantID: "acme", UserID: v.UserID, Kind: identity.KindPhone, Value: "+15550100", LastUsedAtMs: ruleNow - ruleDay,
		}}
	}
	for name, test := range map[string]struct {
		visitors        []identity.Visitor
		was, next       func(rule *identity.TenantRule)
		members, guests int
		newly           []string
	}{
		"nobody": {next: twoSteps},
		"a member without two steps": {
			visitors: []identity.Visitor{ruleSomebody("alice"), ruleSomebody("bob", ruleHas(door.HeldPassword, door.HeldAuthenticator))},
			next:     twoSteps, members: 1, newly: []string{"alice"},
		},
		"owners and admins are members here": {
			visitors: []identity.Visitor{ruleSomebody("alice", ruleIs(identity.RoleOwner)), ruleSomebody("bob", ruleIs(identity.RoleAdmin))},
			next:     twoSteps, members: 2, newly: []string{"alice", "bob"},
		},
		"a guest without two steps": {
			visitors: []identity.Visitor{ruleSomebody("alice", guest, ruleByPersonal), ruleSomebody("bob")},
			next:     func(r *identity.TenantRule) { r.Guests = ruleRaw(`{"two_steps":true}`) },
			guests:   1, newly: []string{"alice"},
		},
		"a member on a personal address": {
			visitors: []identity.Visitor{ruleSomebody("alice"), ruleSomebody("bob", ruleByPersonal)},
			next:     ruleMembers(`{"address":"on_our_domains"}`), members: 1, newly: []string{"bob"},
		},
		"a phone is asked for, and the only one was attached": {
			visitors: []identity.Visitor{ruleSomebody("alice", phone)},
			was: func(r *identity.TenantRule) {
				r.Members, r.AttachedPhonesAllowed = ruleRaw(`{"verified_phone":true}`), true
			},
			next: ruleMembers(`{"verified_phone":true}`), members: 1, newly: []string{"alice"},
		},
		"one who is out already": {
			visitors: []identity.Visitor{ruleSomebody("alice")}, was: twoSteps, next: twoSteps, members: 1,
		},
		"a child under the door for children": {
			visitors: []identity.Visitor{ruleSomebody("alice", func(v *identity.Visitor) { v.ManagedChild = true }), ruleSomebody("bob")},
			next:     func(r *identity.TenantRule) { r.Children = ruleRaw(`{"two_steps":true}`) },
			members:  1, newly: []string{"alice"},
		},
		"the door for its own": {
			visitors: []identity.Visitor{ruleSomebody("alice"), ruleSomebody("bob", ruleByPersonal)},
			next:     func(r *identity.TenantRule) { r.Ours = ruleRaw(`{"two_steps":true}`) },
			members:  1, newly: []string{"alice"},
		},
		"its addresses are proved by its own sign-in, and none is on": {
			visitors: []identity.Visitor{ruleSomebody("alice"), ruleSomebody("bob", ruleHas(door.HeldPassword))},
			next:     func(r *identity.TenantRule) { r.AddressWays = []string{identity.WayCompany} },
			members:  1, newly: []string{"alice"},
		},
		"a guest whose days are over with it": {
			visitors: []identity.Visitor{ruleSomebody("alice", guest, func(v *identity.Visitor) {
				v.Membership.EndCountsFromMs, v.Membership.EndsAtMs = ruleNow-40*ruleDay, ruleNow+50*ruleDay
			})},
			next: func(r *identity.TenantRule) { r.GuestsEndAfterDays = 30 }, guests: 1,
		},
		"they call from elsewhere": {
			visitors: []identity.Visitor{ruleSomebody("alice", func(v *identity.Visitor) { v.Network = "198.51.100.7" })},
			next:     ruleMembers(`{"networks":["192.0.2.0/24"]}`),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var was []func(rule *identity.TenantRule)
			if test.was != nil {
				was = append(was, test.was)
			}
			members, guests, newly := inside(test.visitors, ruleOf(was...), ruleOf(test.next))
			assert.Equal(t, test.members, members, "members")
			assert.Equal(t, test.guests, guests, "guests")
			assert.Equal(t, test.newly, newly)
		})
	}

	t.Run("the visitors are unchanged", func(t *testing.T) {
		t.Parallel()
		visitors := []identity.Visitor{ruleSomebody("alice", phone), ruleSomebody("bob", guest)}
		inside(visitors, ruleOf(), ruleOf(twoSteps))
		assert.Equal(t, []identity.Visitor{ruleSomebody("alice", phone), ruleSomebody("bob", guest)}, visitors)
	})
}

func TestEndsAtOnce(t *testing.T) {
	t.Parallel()
	since := func(days int64) identity.TenantMembership {
		return identity.TenantMembership{Role: identity.RoleGuest, EndCountsFromMs: ruleNow - days*ruleDay}
	}
	for name, test := range map[string]struct {
		place identity.TenantMembership
		days  int32
		want  bool
	}{
		"40 days of 30":         {place: since(40), days: 30, want: true},
		"40 days of 90":         {place: since(40), days: 90},
		"the very moment":       {place: since(30), days: 30, want: true},
		"no days in the rule":   {place: since(4000)},
		"an end set by hand":    {place: identity.TenantMembership{Role: identity.RoleGuest, EndsAtMs: ruleNow + ruleDay}, days: 30},
		"none, and set by hand": {place: identity.TenantMembership{Role: identity.RoleGuest}, days: 30},
		"a member":              {place: identity.TenantMembership{Role: identity.RoleMember, EndCountsFromMs: ruleNow - 40*ruleDay}, days: 30},
		"ten years do not wrap": {place: since(3649), days: 3650},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, test.want, endsAtOnce(test.place, identity.TenantRule{GuestsEndAfterDays: test.days}, ruleNow))
		})
	}
}

func TestOutside(t *testing.T) {
	t.Parallel()
	byItself := func(r *identity.TenantRule) { r.AddressWays = []string{identity.WayCompany} }
	for name, test := range map[string]struct {
		visitors        []identity.Visitor
		next            func(rule *identity.TenantRule)
		others, tenants int
	}{
		"nobody": {next: byItself},
		"a code, where only its own sign-in proves an address now": {
			visitors: []identity.Visitor{ruleSomebody("alice", ruleAt("beta", `{}`))}, next: byItself, others: 1, tenants: 1,
		},
		"a password of their own, and no address is asked for": {
			visitors: []identity.Visitor{ruleSomebody("alice", ruleAt("beta", `{}`), ruleHas(door.HeldPassword))}, next: byItself,
		},
		"two at one company": {
			visitors: []identity.Visitor{ruleSomebody("alice", ruleAt("beta", `{}`)), ruleSomebody("bob", ruleAt("beta", `{}`))},
			next:     byItself, others: 2, tenants: 1,
		},
		"one person at two companies": {
			visitors: []identity.Visitor{ruleSomebody("alice", ruleAt("beta", `{}`)), ruleSomebody("alice", ruleAt("gamma", `{}`))},
			next:     byItself, others: 1, tenants: 2,
		},
		"one the other company does not let in anyway": {
			visitors: []identity.Visitor{ruleSomebody("alice", ruleAt("beta", `{"two_steps":true}`))}, next: byItself,
		},
		"used nowhere else, which is another count": {
			visitors: []identity.Visitor{ruleSomebody("alice", ruleAt("beta", `{}`))},
			next:     func(r *identity.TenantRule) { r.GuestsElsewhere = identity.GuestsElsewhereNowhere },
		},
		"used at a company named, and at another": {
			visitors: []identity.Visitor{ruleSomebody("alice", ruleAt("beta", `{}`)), ruleSomebody("bob", ruleAt("gamma", `{}`))},
			next: func(r *identity.TenantRule) {
				byItself(r)
				r.GuestsElsewhere, r.GuestsElsewhereTenantIDs = identity.GuestsElsewhereNamed, []string{"beta"}
			},
			others: 2, tenants: 2,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			others, tenants := outside(test.visitors, ruleOf(), ruleOf(test.next))
			assert.Equal(t, test.others, others, "people")
			assert.Equal(t, test.tenants, tenants, "companies")
		})
	}
}

func TestWouldShutOut(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		counts   ShutOut
		narrowed bool
		want     bool
	}{
		"nobody":                             {},
		"a member":                           {counts: ShutOut{Members: 1}, want: true},
		"a guest":                            {counts: ShutOut{Guests: 1}, want: true},
		"somebody elsewhere":                 {counts: ShutOut{Others: 1, Tenants: 1}, want: true},
		"a non-human identity":               {counts: ShutOut{NonHumans: 1}, want: true},
		"fewer places, and one in use":       {counts: ShutOut{Used: 1}, narrowed: true, want: true},
		"fewer places, and none in use":      {narrowed: true},
		"as many places, and one in use":     {counts: ShutOut{Used: 1}},
		"attached logins that go by it only": {counts: ShutOut{Attached: 3}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, test.want, wouldShutOut(test.counts, test.narrowed))
		})
	}
}

// rulePlace is a place at another company by an address of Acme's. why is the reason it is paused for, or empty.
func rulePlace(userID, tenantID, why string) store.PlaceElsewhere {
	place := store.PlaceElsewhere{
		MembershipID: userID + "-at-" + tenantID, TenantID: tenantID, UserID: userID, IdentifierID: userID + "-work",
		Status: identity.PlaceActive,
	}
	if why != "" {
		place.Status, place.PausedReason = identity.PlacePaused, why
	}
	return place
}

func TestUsedElsewhere(t *testing.T) {
	t.Parallel()
	other := rulePlace("alice", "gamma", "")
	other.IdentifierID = "alice-other"
	for name, test := range map[string]struct {
		places []store.PlaceElsewhere
		want   int
	}{
		"none":                         {},
		"one address at two companies": {places: []store.PlaceElsewhere{rulePlace("alice", "beta", ""), rulePlace("alice", "gamma", "")}, want: 1},
		"two addresses of one person":  {places: []store.PlaceElsewhere{rulePlace("alice", "beta", ""), other}, want: 2},
		"a paused one":                 {places: []store.PlaceElsewhere{rulePlace("alice", "beta", identity.PausedNotTaken)}, want: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, test.want, usedElsewhere(test.places))
		})
	}
}

func TestMoves(t *testing.T) {
	t.Parallel()
	at := func(places ...store.PlaceElsewhere) []store.PlaceElsewhere { return places }
	aliceBeta, aliceGamma, bobBeta := rulePlace("alice", "beta", ""), rulePlace("alice", "gamma", ""), rulePlace("bob", "beta", "")
	pausedBeta, pausedGamma := rulePlace("alice", "beta", identity.PausedNotTaken), rulePlace("alice", "gamma", identity.PausedNotTaken)
	takenBack := rulePlace("carol", "beta", identity.PausedTakenBack)
	for name, test := range map[string]struct {
		places         []store.PlaceElsewhere
		word           string
		named          []string
		pause, restore []store.PlaceElsewhere
	}{
		"nowhere": {
			places: at(aliceBeta, aliceGamma, bobBeta, takenBack), word: identity.GuestsElsewhereNowhere,
			pause: at(aliceBeta, aliceGamma, bobBeta),
		},
		"everywhere again brings back those paused for this": {
			places: at(pausedBeta, pausedGamma, takenBack), word: identity.GuestsElsewhereAnywhere, restore: at(pausedBeta, pausedGamma),
		},
		"one company named": {
			places: at(pausedBeta, aliceGamma, bobBeta), word: identity.GuestsElsewhereNamed, named: []string{"beta"},
			pause: at(aliceGamma), restore: at(pausedBeta),
		},
		"nothing changes": {places: at(aliceBeta, bobBeta), word: identity.GuestsElsewhereAnywhere},
		"still nowhere":   {places: at(pausedBeta), word: identity.GuestsElsewhereNowhere},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pause, restore := moves(test.places, ruleOf(func(r *identity.TenantRule) {
				r.GuestsElsewhere, r.GuestsElsewhereTenantIDs = test.word, test.named
			}))
			assert.Equal(t, test.pause, pause, "paused")
			assert.Equal(t, test.restore, restore, "back")
		})
	}
}

func TestPerTenant(t *testing.T) {
	t.Parallel()
	assert.Empty(t, perTenant(nil))
	assert.Equal(t, map[string]int{"beta": 2, "gamma": 1}, perTenant([]store.PlaceElsewhere{
		rulePlace("alice", "beta", ""), rulePlace("alice", "gamma", ""), rulePlace("bob", "beta", ""),
	}))
}

func TestReady(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		change []func(v *identity.Visitor)
		want   bool
	}{
		"a passkey":                           {change: []func(*identity.Visitor){ruleHas(door.HeldPasskey)}, want: true},
		"a password and an authenticator":     {change: []func(*identity.Visitor){ruleHas(door.HeldPassword, door.HeldAuthenticator)}, want: true},
		"an address and an authenticator":     {change: []func(*identity.Visitor){rulePersonal, ruleHas(door.HeldAuthenticator)}, want: true},
		"an authenticator alone":              {change: []func(*identity.Visitor){ruleHas(door.HeldAuthenticator), func(v *identity.Visitor) { v.Identifiers = nil }}},
		"a password alone":                    {change: []func(*identity.Visitor){ruleHas(door.HeldPassword)}},
		"recovery codes for an authenticator": {change: []func(*identity.Visitor){ruleHas(door.HeldPassword, door.HeldRecoveryCodes)}},
		"the company's address beside it":     {change: []func(*identity.Visitor){ruleHas(door.HeldAuthenticator)}},
		"an address for recovery only":        {change: []func(*identity.Visitor){rulePersonal, ruleHas(door.HeldAuthenticator), func(v *identity.Visitor) { v.Identifiers[1].Use = identity.ForRecovery }}},
		"an address that is suspended":        {change: []func(*identity.Visitor){rulePersonal, ruleHas(door.HeldAuthenticator), func(v *identity.Visitor) { v.Identifiers[1].State = identity.IdentifierSuspended }}},
		"a passkey the project takes no more": {change: []func(*identity.Visitor){ruleHas(door.HeldPasskey), func(v *identity.Visitor) { ruleWithout(identity.WayPasskey)(&v.Project) }}},
		"an admin, who has all of it":         {change: []func(*identity.Visitor){ruleHas(door.HeldPasskey), ruleIs(identity.RoleAdmin)}},
		"a passkey that counts as the company's": {change: []func(*identity.Visitor){ruleHas(door.HeldPasskey), func(v *identity.Visitor) {
			v.UnderTenant = []identity.CredentialUnderTenant{{UserID: v.UserID, Kind: door.HeldPasskey, CredentialID: "key", TenantID: "acme"}}
		}}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			change := append([]func(*identity.Visitor){ruleIs(identity.RoleOwner)}, test.change...)
			var want []string
			if test.want {
				want = []string{"alice"}
			}
			assert.Equal(t, want, ready([]identity.Visitor{ruleSomebody("alice", change...)}))
		})
	}

	t.Run("in the order given", func(t *testing.T) {
		t.Parallel()
		owner, key := ruleIs(identity.RoleOwner), ruleHas(door.HeldPasskey)
		assert.Equal(t, []string{"bob", "alice"}, ready([]identity.Visitor{
			ruleSomebody("bob", owner, key), ruleSomebody("carol", owner), ruleSomebody("alice", owner, key),
		}))
	})
}

func TestOwnerComesIn(t *testing.T) {
	t.Parallel()
	owner, key, password := ruleIs(identity.RoleOwner), ruleHas(door.HeldPasskey), ruleHas(door.HeldPassword)
	byPassword := func(named ...string) identity.TenantRule {
		return ruleOf(ruleMembers(`{"ways":["password"]}`), func(r *identity.TenantRule) { r.BreakGlassUserIDs = named })
	}
	for name, test := range map[string]struct {
		visitors []identity.Visitor
		next     identity.TenantRule
		want     bool
	}{
		"one of two owners meets it":              {visitors: []identity.Visitor{ruleSomebody("alice", owner), ruleSomebody("bob", owner, password)}, next: byPassword(), want: true},
		"none meets it, and one named is ready":   {visitors: []identity.Visitor{ruleSomebody("alice", owner, key)}, next: byPassword("alice"), want: true},
		"none meets it, and one ready is unnamed": {visitors: []identity.Visitor{ruleSomebody("alice", owner, key), ruleSomebody("bob", owner)}, next: byPassword("bob")},
		"an admin meets it, and no owner does":    {visitors: []identity.Visitor{ruleSomebody("alice", owner), ruleSomebody("bob", ruleIs(identity.RoleAdmin), password)}, next: byPassword("alice")},
		"no owner at all":                         {visitors: []identity.Visitor{ruleSomebody("bob", password)}, next: byPassword()},
		"nobody at all":                           {next: byPassword()},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, test.want, ownerComesIn(test.visitors, test.next))
		})
	}
}
