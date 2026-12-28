package session

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// opensToAdd is what is missing where only a passkey would do and there is none yet.
var opensToAdd = identity.Missing{{{Way: identity.WayPasskey, Add: true}}}

// street gives Alice a place in eight companies, in each by an address there, and each door is another. It returns her,
// the companies by their names, and the places as a session that opens her own space is told of them. Hill is suspended
// by the product's staff, so it is on no list.
func (b *opensBench) street(ctx context.Context, t *testing.T) (alice opensHuman, tenants map[string]string, told []identity.Place) {
	t.Helper()
	alice = b.atAcme(ctx, t)
	b.logo(ctx, t, alice.acme, "https://acme.example/logo.png")
	tenants = map[string]string{"Acme": alice.acme}
	told = []identity.Place{{
		TenantID: alice.acme, Name: "Acme", Domain: "acme.example", LogoURL: "https://acme.example/logo.png",
		Role: identity.RoleMember, Through: "alice@acme.example",
	}}
	takenBack := identity.Place{Paused: true, PausedReason: identity.PausedTakenBack, Door: door.AddressGone}
	for _, c := range []struct {
		name  string
		asks  string
		state string
		row   identity.TenantMembership
		told  identity.Place
	}{
		{name: "Beta", asks: `{"ways":["passkey"]}`, told: identity.Place{
			Door: door.MoreProofNeeded, Missing: opensToAdd, Steps: []identity.Step{{opensAdd(identity.WayPasskey)}},
		}},
		{name: "Corner", asks: opensOffice, told: identity.Place{
			Door: door.OtherNetwork, Missing: door.Never(), Steps: []identity.Step{{}}, Shut: "network",
		}},
		{
			name: "Dune", row: identity.TenantMembership{Status: identity.PlaceSuspended},
			told: identity.Place{Suspended: true, Door: door.NotAMember},
		},
		{
			name: "Elm", state: identity.IdentifierTakenBack, told: takenBack,
			row: identity.TenantMembership{Status: identity.PlacePaused, PausedReason: identity.PausedTakenBack},
		},
		{name: "Fern", state: identity.IdentifierTakenBack, told: takenBack},
		{
			name: "Gale", row: identity.TenantMembership{EndsAtMs: opensStart - opensSecond},
			told: identity.Place{Paused: true, PausedReason: identity.PausedEnded, Door: door.Ended, EndsAtMs: opensStart - opensSecond},
		},
		{name: "Hill"},
	} {
		domain := strings.ToLower(c.name) + ".example"
		address := "alice@" + domain
		tenantID := b.company(ctx, t, c.name, domain)
		if c.asks != "" {
			b.rule(ctx, t, tenantID, c.asks)
		}
		c.row.TenantID, c.row.UserID = tenantID, alice.id
		c.row.IdentifierID = b.name(ctx, t, identity.Identifier{
			UserID: alice.id, Kind: identity.KindEmail, Value: address, Address: address, Domain: domain, State: c.state,
		})
		b.place(ctx, t, c.row)
		tenants[c.name] = tenantID
		if c.name == "Hill" {
			b.exec(ctx, t, `UPDATE tenants SET status = 'suspended' WHERE id = $1`, tenantID)
			continue
		}
		c.told.TenantID, c.told.Name, c.told.Domain, c.told.Role = tenantID, c.name, domain, identity.RoleMember
		if c.state == "" {
			c.told.Through = address
		}
		told = append(told, c.told)
	}
	return alice, tenants, told
}

func TestPlaces(t *testing.T) {
	t.Parallel()

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpensBench(t)
		bob := b.person(ctx, t, "bob")
		places, own, err := b.Places(ctx, b.session(ctx, t, bob.id, opensCode(bob.home)))
		require.NoError(t, err)
		assert.Empty(t, places)
		assert.Empty(t, own)
	})

	t.Run("by name, however it is written", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpensBench(t)
		alice := b.person(ctx, t, "alice")
		for _, name := range []string{"Corner", "beta", "Acme"} {
			domain := strings.ToLower(name) + ".example"
			tenantID := b.company(ctx, t, name, domain)
			b.place(ctx, t, identity.TenantMembership{
				TenantID: tenantID, UserID: alice.id, IdentifierID: b.address(ctx, t, alice.id, "alice@"+domain),
			})
		}
		places, _, err := b.Places(ctx, b.session(ctx, t, alice.id, opensCode(alice.home)))
		require.NoError(t, err)
		var names []string
		for _, place := range places {
			names = append(names, place.Name)
		}
		assert.Equal(t, []string{"Acme", "beta", "Corner"}, names)
	})

	t.Run("one of each door", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpensBench(t)
		alice, _, told := b.street(ctx, t)
		places, own, err := b.Places(ctx, b.session(ctx, t, alice.id, opensCode(alice.home)))
		require.NoError(t, err)
		assert.Equal(t, told, places)
		assert.Empty(t, own)
	})

	t.Run("a session one company opened is told of that company alone", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpensBench(t)
		alice, _, told := b.street(ctx, t)
		places, own, err := b.Places(ctx, b.session(ctx, t, alice.id, opensCode(alice.work)))
		require.NoError(t, err)
		assert.Equal(t, told[:1], places, "nor how many others there are")
		assert.Equal(t, identity.Missing{{{Way: identity.WayEmailCode, IdentifierID: alice.home}}}, own)
	})

	t.Run("a company that was deleted after its place was read", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpensBench(t)
		alice, tenants, told := b.street(ctx, t)
		b.d.Looks = opensGone{Looks: b.d.Looks, tenantID: tenants["Beta"]}
		places, _, err := b.Places(ctx, b.session(ctx, t, alice.id, opensCode(alice.home)))
		require.NoError(t, err)
		assert.Equal(t, slices.Delete(told, 1, 2), places, "each other with its own steps")
	})

	t.Run("a session that is over", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpensBench(t)
		for name, sid := range map[string]string{
			"ended": b.endedSession(ctx, t, b.atAcme(ctx, t)), "never there": "no such session",
		} {
			places, own, err := b.Places(ctx, sid)
			opensIsOver(t, err)
			assert.Empty(t, places, name)
			assert.Empty(t, own, name)
		}
	})

	t.Run("what cannot be read is not an empty list", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpensBench(t)
		alice := b.atAcme(ctx, t)
		sid := b.session(ctx, t, alice.id, opensCode(alice.home))
		stopped, stop := context.WithCancel(ctx)
		stop()
		_, _, err := b.Places(stopped, sid)
		require.ErrorContains(t, err, "reading the places of a session")

		b.rule(ctx, t, alice.acme, opensBroken)
		_, _, err = b.Places(ctx, sid)
		require.ErrorContains(t, err, "reading the rule of company "+alice.acme)
	})
}

// opensGone shows every company but one, as that one was deleted a moment ago.
type opensGone struct {
	identity.Looks
	tenantID string
}

func (g opensGone) Shown(ctx context.Context, tenantIDs ...string) (map[string]identity.ShownTenant, error) {
	shown, err := g.Looks.Shown(ctx, tenantIDs...)
	delete(shown, g.tenantID)
	return shown, err
}

// TestAMarkTheProjectTakesNoMore reads a company's mark in the list and in the steps, before its host was taken off the
// project's list and after, while the company's look has it all the time.
func TestAMarkTheProjectTakesNoMore(t *testing.T) {
	t.Parallel()
	b, ctx := newOpensBench(t)
	alice := b.atAcme(ctx, t)
	b.logo(ctx, t, alice.acme, "https://acme.example/logo.png")
	b.signIn(ctx, t, alice.acme, "", "on")
	b.rule(ctx, t, alice.acme, `{"ways":["company"]}`)
	sid := b.session(ctx, t, alice.id, opensCode(alice.home))
	project := identity.ProjectOf(ctx)
	for name, c := range map[string]struct {
		hosts []string
		mark  string
	}{
		"its host is on the list": {[]string{"acme.example"}, "https://acme.example/logo.png"},
		"its host is not":         {[]string{"beta.example"}, ""},
	} {
		project.Look.LogoHosts = c.hosts
		places, _, err := b.Places(identity.WithProject(ctx, project), sid)
		require.NoError(t, err, name)
		require.Len(t, places, 1, name)
		assert.Equal(t, "Acme", places[0].Name, name)
		assert.Equal(t, c.mark, places[0].LogoURL, name)
		require.Len(t, places[0].Steps, 1, name)
		require.Len(t, places[0].Steps[0], 1, name)
		assert.Equal(t, "Acme", places[0].Steps[0][0].Name, name)
		assert.Equal(t, c.mark, places[0].Steps[0][0].LogoURL, name)
	}
}

func TestMine(t *testing.T) {
	t.Parallel()

	t.Run("a person", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpensBench(t)
		alice := b.atAcme(ctx, t)
		acme := []identity.Place{{
			TenantID: alice.acme, Name: "Acme", Domain: "acme.example", Role: identity.RoleMember, Through: "alice@acme.example",
		}}

		places, steps, err := b.Mine(b.calls(ctx, alice.id, b.session(ctx, t, alice.id, opensCode(alice.home))))
		require.NoError(t, err)
		assert.Equal(t, acme, places)
		assert.Empty(t, steps, "her own space is open")

		places, steps, err = b.Mine(b.calls(ctx, alice.id, b.session(ctx, t, alice.id, opensCode(alice.work))))
		require.NoError(t, err)
		assert.Equal(t, acme, places)
		assert.Equal(t, []identity.Step{{opensOption(identity.WayEmailCode)}}, steps, "an address of her own, and not which")

		_, _, err = b.Mine(b.calls(ctx, alice.id, b.endedSession(ctx, t, alice)))
		opensIsOver(t, err)
	})

	t.Run("an account a company made", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpensBench(t)
		alice := b.madeByAcme(ctx, t)
		phone := b.attachedPhone(ctx, t, alice.acme, alice.id, "+15550100123")
		sid := b.session(ctx, t, alice.id, identity.SessionProof{Way: identity.WayPhoneCode, IdentifierID: phone})

		_, own, err := b.Places(ctx, sid)
		require.NoError(t, err)
		require.Equal(t, identity.Missing{{{Way: identity.WayEmailCode, IdentifierID: alice.work}}}, own, "its own space is shut")

		places, steps, err := b.Mine(b.calls(ctx, alice.id, sid))
		require.NoError(t, err)
		assert.Empty(t, steps, "that space is the company's to open")
		require.Len(t, places, 1)
		assert.Equal(t, alice.acme, places[0].TenantID)
		assert.Empty(t, places[0].Door)
	})
}

func TestMayKnowPlace(t *testing.T) {
	t.Parallel()
	password := identity.SessionProof{Way: identity.WayPassword, IdentifierID: "work"}
	passkey := identity.SessionProof{Way: identity.WayPasskey, CredentialID: "key", TwoSteps: true}
	phone := identity.SessionProof{Way: identity.WayPhoneCode, IdentifierID: "phone"}
	earlier := identity.SessionProof{Way: identity.WayEarlier}
	alias := func(v *store.Visiting) {
		v.Identifiers = append(v.Identifiers, identity.Identifier{
			ID: "alias", UserID: "alice", Kind: identity.KindEmail, Value: "a@acme.example", Address: "a@acme.example",
			Domain: "acme.example", Use: identity.ForSignIn, State: identity.IdentifierActive, ProvedAtMs: opensStart - opensHour,
		})
		v.ControlledBy["alias"] = "acme"
	}
	for name, c := range map[string]struct {
		own    bool
		change []func(v *store.Visiting)
		want   bool
	}{
		"her own space is open":               {own: true, want: true},
		"nothing proved":                      {},
		"the address she belongs by":          {change: []func(*store.Visiting){opensProved(opensCode("work"))}, want: true},
		"another address of the same company": {change: []func(*store.Visiting){alias, opensProved(opensCode("alias"))}, want: true},
		"an address of another company":       {change: []func(*store.Visiting){opensProved(opensCode("beta"))}},
		"an address of her own":               {change: []func(*store.Visiting){opensProved(opensCode("home"))}},
		"both of these and the one she belongs by": {
			change: []func(*store.Visiting){opensProved(opensCode("beta"), opensCode("home"), opensCode("work"))}, want: true,
		},
		"the company's password": {
			change: []func(*store.Visiting){opensMarked(door.HeldPassword, "", "acme"), opensProved(password)}, want: true,
		},
		"another company's password": {
			change: []func(*store.Visiting){opensMarked(door.HeldPassword, "", "beta"), opensProved(password)},
		},
		"a password of her own, typed with that address": {change: []func(*store.Visiting){opensProved(password)}},
		"the company's passkey": {
			change: []func(*store.Visiting){opensMarked(door.HeldPasskey, "key", "acme"), opensProved(passkey)}, want: true,
		},
		"another company's passkey": {
			change: []func(*store.Visiting){opensMarked(door.HeldPasskey, "key", "beta"), opensProved(passkey)},
		},
		"the company's authenticator says who nobody is": {
			change: []func(*store.Visiting){
				opensMarked(door.HeldAuthenticator, "", "acme"), opensProved(identity.SessionProof{Way: identity.WayAuthenticator}),
			},
		},
		"a phone the company attached": {
			change: []func(*store.Visiting){opensAttached("phone", "acme"), opensProved(phone)}, want: true,
		},
		"a phone another company attached": {
			change: []func(*store.Visiting){opensAttached("phone", "beta"), opensProved(phone)},
		},
		"an earlier session of an account the company holds": {
			change: []func(*store.Visiting){opensOnly("work"), opensProved(earlier)}, want: true,
		},
		"an earlier session of an account of two companies": {
			change: []func(*store.Visiting){opensOnly("work", "beta"), opensProved(earlier)},
		},
		"an earlier session of an account with a way of its own": {
			change: []func(*store.Visiting){opensProved(earlier)},
		},
	} {
		v := opensAlice(append([]func(*store.Visiting){opensAtAcme(`{}`)}, c.change...)...)
		assert.Equal(t, c.want, mayKnowPlace(v, c.own), name)
	}
}

func TestPlaceOf(t *testing.T) {
	t.Parallel()
	paused := func(reason string) func(v *store.Visiting) {
		return func(v *store.Visiting) { v.Membership.Status, v.Membership.PausedReason = identity.PlacePaused, reason }
	}
	ends := func(atMs int64) func(v *store.Visiting) {
		return func(v *store.Visiting) { v.Membership.EndsAtMs = atMs }
	}
	by := func(identifierID string) func(v *store.Visiting) {
		return func(v *store.Visiting) { v.Membership.IdentifierID = identifierID }
	}
	suspendedAddress := func(v *store.Visiting) { v.Identifiers[1].State = identity.IdentifierSuspended }
	pausedFor := func(reason, word string) func(p *identity.Place) {
		return func(p *identity.Place) { p.Paused, p.PausedReason, p.Door = true, reason, word }
	}

	for name, c := range map[string]struct {
		asks   string // Empty asks nothing.
		change []func(v *store.Visiting)
		want   func(p *identity.Place)
	}{
		"open": {want: func(*identity.Place) {}},
		"more proof": {asks: `{"ways":["passkey"]}`, want: func(p *identity.Place) {
			p.Door, p.Missing = door.MoreProofNeeded, opensToAdd
		}},
		"nothing they could prove": {asks: `{"ways":["email_code"],"two_steps":true}`, want: func(p *identity.Place) {
			p.Door, p.Missing, p.Shut = door.MoreProofNeeded, door.Never(), "no_way"
		}},
		"from another network": {asks: opensOffice, want: func(p *identity.Place) {
			p.Door, p.Missing, p.Shut = door.OtherNetwork, door.Never(), "network"
		}},
		"suspended": {
			change: []func(*store.Visiting){func(v *store.Visiting) { v.Membership.Status = identity.PlaceSuspended }},
			want:   func(p *identity.Place) { p.Suspended, p.Door = true, door.NotAMember },
		},
		"paused as its address was taken back": {
			change: []func(*store.Visiting){paused(identity.PausedTakenBack)},
			want:   pausedFor(identity.PausedTakenBack, door.AddressGone),
		},
		"paused as its address was switched off": {
			change: []func(*store.Visiting){paused(identity.PausedSwitchedOff)},
			want:   pausedFor(identity.PausedSwitchedOff, door.AddressGone),
		},
		"paused as its address is not taken": {
			change: []func(*store.Visiting){paused(identity.PausedNotTaken)},
			want:   pausedFor(identity.PausedNotTaken, door.AddressGone),
		},
		"paused as it ended": {
			change: []func(*store.Visiting){paused(identity.PausedEnded)}, want: pausedFor(identity.PausedEnded, door.Ended),
		},
		"it ended a millisecond ago": {
			change: []func(*store.Visiting){ends(opensStart - 1)},
			want: func(p *identity.Place) {
				pausedFor(identity.PausedEnded, door.Ended)(p)
				p.EndsAtMs = opensStart - 1
			},
		},
		"it ends in a millisecond": {
			change: []func(*store.Visiting){ends(opensStart + 1)}, want: func(p *identity.Place) { p.EndsAtMs = opensStart + 1 },
		},
		"its address was taken back since": {
			change: []func(*store.Visiting){opensOnly("home", "beta")},
			want: func(p *identity.Place) {
				pausedFor(identity.PausedTakenBack, door.AddressGone)(p)
				p.Through = ""
			},
		},
		"its address was switched off since": {
			change: []func(*store.Visiting){suspendedAddress}, want: pausedFor(identity.PausedSwitchedOff, door.AddressGone),
		},
		"the rule wants an address on the company's domains since": {
			asks: `{"address":"on_our_domains"}`, change: []func(*store.Visiting){by("home")},
			want: func(p *identity.Place) {
				pausedFor(identity.PausedNotTaken, door.AddressGone)(p)
				p.Through = "alice@home.example"
			},
		},
		"the company of the address keeps it for itself since": {
			change: []func(*store.Visiting){by("beta"), func(v *store.Visiting) {
				rule := opensRule("beta", `{}`)
				rule.GuestsElsewhere = identity.GuestsElsewhereNowhere
				v.ControllerRules["beta"] = rule
			}},
			want: func(p *identity.Place) {
				pausedFor(identity.PausedNotTaken, door.AddressGone)(p)
				p.Through = "alice@beta.example"
			},
		},
		"only a digest of the address is kept": {
			change: []func(*store.Visiting){func(v *store.Visiting) {
				v.Identifiers[1].Value, v.Identifiers[1].Address, v.Identifiers[1].ValueKeyVersion = "a digest", "", 1
			}},
			want: func(p *identity.Place) { p.Through = "" },
		},
		"the project lists nobody's address": {
			change: []func(*store.Visiting){func(v *store.Visiting) { v.Project.AddressesListed = false }},
			want:   func(p *identity.Place) { p.Through = "" },
		},
		"it hangs on no address": {
			change: []func(*store.Visiting){by("")}, want: func(p *identity.Place) { p.Through = "" },
		},
		"last in by another session": {
			change: []func(*store.Visiting){func(v *store.Visiting) { v.Tenant.LastInAtMs = opensStart - opensDay }},
			want:   func(p *identity.Place) { p.LastEnteredAtMs = opensStart - opensDay },
		},
		"a guest": {
			change: []func(*store.Visiting){func(v *store.Visiting) { v.Membership.Role = identity.RoleGuest }},
			want:   func(p *identity.Place) { p.Role = identity.RoleGuest },
		},
	} {
		asks := c.asks
		if asks == "" {
			asks = `{}`
		}
		v := opensAlice(append([]func(*store.Visiting){opensAtAcme(asks), opensProved(opensCode("work"))}, c.change...)...)
		want := identity.Place{
			TenantID: "acme", Role: identity.RoleMember, Through: "alice@acme.example",
		}
		c.want(&want)
		assert.Equal(t, want, placeOf(v), name)
	}
}

// opensDoor is one of many doors, made by one change of each part of it.
type opensDoor struct {
	name   string
	change []func(v *store.Visiting)
}

// opensDoors is every door there is with one change of each of these parts.
func opensDoors(parts ...map[string]func(v *store.Visiting)) []opensDoor {
	doors := []opensDoor{{}}
	for _, part := range parts {
		var more []opensDoor
		for _, made := range doors {
			for name, change := range part {
				more = append(more, opensDoor{name: made.name + ", " + name, change: append(slices.Clone(made.change), change)})
			}
		}
		doors = more
	}
	return doors
}

// TestPlaceOfIsWhereASessionComesIn asks the list and the door the same question: a place that reads as open lets the
// session in, and one that does not says why in the word of the refusal. A place that the list leaves out is refused as
// one the person does not have.
func TestPlaceOfIsWhereASessionComesIn(t *testing.T) {
	t.Parallel()
	asIs := func(*store.Visiting) {}
	row := func(status, reason string) func(v *store.Visiting) {
		return func(v *store.Visiting) { v.Membership.Status, v.Membership.PausedReason = status, reason }
	}
	ends := func(atMs int64) func(v *store.Visiting) {
		return func(v *store.Visiting) { v.Membership.EndsAtMs = atMs }
	}
	asks := func(rule string) func(v *store.Visiting) {
		return func(v *store.Visiting) { v.Rule = opensRule("acme", rule) }
	}
	hasPasskey := func(v *store.Visiting) {
		v.Credentials = append(v.Credentials, identity.Credential{Kind: door.HeldPasskey, ID: "key"})
	}
	every := opensDoors(
		map[string]func(v *store.Visiting){
			"active": asIs, "suspended": row(identity.PlaceSuspended, ""),
			"paused, taken back":   row(identity.PlacePaused, identity.PausedTakenBack),
			"paused, switched off": row(identity.PlacePaused, identity.PausedSwitchedOff),
			"paused, not taken":    row(identity.PlacePaused, identity.PausedNotTaken),
			"paused, ended":        row(identity.PlacePaused, identity.PausedEnded),
		},
		map[string]func(v *store.Visiting){
			"without an end": asIs, "just over": ends(opensStart), "nearly over": ends(opensStart + 1),
		},
		map[string]func(v *store.Visiting){
			"asks nothing": asks(`{}`), "a passkey": asks(`{"ways":["passkey"]}`), "two steps": asks(`{"two_steps":true}`),
			"its network": asks(opensOffice), "again soon": asks(`{"again_after_seconds":30}`),
			"its addresses": asks(`{"address":"on_our_domains"}`),
		},
		map[string]func(v *store.Visiting){
			"nothing proved": asIs,
			"a code there":   opensProved(opensCode("work")),
			"a code at home": opensProved(opensCode("home")),
			"a passkey just now": func(v *store.Visiting) {
				hasPasskey(v)
				opensProved(opensAgo(identity.SessionProof{Way: identity.WayPasskey, CredentialID: "key", TwoSteps: true}, 1))(v)
			},
		},
		map[string]func(v *store.Visiting){
			"by an address there": asIs,
			"switched off":        func(v *store.Visiting) { v.Identifiers[1].State = identity.IdentifierSuspended },
			"taken back":          opensOnly("home", "beta"),
			"proved before":       func(v *store.Visiting) { v.Identifiers[1].ProvedAtMs = opensStart - opensDay },
			"by one of her own":   func(v *store.Visiting) { v.Membership.IdentifierID = "home" },
		},
	)
	in, untold := 0, 0
	for _, made := range every {
		v := opensAlice(append([]func(*store.Visiting){opensAtAcme(`{}`)}, made.change...)...)
		place := placeOf(v)
		_, err := admit(v, opensSettings(), false)
		if err == nil {
			in++
			require.Empty(t, place.Door, made.name)
			require.Empty(t, place.Missing, made.name)
			require.False(t, place.Paused || place.Suspended, made.name)
			continue
		}
		var shut *NotEntered
		require.ErrorAs(t, err, &shut, made.name)
		require.NotEmpty(t, place.Door, made.name)
		if !mayKnowPlace(v, len(door.New().OwnSpace(v.Visitor)) == 0) {
			untold++
			require.Equal(t, door.NotAMember, shut.Door, made.name)
			require.Empty(t, shut.Missing, made.name)
			continue
		}
		require.Equal(t, shut.Door, place.Door, made.name)
	}
	assert.Positive(t, in, "some let her in")
	assert.Positive(t, untold, "some she is not told of")
	assert.Less(t, in+untold, len(every), "and some tell her why not")
}
