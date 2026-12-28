package door

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

func TestClosedSaysWhy(t *testing.T) {
	t.Parallel()

	place := func(status, why string) identity.Visitor {
		return stepsAlice(func(v *identity.Visitor) { v.Membership.Status, v.Membership.PausedReason = status, why })
	}
	ends := func(atMs int64) identity.Visitor {
		return stepsAlice(func(v *identity.Visitor) { v.Membership.EndsAtMs = atMs })
	}
	for _, c := range []struct {
		name string
		v    identity.Visitor
		want string
	}{
		{
			"no place", stepsAlice(func(v *identity.Visitor) { v.Membership = identity.TenantMembership{} }), NotAMember,
		},
		{"pending", place(identity.PlacePending, ""), NotAMember},
		{"inactive", place(identity.PlaceInactive, ""), NotAMember},
		{"suspended", place(identity.PlaceSuspended, ""), NotAMember},
		{"paused as it ended", place(identity.PlacePaused, "ended"), Ended},
		{"paused as its address was taken back", place(identity.PlacePaused, "address_taken_back"), AddressGone},
		{"paused as its address was suspended", place(identity.PlacePaused, "address_suspended"), AddressGone},
		{"paused as its address is not taken", place(identity.PlacePaused, "address_not_taken"), AddressGone},
		{"an end one millisecond ago", ends(stepsNow - 1), Ended},
		{"an end exactly now", ends(stepsNow), Ended},
		{"an end tomorrow", ends(stepsNow + stepsDay), ""},
		{"an active place", stepsAlice(), ""},
		{"a rule that does not read", stepsAlice(stepsRule(`{`)), ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, Closed(c.v))
		})
	}
}

func TestClosedForAnAddressBeforeTheNetwork(t *testing.T) {
	t.Parallel()

	const office = `{"networks":["192.0.2.0/24"]}`
	from := func(address string) stepsWith {
		return func(v *identity.Visitor) { v.Network = address }
	}
	suspended := stepsIn("work", identity.IdentifierSuspended)
	for _, c := range []struct {
		name string
		v    identity.Visitor
		want string
	}{
		{"the address gone and from another network", stepsAlice(stepsRule(office), from("198.51.100.7"), suspended), AddressGone},
		{"only another network", stepsAlice(stepsRule(office), from("198.51.100.7")), OtherNetwork},
		{"from a network nobody knows", stepsAlice(stepsRule(office)), OtherNetwork},
		{"only the address gone", stepsAlice(stepsRule(office), from("192.0.2.7"), suspended), AddressGone},
		{"neither", stepsAlice(stepsRule(office), from("192.0.2.7")), ""},
		{
			"no place and another network",
			stepsAlice(stepsRule(office), from("198.51.100.7"), func(v *identity.Visitor) {
				v.Membership = identity.TenantMembership{}
			}),
			NotAMember,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, Closed(c.v))
		})
	}
}

func TestAddressGone(t *testing.T) {
	t.Parallel()

	const onOurs = `{"address":"on_our_domains"}`
	atBeta := func(where string, named ...string) identity.Visitor {
		return stepsAlice(stepsAtBeta, stepsRuleOf("acme", func(r *identity.TenantRule) {
			r.GuestsElsewhere, r.GuestsElsewhereTenantIDs = where, named
		}))
	}
	for _, c := range []struct {
		name string
		v    identity.Visitor
		want bool
	}{
		{"taken back", stepsAlice(stepsIn("work", identity.IdentifierTakenBack)), true},
		{"suspended", stepsAlice(stepsIn("work", identity.IdentifierSuspended)), true},
		{"an id the account does not have", stepsAlice(func(v *identity.Visitor) { v.Membership.IdentifierID = "old" }), true},
		{"a place with no address", stepsAlice(func(v *identity.Visitor) { v.Membership.IdentifierID = "" }), false},
		{"on our domains with a personal address", stepsPersonal(stepsRule(onOurs)), true},
		{"on our domains with ours", stepsAlice(stepsRule(onOurs)), false},
		{
			"on our domains with a personal address that counts as ours",
			stepsPersonal(stepsRule(onOurs), stepsMarked("acme", HeldIdentifier, "home")), true,
		},
		{"a personal address", stepsPersonal(), false},
		{"another company's address allowed nowhere", atBeta(identity.GuestsElsewhereNowhere), true},
		{"allowed only at a company that is not this one", atBeta(identity.GuestsElsewhereNamed, "gamma"), true},
		{"allowed here by name", atBeta(identity.GuestsElsewhereNamed, "beta"), false},
		{"allowed anywhere", atBeta(identity.GuestsElsewhereAnywhere), false},
		{"unproved", stepsAlice(stepsIn("work", identity.IdentifierUnproved)), false},
		{"proved before its company came", stepsAlice(stepsClaimed("work", stepsHour)), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			rule, err := RuleFor(c.v)
			require.NoError(t, err)
			assert.Equal(t, c.want, addressGone(c.v, rule))
		})
	}
}
