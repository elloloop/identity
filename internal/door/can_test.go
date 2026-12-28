package door

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/identity"
)

func TestCanMeet(t *testing.T) {
	t.Parallel()

	password, given := stepsHas(HeldPassword, ""), stepsGiven("work", "acme")
	for _, c := range []struct {
		name string
		v    identity.Visitor
		want bool
	}{
		{"a password under a rule with no ways", stepsAlice(password), true},
		{"a password under two steps", stepsAlice(stepsRule(`{"two_steps":true}`), password), false},
		{
			"a password and an authenticator under two steps",
			stepsAlice(stepsRule(`{"two_steps":true}`), password, stepsHas(HeldAuthenticator, "")), true,
		},
		{
			"the company's sign-in under two steps, which may ask for one only",
			stepsAlice(stepsRule(`{"two_steps":true}`), stepsConnected("acme-sign-in", "work")), false,
		},
		{"a code to the address they belong by", stepsAlice(stepsRule(`{"ways":["email_code"]}`)), true},
		{"a personal address under on our domains", stepsPersonal(stepsRule(`{"address":"on_our_domains"}`), password), false},
		{"no phone where one is asked for", stepsAlice(stepsRule(`{"verified_phone":true}`), password), false},
		{
			"a phone where one is asked for",
			stepsAlice(stepsRule(`{"verified_phone":true}`), password, stepsPhone("mobile", "+15550100")), true,
		},
		{"another network only", stepsAlice(stepsRule(`{"networks":["192.0.2.0/24"]}`), password), true},
		{
			"paused", stepsAlice(password, func(v *identity.Visitor) {
				v.Membership.Status, v.Membership.PausedReason = identity.PlacePaused, "address_taken_back"
			}), false,
		},
		{"no way at all", stepsPersonal(stepsIn("home", identity.IdentifierUnproved)), false},
		{
			"an address proved before its company came, which can be proved again",
			stepsAlice(stepsRule(`{"ways":["password"]}`), password, stepsClaimed("work", stepsHour)), true,
		},
		{
			"an address that only a sign-in that is off would prove again",
			stepsAlice(password, stepsClaimed("work", stepsHour), stepsRuleOf("acme", func(r *identity.TenantRule) {
				r.AddressWays = []string{identity.WayCompany}
			})), false,
		},
		{"a password, and an address the company gave that nobody proved", stepsAlice(password, given), true},
		{
			"a rule that takes only a mailed code, and an address nobody proved",
			stepsAlice(stepsRule(`{"ways":["email_code"]}`), password, given), false,
		},
		{
			"a mailed code beside the company's sign-in, and an address nobody proved",
			stepsAlice(stepsRule(`{"ways":["email_code","company"]}`), given, stepsConnected("acme-sign-in", "work")), true,
		},
		{
			"an address given by a company whose domain is another's now, which nobody proved",
			stepsAlice(password, stepsGiven("work", "beta")), false,
		},
		{
			"that address, where the company's sign-in proves it",
			stepsAlice(password, stepsGiven("work", "beta"), stepsConnected("acme-sign-in", "work")), true,
		},
		{
			"a password the project no longer takes, where a way of their own is asked for",
			stepsAlice(stepsRule(`{"own_way_too":true}`), password, stepsAllowed(identity.WayEmailCode)), false,
		},
		{
			"an attached phone",
			stepsAlice(stepsRule(`{"ways":["phone_code"],"verified_phone":true}`),
				stepsAttached("shared", "acme", identity.KindPhone, "+15550100")), true,
		},
		{
			"a visit somebody ended just now",
			stepsAlice(password, func(v *identity.Visitor) { v.Visit = identity.TenantVisit{EndedAtMs: stepsNow} }), true,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, CanMeet(c.v))
		})
	}

	t.Run("the visitor is unchanged after", func(t *testing.T) {
		t.Parallel()
		made := func() identity.Visitor {
			return stepsAlice(stepsRule(`{"networks":["192.0.2.0/24"]}`), password,
				stepsProved(identity.WayPassword, "", stepsDay), func(v *identity.Visitor) {
					v.Visit = identity.TenantVisit{TenantID: "acme", EnteredAtMs: stepsNow - stepsDay}
				})
		}
		v := made()
		assert.True(t, CanMeet(v))
		assert.Equal(t, made(), v)
	})
}
