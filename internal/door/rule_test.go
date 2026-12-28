package door

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

func TestDefaultRule(t *testing.T) {
	t.Parallel()

	// bare is the rule of a company where the project says nothing.
	bare := func(change func(r *identity.TenantRule)) identity.TenantRule {
		r := identity.TenantRule{
			TenantID:                 "acme",
			Members:                  json.RawMessage(`{}`),
			Guests:                   json.RawMessage(`{}`),
			GuestsAllowed:            true,
			GuestsElsewhere:          identity.GuestsElsewhereAnywhere,
			GuestsElsewhereTenantIDs: []string{},
			BreakGlassUserIDs:        []string{},
			AddressWays:              []string{},
			AddressProviders:         []string{},
			NonHuman:                 json.RawMessage(`{}`),
			Programs:                 json.RawMessage(`{}`),
			AdminsMayChange:          []string{"members.ways", "guests_allowed"},
		}
		change(&r)
		return r
	}
	for _, c := range []struct {
		name    string
		setting string
		want    identity.TenantRule
	}{
		{name: "an empty setting", setting: ``, want: bare(func(*identity.TenantRule) {})},
		{name: "null", setting: `null`, want: bare(func(*identity.TenantRule) {})},
		{name: "an object with nothing in it", setting: `{}`, want: bare(func(*identity.TenantRule) {})},
		{
			name: "every field",
			setting: `{"members":{"ways":["passkey"]},"guests":{"two_steps":true},"ours":{"ways":["company"]},` +
				`"children":{"ways":["password"]},"guests_allowed":false,"guests_elsewhere":"nowhere",` +
				`"guests_end_after_days":30,"app_passwords_allowed":true,"password_min_length":14,` +
				`"address_ways":["provider"],"address_providers":["google"],"non_human":{"may_add":"admins"}}`,
			want: bare(func(r *identity.TenantRule) {
				r.Members, r.Guests = json.RawMessage(`{"ways":["passkey"]}`), json.RawMessage(`{"two_steps":true}`)
				r.Ours, r.Children = json.RawMessage(`{"ways":["company"]}`), json.RawMessage(`{"ways":["password"]}`)
				r.GuestsAllowed, r.GuestsElsewhere, r.GuestsEndAfterDays = false, identity.GuestsElsewhereNowhere, 30
				r.AppPasswordsAllowed, r.PasswordMinLength = true, 14
				r.AddressWays, r.AddressProviders = []string{"provider"}, []string{"google"}
				r.NonHuman = json.RawMessage(`{"may_add":"admins"}`)
			}),
		},
		{
			name:    "only members",
			setting: `{"members":{"two_steps":true}}`,
			want:    bare(func(r *identity.TenantRule) { r.Members = json.RawMessage(`{"two_steps":true}`) }),
		},
		{
			name:    "every rule and list null",
			setting: `{"members":null,"guests":null,"ours":null,"children":null,"non_human":null,"address_ways":null}`,
			want:    bare(func(*identity.TenantRule) {}),
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ways := identity.ProjectWays{
				DefaultRule:     json.RawMessage(c.setting),
				AdminsMayChange: []string{"members.ways", "guests_allowed"},
			}
			rule, err := Default(ways, "acme")
			require.NoError(t, err)
			assert.Equal(t, c.want, rule)
		})
	}

	for _, c := range []struct{ name, setting string }{
		{"a misspelt field", `{"guest_allowed":false}`},
		{"break glass named", `{"break_glass_user_ids":["alice"]}`},
		{"companies named", `{"guests_elsewhere_tenant_ids":["beta"]}`},
		{"attached phones for every company", `{"attached_phones_allowed":true}`},
		{"attached addresses for every company", `{"attached_addresses_allowed":true}`},
		{"a field of the wrong kind", `{"guests_allowed":"never"}`},
		{"not an object", `"never"`},
		{"a list", `["never"]`},
		{"not JSON", `never`},
		{"something after the object", `{} {"guests_allowed":false}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			rule, err := Default(identity.ProjectWays{DefaultRule: json.RawMessage(c.setting)}, "acme")
			require.ErrorContains(t, err, "ways.default_rule")
			assert.NotContains(t, err.Error(), "never", "the error repeats what the setting says")
			assert.Equal(t, identity.TenantRule{}, rule)
		})
	}

	t.Run("no two companies share a list", func(t *testing.T) {
		t.Parallel()
		ways := identity.ProjectWays{AdminsMayChange: []string{"members.ways"}}
		acme, err := Default(ways, "acme")
		require.NoError(t, err)
		acme.AdminsMayChange[0] = "guests.ways"
		beta, err := Default(ways, "beta")
		require.NoError(t, err)
		assert.Equal(t, []string{"members.ways"}, beta.AdminsMayChange)
	})
}

func TestReadRule(t *testing.T) {
	t.Parallel()

	open := identity.DoorRule{Address: identity.AddressAny}
	for _, c := range []struct {
		name, raw string
		want      identity.DoorRule
	}{
		{name: "nothing", raw: ``, want: open},
		{name: "null", raw: `null`, want: open},
		{name: "an object with nothing in it", raw: ` {} `, want: open},
		{
			name: "every field",
			raw: `{"ways":["passkey","provider"],"providers":["google"],"address":"on_our_domains","two_steps":true,` +
				`"again_after_seconds":3600,"idle_seconds":600,"verified_phone":true,"phone_calling_codes":["44"],` +
				`"own_way_too":true,"takes_other_tenants_steps":true,"takes_steps_of_tenant_ids":["beta"],` +
				`"networks":["192.0.2.0/24"]}`,
			want: identity.DoorRule{
				Ways: []string{"passkey", "provider"}, Providers: []string{"google"},
				Address: identity.AddressOnOurDomains, TwoSteps: true, AgainAfterSeconds: 3600, IdleSeconds: 600,
				VerifiedPhone: true, PhoneCallingCodes: []string{"44"}, OwnWayToo: true, TakesOtherTenantsSteps: true,
				TakesStepsOfTenantIDs: []string{"beta"}, Networks: []string{"192.0.2.0/24"},
			},
		},
		{
			name: "the address they belong by", raw: `{"address":"the_one_they_belong_by"}`,
			want: identity.DoorRule{Address: identity.AddressTheOneTheyBelong},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			rule, err := Read(json.RawMessage(c.raw))
			require.NoError(t, err)
			assert.Equal(t, c.want, rule)
		})
	}

	for _, c := range []struct{ name, raw string }{
		{"an unknown field", `{"ways":["passkey"],"weekdays":["monday"]}`},
		{"an unknown address word", `{"address":"somewhere"}`},
		{"steps older than never", `{"again_after_seconds":-1}`},
		{"unused for less than no time", `{"idle_seconds":-1}`},
		{"a list", `[]`},
		{"half a rule", `{"two_steps":true`},
		{"two rules", `{"two_steps":true}{}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			rule, err := Read(json.RawMessage(c.raw))
			require.Error(t, err)
			assert.Equal(t, identity.DoorRule{}, rule, "half a rule came with the error")
		})
	}
}

func TestCheckVisitor(t *testing.T) {
	t.Parallel()

	const broken = `{"ways":`
	for _, c := range []struct {
		name string
		v    identity.Visitor
		ok   bool
	}{
		{"a good rule", stepsAlice(stepsRule(`{"two_steps":true}`)), true},
		{"a broken rule that holds", stepsAlice(stepsRule(broken)), false},
		{
			"a broken rule for guests while they are a member",
			stepsAlice(func(v *identity.Visitor) { v.Rule.Guests = json.RawMessage(broken) }), true,
		},
		{
			"a broken rule for guests and a guest",
			stepsAlice(stepsGuest, func(v *identity.Visitor) { v.Rule.Guests = json.RawMessage(broken) }), false,
		},
		{
			"no place",
			stepsAlice(stepsRule(broken), func(v *identity.Visitor) { v.Membership = identity.TenantMembership{} }), true,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			err := Check(c.v)
			if c.ok {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, "acme")
		})
	}
}

func TestRuleForNarrowsToTheProject(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name, rule string
		allowed    []string
		want       []string
	}{
		{"no ways named", `{}`, []string{"password", "passkey"}, []string{"password", "passkey"}},
		{"ways named", `{"ways":["passkey"]}`, []string{"password", "passkey"}, []string{"passkey"}},
		{
			"a way the project turned off since", `{"ways":["passkey","phone_code"]}`,
			[]string{"password", "passkey"},
			[]string{"passkey"},
		},
		{"nothing left takes nothing", `{"ways":["phone_code"]}`, []string{"password", "passkey"}, []string{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			rule, err := RuleFor(stepsAlice(stepsRule(c.rule), stepsAllowed(c.allowed...)))
			require.NoError(t, err)
			assert.Equal(t, c.want, rule.Ways)
		})
	}

	t.Run("a rule that does not read gives none", func(t *testing.T) {
		t.Parallel()
		rule, err := RuleFor(stepsAlice(stepsRule(`{"way":"passkey"}`)))
		require.Error(t, err)
		assert.Equal(t, identity.DoorRule{}, rule)
	})
}

func TestWhichRule(t *testing.T) {
	t.Parallel()

	const members, guests, ours, children = `{"ways":["password"]}`, `{"ways":["email_code"]}`,
		`{"ways":["company"]}`, `{"ways":["passkey"]}`
	as := func(role string) stepsWith {
		return func(v *identity.Visitor) { v.Membership.Role = role }
	}
	withOurs := func(v *identity.Visitor) { v.Rule.Ours = json.RawMessage(ours) }
	withChildren := func(v *identity.Visitor) { v.Rule.Children = json.RawMessage(children) }
	child := func(v *identity.Visitor) { v.ManagedChild = true }
	base := func(v *identity.Visitor) {
		v.Rule.Members, v.Rule.Guests = json.RawMessage(members), json.RawMessage(guests)
	}
	for _, c := range []struct {
		name string
		v    identity.Visitor
		want string
	}{
		{"a member", stepsPersonal(base), members},
		{"an admin", stepsPersonal(base, as(identity.RoleAdmin)), members},
		{"an owner", stepsPersonal(base, as(identity.RoleOwner)), members},
		{"a guest", stepsPersonal(base, stepsGuest), guests},
		{"a member on our domain with a rule for ours", stepsAlice(base, withOurs), ours},
		{"a guest on our domain with a rule for ours", stepsAlice(base, withOurs, stepsGuest), ours},
		{"a member on a personal address with a rule for ours", stepsPersonal(base, withOurs), members},
		{
			"an address of another company with a rule for ours",
			stepsPersonal(base, withOurs, stepsGuest, stepsOnDomainOf("beta", "home")), guests,
		},
		{
			"a personal address that is marked as ours, which is on no domain of ours",
			stepsPersonal(base, withOurs, stepsMarked("acme", HeldIdentifier, "home")), members,
		},
		{"on our domain and no rule for ours", stepsAlice(base), members},
		{
			"on our domain and null for ours",
			stepsAlice(base, func(v *identity.Visitor) { v.Rule.Ours = json.RawMessage(`null`) }), members,
		},
		{"a child with a rule for children", stepsPersonal(base, child, withChildren), children},
		{"a child without one", stepsPersonal(base, child), members},
		{
			"a child and null for children",
			stepsPersonal(base, child, func(v *identity.Visitor) { v.Rule.Children = json.RawMessage(`null`) }), members,
		},
		{"a rule for children and no child", stepsPersonal(base, withChildren), members},
		{"a child on our domain with both", stepsAlice(base, child, withChildren, withOurs), children},
		{
			"a place with no address and a rule for ours",
			stepsAlice(base, withOurs, func(v *identity.Visitor) { v.Membership.IdentifierID = "" }), members,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got, err := whichRule(c.v)
			require.NoError(t, err)
			assert.Equal(t, c.want, string(got))
		})
	}
}

func TestNarrowWays(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name                string
		rule, allowed, want []string
	}{
		{"none named", nil, []string{"password", "passkey"}, []string{"password", "passkey"}},
		{
			"some named, in the project's order",
			[]string{"passkey", "password"},
			[]string{"password", "phone_code", "passkey"},
			[]string{"password", "passkey"},
		},
		{"one not allowed", []string{"passkey", "company"}, []string{"password", "passkey"}, []string{"passkey"}},
		{"nothing in common", []string{"company"}, []string{"password", "passkey"}, []string{}},
		{"nothing allowed", nil, nil, []string{}},
		{
			"authenticator brings the recovery code",
			[]string{"authenticator"},
			[]string{"password", "authenticator"},
			[]string{"authenticator", "recovery_code"},
		},
		{
			"and brings it once", nil,
			[]string{"recovery_code", "authenticator"},
			[]string{"recovery_code", "authenticator"},
		},
		{"a recovery code alone is not added", []string{"password"}, []string{"password", "recovery_code"}, []string{"password"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, narrow(c.rule, c.allowed))
		})
	}
}

func TestCanBeMet(t *testing.T) {
	t.Parallel()

	all := []string{
		"email_code", "phone_code", "password", "passkey", "provider", "company", "authenticator", "recovery_code",
	}
	for _, c := range []struct {
		name    string
		rule    identity.DoorRule
		allowed []string
		want    bool
	}{
		{"no ways named", identity.DoorRule{}, all, true},
		{"no ways named and none allowed", identity.DoorRule{}, nil, false},
		{"only an authenticator", identity.DoorRule{Ways: []string{"authenticator"}}, all, false},
		{"two steps with codes only", identity.DoorRule{Ways: []string{"email_code", "phone_code"}, TwoSteps: true}, all, false},
		{"two steps with a passkey", identity.DoorRule{Ways: []string{"passkey"}, TwoSteps: true}, all, true},
		{"two steps with a company sign-in", identity.DoorRule{Ways: []string{"company"}, TwoSteps: true}, all, true},
		{
			"two steps with a password and an authenticator",
			identity.DoorRule{Ways: []string{"password", "authenticator"}, TwoSteps: true},
			all, true,
		},
		{
			"two steps with a password and a recovery code of nothing",
			identity.DoorRule{Ways: []string{"password", "recovery_code"}, TwoSteps: true},
			all, false,
		},
		{
			"two steps where the project has nothing for a second",
			identity.DoorRule{TwoSteps: true},
			[]string{"email_code", "password"},
			false,
		},
		{"a phone", identity.DoorRule{Ways: []string{"password"}, VerifiedPhone: true}, all, true},
		{
			"a phone where the project has no phone codes",
			identity.DoorRule{VerifiedPhone: true},
			[]string{"password", "passkey"},
			false,
		},
		{"a way the project does not allow", identity.DoorRule{Ways: []string{"company"}}, []string{"password"}, false},
		{"a provider and any will do", identity.DoorRule{Ways: []string{"provider"}}, all, true},
		{"one provider named", identity.DoorRule{Ways: []string{"provider"}, Providers: []string{"google"}}, all, true},
		{"a provider without a name", identity.DoorRule{Ways: []string{"provider"}, Providers: []string{""}}, all, false},
		{
			"a way of their own beside an address on our domains",
			identity.DoorRule{Ways: []string{"company"}, OwnWayToo: true, Address: identity.AddressOnOurDomains},
			all, true,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, CanBeMet(c.rule, identity.ProjectWays{Allowed: c.allowed}))
		})
	}
}
