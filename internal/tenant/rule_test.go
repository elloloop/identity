package tenant

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/settings"
)

func ruleRaw(text string) json.RawMessage { return json.RawMessage(text) }

// ruleOf is a rule with the parts a test gives, and nothing asked by the rest.
func ruleOf(change ...func(rule *identity.TenantRule)) identity.TenantRule {
	rule := identity.TenantRule{
		TenantID: "acme", Members: ruleRaw(`{}`), Guests: ruleRaw(`{}`), NonHuman: ruleRaw(`{}`),
		GuestsAllowed: true, GuestsElsewhere: identity.GuestsElsewhereAnywhere,
	}
	for _, by := range change {
		by(&rule)
	}
	return rule
}

// ruleAny is a door that asks nothing, as one is read.
func ruleAny() identity.DoorRule { return identity.DoorRule{Address: identity.AddressAny} }

func TestReadDoors(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		rule identity.TenantRule
		want Doors
		says string
	}{
		"every part": {
			rule: ruleOf(func(r *identity.TenantRule) {
				r.Members = ruleRaw(`{"ways":["passkey"],"address":"on_our_domains"}`)
				r.Guests = ruleRaw(`{"two_steps":true}`)
				r.Ours = ruleRaw(`{"ways":["company"]}`)
				r.Children = ruleRaw(`{"ways":["password"]}`)
				r.NonHuman = ruleRaw(`{"may_add":"members","networks":["192.0.2.0/24"]}`)
				r.Programs = ruleRaw(`{"allowed":"listed","codes_allowed":true,"changes_allowed":false,"group_ids":["sales"]}`)
			}),
			want: Doors{
				Members:  identity.DoorRule{Ways: []string{"passkey"}, Address: identity.AddressOnOurDomains},
				Guests:   identity.DoorRule{TwoSteps: true, Address: identity.AddressAny},
				Ours:     &identity.DoorRule{Ways: []string{"company"}, Address: identity.AddressAny},
				Children: &identity.DoorRule{Ways: []string{"password"}, Address: identity.AddressAny},
				NonHuman: identity.NonHumanRule{MayAdd: identity.NonHumanAddMembers, Networks: []string{"192.0.2.0/24"}},
				Programs: &identity.ProgramRule{ // What it does not say is as everything starts.
					Allowed: identity.ProgramsListed, CodesAllowed: true, TokensByHandAllowed: true, NonHumanAllowed: true, GroupIDs: []string{"sales"},
				},
			},
		},
		"a company that says nothing of programs": {
			rule: ruleOf(func(r *identity.TenantRule) { r.Programs = ruleRaw(` {} `) }),
			want: Doors{Members: ruleAny(), Guests: ruleAny()},
		},
		"a null for programs": {
			rule: ruleOf(func(r *identity.TenantRule) { r.Programs = ruleRaw(`null`) }),
			want: Doors{Members: ruleAny(), Guests: ruleAny()},
		},
		"no doors for its own and for children": {rule: ruleOf(), want: Doors{Members: ruleAny(), Guests: ruleAny()}},
		"a null is no door": {
			rule: ruleOf(func(r *identity.TenantRule) { r.Ours, r.Children = ruleRaw(`null`), ruleRaw(` null `) }),
			want: Doors{Members: ruleAny(), Guests: ruleAny()},
		},
		"an empty door for its own is one": {
			rule: ruleOf(func(r *identity.TenantRule) { r.Ours = ruleRaw(`{}`) }),
			want: Doors{Members: ruleAny(), Guests: ruleAny(), Ours: &identity.DoorRule{Address: identity.AddressAny}},
		},
		"nothing at all": {rule: identity.TenantRule{TenantID: "acme"}, want: Doors{Members: ruleAny(), Guests: ruleAny()}},
		"a member's field nobody knows": {
			rule: ruleOf(func(r *identity.TenantRule) { r.Members = ruleRaw(`{"later":1}`) }),
			says: "reading members of the rule of company acme",
		},
		"a guest's field nobody knows": {
			rule: ruleOf(func(r *identity.TenantRule) { r.Guests = ruleRaw(`{"later":1}`) }),
			says: "reading guests of the rule of company acme",
		},
		"a broken door for its own": {
			rule: ruleOf(func(r *identity.TenantRule) { r.Ours = ruleRaw(`{`) }),
			says: "reading ours of the rule of company acme",
		},
		"a broken door for children": {
			rule: ruleOf(func(r *identity.TenantRule) { r.Children = ruleRaw(`[]`) }),
			says: "reading children of the rule of company acme",
		},
		"a non-human identity's field nobody knows": {
			rule: ruleOf(func(r *identity.TenantRule) { r.NonHuman = ruleRaw(`{"later":1}`) }),
			says: "reading non_human of the rule of company acme",
		},
		"something behind the part for non-human identities": {
			rule: ruleOf(func(r *identity.TenantRule) { r.NonHuman = ruleRaw(`{} {}`) }),
			says: "reading non_human of the rule of company acme",
		},
		"a program's field nobody knows": {
			rule: ruleOf(func(r *identity.TenantRule) { r.Programs = ruleRaw(`{"later":1}`) }),
			says: "reading programs of the rule of company acme",
		},
		"something behind the part for programs": {
			rule: ruleOf(func(r *identity.TenantRule) { r.Programs = ruleRaw(`{} {}`) }),
			says: "reading programs of the rule of company acme",
		},
		"a list for programs": {
			rule: ruleOf(func(r *identity.TenantRule) { r.Programs = ruleRaw(`[]`) }),
			says: "reading programs of the rule of company acme",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := ReadDoors(test.rule)
			if test.says != "" {
				require.ErrorContains(t, err, test.says)
				assert.Zero(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestAsSent(t *testing.T) {
	t.Parallel()
	got, err := asSent(ruleRaw(`{"address":"later","idle_seconds":-1}`))
	require.NoError(t, err, "what is wrong with the values is for the check to say")
	assert.Equal(t, identity.DoorRule{Address: "later", IdleSeconds: -1}, got)
	got, err = asSent(nil)
	require.NoError(t, err)
	assert.Zero(t, got)
	_, err = asSent(ruleRaw(`{"later":1}`))
	require.Error(t, err)
}

func TestWithDoors(t *testing.T) {
	t.Parallel()
	for name, doors := range map[string]Doors{
		"a full one": {
			Members: identity.DoorRule{
				Ways: []string{"password", "provider"}, Providers: []string{"google"}, Address: identity.AddressTheOneTheyBelong,
				TwoSteps: true, AgainAfterSeconds: 3600, IdleSeconds: 600, VerifiedPhone: true, PhoneCallingCodes: []string{"44"},
				OwnWayToo: true, TakesOtherTenantsSteps: true, TakesStepsOfTenantIDs: []string{"beta"}, Networks: []string{"192.0.2.0/24"},
			},
			Guests:   identity.DoorRule{TwoSteps: true, Address: identity.AddressAny},
			Ours:     &identity.DoorRule{Ways: []string{"company"}, Address: identity.AddressAny},
			Children: &identity.DoorRule{Address: identity.AddressAny},
			NonHuman: identity.NonHumanRule{
				MayAdd: identity.NonHumanAddNobody, MaxKeyAgeSeconds: 7200, Networks: []string{"198.51.100.0/24"}, OwnerWithinSeconds: 3600,
			},
			Programs: &identity.ProgramRule{
				Allowed: identity.ProgramsKnown, ChangesAllowed: true, LongestSeconds: 86400, TokensByHandAllowed: true, CodesAllowed: true,
				AnyNetwork: true, NonHumanAllowed: true, GuestsAllowed: true, GroupIDs: []string{"sales"},
			},
		},
		"one whose programs may do nothing that has a word": {
			Members: ruleAny(), Guests: ruleAny(), Programs: &identity.ProgramRule{Allowed: identity.ProgramsNobody},
		},
		"one that asks nothing": {Members: ruleAny(), Guests: ruleAny()},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			was := ruleOf(func(r *identity.TenantRule) {
				r.Ours, r.Children, r.Version = ruleRaw(`{"two_steps":true}`), ruleRaw(`{"two_steps":true}`), 7
				r.Programs = ruleRaw(`{"allowed":"listed"}`)
			})
			rule, err := WithDoors(was, doors)
			require.NoError(t, err)
			got, err := ReadDoors(rule)
			require.NoError(t, err)
			assert.Equal(t, doors, got)
			assert.Equal(t, doors.Ours == nil, rule.Ours == nil, "no door is a column with nothing in it")
			assert.Equal(t, doors.Children == nil, rule.Children == nil)
			assert.Equal(t, doors.Programs == nil, string(rule.Programs) == `{}`, "the column for programs has no NULL")
			assert.Equal(t, int64(7), rule.Version, "the rest of the rule is as it was")
			assert.JSONEq(t, `{"two_steps":true}`, string(was.Ours), "and so is the rule that was given")
		})
	}
}

func TestTidied(t *testing.T) {
	t.Parallel()
	typed := ruleOf(func(r *identity.TenantRule) {
		r.GuestsElsewhere = identity.GuestsElsewhereNamed
		r.GuestsElsewhereTenantIDs = []string{" gamma", "beta", "", "gamma"}
		r.AddressWays = []string{"provider", "email_code", "provider"}
		r.AddressProviders = []string{"Google", "apple ", "google"}
		r.BreakGlassUserIDs, r.AdminsMayChange = []string{"bob", "alice", "bob"}, []string{"ours.ways", "guests_allowed"}
		r.Version, r.UpdatedBy, r.UpdatedAtMs = 7, " alice ", 11
	})
	typedDoors := Doors{
		Members: identity.DoorRule{
			Ways: []string{"passkey", "email_code", "later", "password", "passkey"}, Providers: []string{"Google", " "},
			PhoneCallingCodes: []string{"+44", "+ 4 4", "1"}, TakesStepsOfTenantIDs: []string{"gamma", "beta"},
			Networks: []string{"198.51.100.7/24", "192.0.2.7", "2001:DB8::1/32", "::ffff:203.0.113.9/120", "all of them", "192.0.2.7/32"},
		},
		Ours:     &identity.DoorRule{Ways: []string{"company", "passkey"}},
		NonHuman: identity.NonHumanRule{Networks: []string{"203.0.113.200/25", ""}},
		Programs: &identity.ProgramRule{Allowed: identity.ProgramsAny, GroupIDs: []string{"sales ", "", "legal", "sales"}},
	}
	rule, doors := tidied(typed, typedDoors)

	assert.Equal(t, []string{"beta", "gamma"}, rule.GuestsElsewhereTenantIDs)
	assert.Equal(t, []string{"email_code", "provider"}, rule.AddressWays, "in the order of the ways, not of the alphabet")
	assert.Equal(t, []string{"apple", "google"}, rule.AddressProviders)
	assert.Equal(t, []string{"alice", "bob"}, rule.BreakGlassUserIDs)
	assert.Equal(t, []string{"guests_allowed", "ours.ways"}, rule.AdminsMayChange)
	assert.Equal(t, typed.TenantID, rule.TenantID)
	assert.Equal(t, []any{int64(7), " alice ", int64(11)}, []any{rule.Version, rule.UpdatedBy, rule.UpdatedAtMs}, "nobody typed these")

	assert.Equal(t, identity.DoorRule{
		Ways: []string{"email_code", "password", "passkey", "later"}, Providers: []string{"google"}, Address: identity.AddressAny,
		PhoneCallingCodes: []string{"1", "44"}, TakesStepsOfTenantIDs: []string{"beta", "gamma"},
		Networks: []string{"192.0.2.7/32", "198.51.100.0/24", "2001:db8::/32", "203.0.113.0/24", "all of them"},
	}, doors.Members, "a network that cannot be read stays as it was typed")
	assert.Equal(t, ruleAny(), doors.Guests)
	assert.Equal(t, &identity.DoorRule{Ways: []string{"passkey", "company"}, Address: identity.AddressAny}, doors.Ours)
	assert.Nil(t, doors.Children, "a door the company is without stays absent")
	assert.Equal(t, identity.NonHumanRule{MayAdd: identity.NonHumanAddOwnersAdmins, Networks: []string{"203.0.113.128/25"}}, doors.NonHuman)
	assert.Equal(t, &identity.ProgramRule{Allowed: identity.ProgramsAny, GroupIDs: []string{"legal", "sales"}}, doors.Programs)
	assert.Equal(t, []string{"company", "passkey"}, typedDoors.Ours.Ways, "what was given is not written to")
	assert.Equal(t, []string{"sales ", "", "legal", "sales"}, typedDoors.Programs.GroupIDs)
	assert.Equal(t, []string{" gamma", "beta", "", "gamma"}, typed.GuestsElsewhereTenantIDs)

	t.Run("twice is the same as once", func(t *testing.T) {
		t.Parallel()
		again, againDoors := tidied(rule, doors)
		assert.Equal(t, rule, again)
		assert.Equal(t, doors, againDoors)
	})
	t.Run("two orders of one list", func(t *testing.T) {
		t.Parallel()
		one, _ := tidied(ruleOf(func(r *identity.TenantRule) { r.AddressWays = []string{"company", "email_code"} }), Doors{})
		other, _ := tidied(ruleOf(func(r *identity.TenantRule) { r.AddressWays = []string{"email_code", "company"} }), Doors{})
		assert.Equal(t, one, other)
	})
	t.Run("lists that say nothing where they stand are dropped", func(t *testing.T) {
		t.Parallel()
		rule, _ := tidied(ruleOf(func(r *identity.TenantRule) {
			r.GuestsElsewhere, r.GuestsElsewhereTenantIDs = "", []string{"beta"}
			r.AddressWays, r.AddressProviders = []string{"company"}, []string{"google"}
		}), Doors{})
		assert.Equal(t, identity.GuestsElsewhereAnywhere, rule.GuestsElsewhere)
		assert.Empty(t, rule.GuestsElsewhereTenantIDs)
		assert.Empty(t, rule.AddressProviders)
	})
	t.Run("no list and an empty one are the same", func(t *testing.T) {
		t.Parallel()
		none, noneDoors := tidied(ruleOf(), Doors{})
		empty, emptyDoors := tidied(ruleOf(func(r *identity.TenantRule) {
			r.AddressWays, r.AddressProviders, r.GuestsElsewhereTenantIDs = []string{}, []string{}, []string{}
			r.BreakGlassUserIDs, r.AdminsMayChange = []string{}, []string{" "}
		}), Doors{Members: identity.DoorRule{Ways: []string{}, Networks: []string{""}}, NonHuman: identity.NonHumanRule{Networks: []string{}}})
		assert.Equal(t, none, empty)
		assert.Equal(t, noneDoors, emptyDoors)
		assert.Nil(t, noneDoors.Programs, "a company that says nothing of programs still does not")
	})
}

func TestNetworkInFull(t *testing.T) {
	t.Parallel()
	for typed, want := range map[string]string{
		"192.0.2.7":                 "192.0.2.7/32",
		"::ffff:192.0.2.7":          "192.0.2.7/32",
		"2001:db8::1":               "2001:db8::1/128",
		" 192.0.2.7/24 ":            "192.0.2.0/24",
		"::ffff:192.0.2.7/90":       "::ffff:192.0.2.7/90",
		"0.0.0.0/0":                 "0.0.0.0/0",
		"fe80::1%eth0":              "fe80::1%eth0",
		"192.0.2.0/33":              "192.0.2.0/33",
		"the office, 192.0.2.0/24.": "the office, 192.0.2.0/24.",
	} {
		assert.Equal(t, want, networkInFull(typed), typed)
	}
}

func TestRuleFields(t *testing.T) {
	t.Parallel()
	want := []string{
		"address_providers", "address_ways", "app_passwords_allowed", "attached_addresses_allowed", "attached_phones_allowed",
		"groups", "guests_allowed", "guests_elsewhere", "guests_elsewhere_tenant_ids", "guests_end_after_days", "password_min_length",
		"non_human.may_add", "non_human.max_key_age_seconds", "non_human.networks", "non_human.owner_within_seconds",
		"programs.allowed", "programs.changes_allowed", "programs.longest_seconds", "programs.tokens_by_hand_allowed",
		"programs.codes_allowed", "programs.any_network", "programs.non_human_allowed", "programs.guests_allowed", "programs.group_ids",
	}
	for _, part := range []string{"members", "guests", "ours", "children"} {
		for _, field := range []string{
			"ways", "providers", "address", "two_steps", "again_after_seconds", "idle_seconds", "verified_phone", "phone_calling_codes",
			"own_way_too", "takes_other_tenants_steps", "takes_steps_of_tenant_ids", "networks",
		} {
			want = append(want, part+"."+field)
		}
	}
	names := ruleFields()
	assert.ElementsMatch(t, want, names, "a field the contract gained is one a rule has to be compared and checked by too")
	assert.IsIncreasing(t, names, "sorted, and none twice")
	assert.Equal(t, settings.RuleNames(), names, "a project names the same ones")

	names[0] = "changed"
	assert.NotContains(t, ruleFields(), "changed", "whoever changes the answer changes no later one")
}

func TestFieldValues(t *testing.T) {
	t.Parallel()
	values := fieldValues(tidied(ruleOf(), Doors{}))
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	assert.ElementsMatch(t, ruleFields(), names, "a field that is not among them would change unseen")
}

func TestChangedFields(t *testing.T) {
	t.Parallel()
	base := ruleOf()
	baseDoors := Doors{
		Members: ruleAny(), Guests: ruleAny(), Ours: &identity.DoorRule{}, Children: &identity.DoorRule{}, Programs: &identity.ProgramRule{},
	}

	t.Run("the same rule", func(t *testing.T) {
		t.Parallel()
		was, wasDoors := tidied(base, baseDoors)
		assert.Empty(t, changedFields(was, was, wasDoors, wasDoors))
	})

	changes := map[string]func(r *identity.TenantRule, d *Doors){
		"groups":           func(_ *identity.TenantRule, d *Doors) { d.Groups = []identity.GroupRule{{GroupID: "nurses"}} },
		"guests_allowed":   func(r *identity.TenantRule, _ *Doors) { r.GuestsAllowed = false },
		"guests_elsewhere": func(r *identity.TenantRule, _ *Doors) { r.GuestsElsewhere = identity.GuestsElsewhereNowhere },
		"guests_elsewhere_tenant_ids": func(r *identity.TenantRule, _ *Doors) {
			r.GuestsElsewhereTenantIDs = []string{"beta", "gamma"}
		},
		"guests_end_after_days":           func(r *identity.TenantRule, _ *Doors) { r.GuestsEndAfterDays = 30 },
		"app_passwords_allowed":           func(r *identity.TenantRule, _ *Doors) { r.AppPasswordsAllowed = true },
		"password_min_length":             func(r *identity.TenantRule, _ *Doors) { r.PasswordMinLength = 14 },
		"address_ways":                    func(r *identity.TenantRule, _ *Doors) { r.AddressWays = []string{"company", "provider"} },
		"address_providers":               func(r *identity.TenantRule, _ *Doors) { r.AddressProviders = []string{"apple"} },
		"attached_phones_allowed":         func(r *identity.TenantRule, _ *Doors) { r.AttachedPhonesAllowed = true },
		"attached_addresses_allowed":      func(r *identity.TenantRule, _ *Doors) { r.AttachedAddressesAllowed = true },
		"non_human.may_add":               func(_ *identity.TenantRule, d *Doors) { d.NonHuman.MayAdd = identity.NonHumanAddMembers },
		"non_human.max_key_age_seconds":   func(_ *identity.TenantRule, d *Doors) { d.NonHuman.MaxKeyAgeSeconds = 7200 },
		"non_human.networks":              func(_ *identity.TenantRule, d *Doors) { d.NonHuman.Networks = []string{"192.0.2.0/24"} },
		"non_human.owner_within_seconds":  func(_ *identity.TenantRule, d *Doors) { d.NonHuman.OwnerWithinSeconds = 7200 },
		"programs.allowed":                func(_ *identity.TenantRule, d *Doors) { d.Programs.Allowed = identity.ProgramsListed },
		"programs.changes_allowed":        func(_ *identity.TenantRule, d *Doors) { d.Programs.ChangesAllowed = true },
		"programs.longest_seconds":        func(_ *identity.TenantRule, d *Doors) { d.Programs.LongestSeconds = 3600 },
		"programs.tokens_by_hand_allowed": func(_ *identity.TenantRule, d *Doors) { d.Programs.TokensByHandAllowed = true },
		"programs.codes_allowed":          func(_ *identity.TenantRule, d *Doors) { d.Programs.CodesAllowed = true },
		"programs.any_network":            func(_ *identity.TenantRule, d *Doors) { d.Programs.AnyNetwork = true },
		"programs.non_human_allowed":      func(_ *identity.TenantRule, d *Doors) { d.Programs.NonHumanAllowed = true },
		"programs.guests_allowed":         func(_ *identity.TenantRule, d *Doors) { d.Programs.GuestsAllowed = true },
		"programs.group_ids":              func(_ *identity.TenantRule, d *Doors) { d.Programs.GroupIDs = []string{"sales"} },
	}
	for part, of := range map[string]func(d *Doors) *identity.DoorRule{
		"members":  func(d *Doors) *identity.DoorRule { return &d.Members },
		"guests":   func(d *Doors) *identity.DoorRule { return &d.Guests },
		"ours":     func(d *Doors) *identity.DoorRule { return d.Ours },
		"children": func(d *Doors) *identity.DoorRule { return d.Children },
	} {
		for field, change := range map[string]func(d *identity.DoorRule){
			"ways":                      func(d *identity.DoorRule) { d.Ways = []string{"passkey"} },
			"providers":                 func(d *identity.DoorRule) { d.Providers = []string{"google"} },
			"address":                   func(d *identity.DoorRule) { d.Address = identity.AddressOnOurDomains },
			"two_steps":                 func(d *identity.DoorRule) { d.TwoSteps = true },
			"again_after_seconds":       func(d *identity.DoorRule) { d.AgainAfterSeconds = 3600 },
			"idle_seconds":              func(d *identity.DoorRule) { d.IdleSeconds = 3600 },
			"verified_phone":            func(d *identity.DoorRule) { d.VerifiedPhone = true },
			"phone_calling_codes":       func(d *identity.DoorRule) { d.PhoneCallingCodes = []string{"44"} },
			"own_way_too":               func(d *identity.DoorRule) { d.OwnWayToo = true },
			"takes_other_tenants_steps": func(d *identity.DoorRule) { d.TakesOtherTenantsSteps = true },
			"takes_steps_of_tenant_ids": func(d *identity.DoorRule) { d.TakesStepsOfTenantIDs = []string{"beta"} },
			"networks":                  func(d *identity.DoorRule) { d.Networks = []string{"192.0.2.0/24"} },
		} {
			changes[part+"."+field] = func(_ *identity.TenantRule, d *Doors) { change(of(d)) }
		}
	}
	names := make([]string, 0, len(changes))
	for name := range changes {
		names = append(names, name)
	}
	require.ElementsMatch(t, ruleFields(), names, "each field has its line here")
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// A list that counts only with another field has that one in both rules.
			from := base
			from.GuestsElsewhere, from.AddressWays = identity.GuestsElsewhereNamed, []string{"provider"}
			from.GuestsElsewhereTenantIDs, from.AddressProviders = []string{"beta"}, []string{"google"}
			next, ours, children, programs := from, *baseDoors.Ours, *baseDoors.Children, *baseDoors.Programs
			nextDoors := baseDoors
			nextDoors.Ours, nextDoors.Children, nextDoors.Programs = &ours, &children, &programs
			change(&next, &nextDoors)
			want := []string{name}
			if name == "guests_elsewhere" { // The companies named count only beside the word for them.
				want = []string{"guests_elsewhere", "guests_elsewhere_tenant_ids"}
			}

			was, wasDoors := tidied(from, baseDoors)
			next, nextDoors = tidied(next, nextDoors)
			assert.Equal(t, want, changedFields(was, next, wasDoors, nextDoors))
			assert.Equal(t, want, changedFields(next, was, nextDoors, wasDoors), "and the other way round")
		})
	}

	for name, test := range map[string]struct {
		was, next Doors
		want      []string
	}{
		"a door for its own begins": {
			next: Doors{Ours: &identity.DoorRule{TwoSteps: true, Ways: []string{"company"}}},
			want: []string{"ours", "ours.two_steps", "ours.ways"},
		},
		"it ends": {
			was:  Doors{Ours: &identity.DoorRule{TwoSteps: true, Ways: []string{"company"}}},
			want: []string{"ours", "ours.two_steps", "ours.ways"},
		},
		"one that asks nothing begins": {next: Doors{Ours: &identity.DoorRule{}}, want: []string{"ours"}},
		"one for children ends":        {was: Doors{Children: &identity.DoorRule{}}, want: []string{"children"}},
		"a word on programs begins": {
			next: Doors{Programs: &identity.ProgramRule{Allowed: identity.ProgramsNobody, LongestSeconds: 3600}}, want: []string{"programs"},
		},
		"it ends, and another part changes": {
			was:  Doors{Programs: &identity.ProgramRule{Allowed: identity.ProgramsNobody}},
			next: Doors{NonHuman: identity.NonHumanRule{MaxKeyAgeSeconds: 7200}},
			want: []string{"non_human.max_key_age_seconds", "programs"},
		},
		"another order of one list": {
			was:  Doors{Members: identity.DoorRule{Networks: []string{"192.0.2.0/24", "198.51.100.0/24"}}},
			next: Doors{Members: identity.DoorRule{Networks: []string{"198.51.100.0/24", "192.0.2.0/24"}}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			was, wasDoors := tidied(base, test.was)
			next, nextDoors := tidied(base, test.next)
			assert.Equal(t, test.want, changedFields(was, next, wasDoors, nextDoors))
		})
	}
}

func TestFixedAmong(t *testing.T) {
	t.Parallel()
	ofOurs := slices.DeleteFunc(ruleFields(), func(name string) bool { return !strings.HasPrefix(name, "ours.") })
	for name, test := range map[string]struct {
		changed, mayChange, want []string
	}{
		"nothing changed":                   {mayChange: ruleFields()},
		"they may change nothing":           {changed: []string{"members.two_steps", "ours"}, want: []string{"members.two_steps", "ours"}},
		"the field is named":                {changed: []string{"members.two_steps"}, mayChange: []string{"members.two_steps"}},
		"another one is":                    {changed: []string{"members.two_steps"}, mayChange: []string{"guests.two_steps"}, want: []string{"members.two_steps"}},
		"the part is named":                 {changed: []string{"members.two_steps", "guests_allowed"}, mayChange: []string{"members"}, want: []string{"guests_allowed"}},
		"the part for non-human identities": {changed: []string{"non_human.networks"}, mayChange: []string{"non_human"}},
		"guests are not all that begins so": {changed: []string{"guests_allowed"}, mayChange: []string{"guests"}, want: []string{"guests_allowed"}},
		"a door begins, named whole":        {changed: []string{"ours", "ours.ways"}, mayChange: []string{"ours"}},
		"a door begins with every field":    {changed: []string{"ours", "ours.ways"}, mayChange: ofOurs},
		"a door begins with only some": {
			changed: []string{"ours", "ours.ways"}, mayChange: []string{"ours.ways", "ours.two_steps"}, want: []string{"ours"},
		},
		"a word on programs begins, and some of its fields are named": {
			changed: []string{"programs"}, mayChange: []string{"programs.allowed"}, want: []string{"programs"},
		},
		"a field of no part": {changed: []string{"later"}, mayChange: ruleFields(), want: []string{"later"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, test.want, fixedAmong(test.changed, test.mayChange))
		})
	}
}

func TestNarrows(t *testing.T) {
	t.Parallel()
	elsewhere := func(word string, tenantIDs ...string) identity.TenantRule {
		return identity.TenantRule{GuestsElsewhere: word, GuestsElsewhereTenantIDs: tenantIDs}
	}
	anywhere, nowhere := elsewhere(identity.GuestsElsewhereAnywhere), elsewhere(identity.GuestsElsewhereNowhere)
	named := func(tenantIDs ...string) identity.TenantRule {
		return elsewhere(identity.GuestsElsewhereNamed, tenantIDs...)
	}
	for name, test := range map[string]struct {
		was, next identity.TenantRule
		want      bool
	}{
		"anywhere stays":           {anywhere, anywhere, false},
		"anywhere to named":        {anywhere, named("beta"), true},
		"anywhere to nowhere":      {anywhere, nowhere, true},
		"named to anywhere":        {named("beta"), anywhere, false},
		"named stays":              {named("beta", "gamma"), named("beta", "gamma"), false},
		"named to nowhere":         {named("beta"), nowhere, true},
		"nowhere to anywhere":      {nowhere, anywhere, false},
		"nowhere to named":         {nowhere, named("beta"), false},
		"nowhere stays":            {nowhere, nowhere, false},
		"one company fewer":        {named("beta", "gamma"), named("beta"), true},
		"one company more":         {named("beta"), named("beta", "gamma"), false},
		"another company instead":  {named("beta"), named("gamma"), true},
		"a rule that says nothing": {identity.TenantRule{}, nowhere, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, test.want, narrows(test.was, test.next))
		})
	}
}

func TestLets(t *testing.T) {
	t.Parallel()
	named := identity.TenantRule{GuestsElsewhere: identity.GuestsElsewhereNamed, GuestsElsewhereTenantIDs: []string{"beta"}}
	assert.True(t, lets(identity.TenantRule{GuestsElsewhere: identity.GuestsElsewhereAnywhere}, "beta"))
	assert.True(t, lets(named, "beta"))
	assert.False(t, lets(named, "gamma"))
	assert.False(t, lets(identity.TenantRule{GuestsElsewhere: identity.GuestsElsewhereNowhere, GuestsElsewhereTenantIDs: []string{"beta"}}, "beta"))
	assert.False(t, lets(identity.TenantRule{GuestsElsewhere: "later"}, "beta"), "a word nobody knows lets nobody through")
}
