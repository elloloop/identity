package tenant

import (
	"slices"
	"strconv"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// ruleFloor is how long a project's passwords are at least in these tests.
const ruleFloor = int32(10)

// ruleWays are the settings of a project that allows every way.
func ruleWays(change ...func(ways *identity.ProjectWays)) identity.ProjectWays {
	ways := identity.ProjectWays{
		Allowed: []string{
			identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey,
			identity.WayProvider, identity.WayCompany, identity.WayAuthenticator, identity.WayRecoveryCode,
		},
		CompanySignIn: true, AppPasswords: true, MaxPhones: 1, MaxProviders: 1, NonHumanKeyMaxAgeSeconds: 90 * 24 * 3600,
	}
	for _, by := range change {
		by(&ways)
	}
	return ways
}

// ruleWithout takes ways off those a project allows.
func ruleWithout(gone ...string) func(ways *identity.ProjectWays) {
	return func(ways *identity.ProjectWays) {
		ways.Allowed = slices.DeleteFunc(ways.Allowed, func(way string) bool { return slices.Contains(gone, way) })
	}
}

// ruleRefused asserts why a call was refused, and that the sentence says it.
func ruleRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason, says string) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code, refused.Code)
	assert.Equal(t, reason, refused.Reason)
	assert.Contains(t, refused.Say, says)
}

// ruleSaid asserts that a check found nothing wrong where says is empty, and else that it named what is.
func ruleSaid(t *testing.T, err error, says string) {
	t.Helper()
	if says == "" {
		require.NoError(t, err)
		return
	}
	ruleRefused(t, err, connect.CodeInvalidArgument, refusal.RuleInvalid, says)
}

// ruleChangeFrom is the change from one rule to another with these doors, as a saving makes it.
func ruleChangeFrom(t *testing.T, was, rule identity.TenantRule, doors Doors) change {
	t.Helper()
	rule, err := WithDoors(rule, doors)
	require.NoError(t, err)
	c, err := changeOf(was, Saving{Rule: rule})
	require.NoError(t, err)
	return c
}

// ruleChecked checks a rule that is the first a company saves, in a project that allows every way but what change takes.
func ruleChecked(t *testing.T, rule identity.TenantRule, doors Doors, change ...func(*identity.ProjectWays)) error {
	t.Helper()
	return checkRule(ruleChangeFrom(t, ruleOf(), rule, doors), ruleWays(change...), ruleFloor)
}

func TestCheckRule(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		change func(r *identity.TenantRule, d *Doors)
		ways   []func(ways *identity.ProjectWays)
		says   string
	}{
		"one that says nothing": {change: func(*identity.TenantRule, *Doors) {}},
		"a full one that is right": {change: func(r *identity.TenantRule, d *Doors) {
			d.Members = identity.DoorRule{
				Ways: []string{"email_code", "password", "passkey"}, Address: identity.AddressTheOneTheyBelong, TwoSteps: true,
				AgainAfterSeconds: 3600, IdleSeconds: 3600, OwnWayToo: true, TakesStepsOfTenantIDs: []string{"beta"},
				VerifiedPhone: true, PhoneCallingCodes: []string{"44"}, Networks: []string{"192.0.2.0/24"},
			}
			d.Guests = identity.DoorRule{Ways: []string{"provider"}, Providers: []string{"google"}, TakesOtherTenantsSteps: true}
			d.Ours = &identity.DoorRule{Ways: []string{"phone_code", "company"}, Address: identity.AddressOnOurDomains}
			d.Children = &identity.DoorRule{Ways: []string{"password"}}
			d.NonHuman = identity.NonHumanRule{MayAdd: identity.NonHumanAddNobody, MaxKeyAgeSeconds: 7200, OwnerWithinSeconds: 7200}
			d.Programs = &identity.ProgramRule{Allowed: identity.ProgramsListed, LongestSeconds: 3600, GroupIDs: []string{"sales"}}
			r.GuestsElsewhere, r.GuestsElsewhereTenantIDs = identity.GuestsElsewhereNamed, []string{"beta"}
			r.GuestsEndAfterDays, r.AppPasswordsAllowed, r.PasswordMinLength = 90, true, 14
			r.AddressWays, r.AddressProviders = []string{"provider", "company"}, []string{"google"}
			r.AttachedPhonesAllowed, r.AttachedAddressesAllowed = true, true
		}},
		"a door for members":                {change: func(_ *identity.TenantRule, d *Doors) { d.Members.IdleSeconds = 1 }, says: "members.idle_seconds"},
		"a door for guests":                 {change: func(_ *identity.TenantRule, d *Doors) { d.Guests.IdleSeconds = 1 }, says: "guests.idle_seconds"},
		"a door for its own":                {change: func(_ *identity.TenantRule, d *Doors) { d.Ours = &identity.DoorRule{IdleSeconds: 1} }, says: "ours.idle_seconds"},
		"a door for children":               {change: func(_ *identity.TenantRule, d *Doors) { d.Children = &identity.DoorRule{IdleSeconds: 1} }, says: "children.idle_seconds"},
		"how addresses are proved":          {change: func(r *identity.TenantRule, _ *Doors) { r.AddressWays = []string{"password"} }, says: "address_ways"},
		"where addresses are used":          {change: func(r *identity.TenantRule, _ *Doors) { r.GuestsElsewhere = "later" }, says: "guests_elsewhere"},
		"attached to nothing":               {change: func(r *identity.TenantRule, _ *Doors) { r.AttachedPhonesAllowed = true }, ways: []func(*identity.ProjectWays){ruleWithout("phone_code")}, says: "attached_phones_allowed"},
		"the part for non-human identities": {change: func(_ *identity.TenantRule, d *Doors) { d.NonHuman.MayAdd = "later" }, says: "non_human.may_add"},
		"the part for programs":             {change: func(_ *identity.TenantRule, d *Doors) { d.Programs = &identity.ProgramRule{Allowed: "later"} }, says: "programs.allowed"},
		"a program's time of four minutes": {change: func(_ *identity.TenantRule, d *Doors) {
			d.Programs = &identity.ProgramRule{Allowed: identity.ProgramsAny, LongestSeconds: 240}
		}, says: "programs.longest_seconds"},
		"app passwords where none is":          {change: func(r *identity.TenantRule, _ *Doors) { r.AppPasswordsAllowed = true }, ways: []func(*identity.ProjectWays){func(w *identity.ProjectWays) { w.AppPasswords = false }}, says: "app_passwords_allowed"},
		"shorter passwords than the project's": {change: func(r *identity.TenantRule, _ *Doors) { r.PasswordMinLength = ruleFloor - 1 }, says: "password_min_length"},
		"as long as the project's":             {change: func(r *identity.TenantRule, _ *Doors) { r.PasswordMinLength = ruleFloor }},
		"as long as a password can be":         {change: func(r *identity.TenantRule, _ *Doors) { r.PasswordMinLength = 72 }},
		"longer than a password can be":        {change: func(r *identity.TenantRule, _ *Doors) { r.PasswordMinLength = 73 }, says: "password_min_length"},
		"fewer days than none":                 {change: func(r *identity.TenantRule, _ *Doors) { r.GuestsEndAfterDays = -1 }, says: "guests_end_after_days"},
		"ten years":                            {change: func(r *identity.TenantRule, _ *Doors) { r.GuestsEndAfterDays = 3650 }},
		"more than ten years":                  {change: func(r *identity.TenantRule, _ *Doors) { r.GuestsEndAfterDays = 3651 }, says: "guests_end_after_days"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rule, doors := ruleOf(), Doors{}
			test.change(&rule, &doors)
			ruleSaid(t, ruleChecked(t, rule, doors, test.ways...), test.says)
		})
	}
}

// The project changed after a company saved its rule. What the company leaves as it is stands, and what it touches has to
// be right by the project of today.
func TestCheckRuleOvertaken(t *testing.T) {
	t.Parallel()
	const year = 365 * 24 * 3600
	changed := func(by ...func(*identity.ProjectWays)) []func(*identity.ProjectWays) { return by }
	noAppPasswords := func(ways *identity.ProjectWays) { ways.AppPasswords = false }
	noCompanySignIn := func(ways *identity.ProjectWays) { ways.CompanySignIn = false }
	keysForADay := func(ways *identity.ProjectWays) { ways.NonHumanKeyMaxAgeSeconds = 24 * 3600 }
	for name, test := range map[string]struct {
		was    func(r *identity.TenantRule, d *Doors)
		change func(r *identity.TenantRule, d *Doors)
		ways   []func(ways *identity.ProjectWays)
		says   string
	}{
		"a way that is gone, and another field": {
			was:    func(_ *identity.TenantRule, d *Doors) { d.Members.Ways = []string{"email_code", "phone_code"} },
			change: func(r *identity.TenantRule, _ *Doors) { r.GuestsAllowed = false }, ways: changed(ruleWithout("phone_code")),
		},
		"a way that is gone, and another way beside it": {
			was:    func(_ *identity.TenantRule, d *Doors) { d.Members.Ways = []string{"email_code", "phone_code"} },
			change: func(_ *identity.TenantRule, d *Doors) { d.Members.Ways = append(d.Members.Ways, "passkey") }, ways: changed(ruleWithout("phone_code")),
			says: "members.ways has a way",
		},
		"a way that is gone for members, now for guests": {
			was:    func(_ *identity.TenantRule, d *Doors) { d.Members.Ways = []string{"email_code", "phone_code"} },
			change: func(_ *identity.TenantRule, d *Doors) { d.Guests.Ways = []string{"phone_code"} }, ways: changed(ruleWithout("phone_code")),
			says: "guests.ways has a way",
		},
		"a way that is gone, and something wrong behind it": {
			was:    func(_ *identity.TenantRule, d *Doors) { d.Members.Ways = []string{"email_code", "phone_code"} },
			change: func(_ *identity.TenantRule, d *Doors) { d.Children = &identity.DoorRule{IdleSeconds: 1} }, ways: changed(ruleWithout("phone_code")),
			says: "children.idle_seconds",
		},
		"a door nobody can meet, and another door": {
			was:    func(_ *identity.TenantRule, d *Doors) { d.Members.TwoSteps = true },
			change: func(_ *identity.TenantRule, d *Doors) { d.Guests.OwnWayToo = true }, ways: changed(func(ways *identity.ProjectWays) { ways.Allowed = []string{"email_code"} }),
		},
		"a door nobody can meet, and another field of it": {
			was:    func(_ *identity.TenantRule, d *Doors) { d.Members.TwoSteps = true },
			change: func(_ *identity.TenantRule, d *Doors) { d.Members.IdleSeconds = 600 }, ways: changed(func(ways *identity.ProjectWays) { ways.Allowed = []string{"email_code"} }),
			says: "members cannot be met",
		},
		"app passwords that are gone": {
			was:    func(r *identity.TenantRule, _ *Doors) { r.AppPasswordsAllowed = true },
			change: func(r *identity.TenantRule, _ *Doors) { r.GuestsAllowed = false }, ways: changed(noAppPasswords),
		},
		"keys that are older than they may be": {
			was:    func(_ *identity.TenantRule, d *Doors) { d.NonHuman.MaxKeyAgeSeconds = 7 * 24 * 3600 },
			change: func(_ *identity.TenantRule, d *Doors) { d.NonHuman.MayAdd = identity.NonHumanAddNobody }, ways: changed(keysForADay),
		},
		"older ones still": {
			was:    func(_ *identity.TenantRule, d *Doors) { d.NonHuman.MaxKeyAgeSeconds = 7 * 24 * 3600 },
			change: func(_ *identity.TenantRule, d *Doors) { d.NonHuman.MaxKeyAgeSeconds = year }, ways: changed(keysForADay),
			says: "non_human.max_key_age_seconds",
		},
		"its own sign-in proves addresses, and companies bring none any more": {
			was:    func(r *identity.TenantRule, _ *Doors) { r.AddressWays = []string{"company"} },
			change: func(r *identity.TenantRule, _ *Doors) { r.GuestsAllowed = false }, ways: changed(noCompanySignIn),
		},
		"and a code beside it": {
			was:    func(r *identity.TenantRule, _ *Doors) { r.AddressWays = []string{"company"} },
			change: func(r *identity.TenantRule, _ *Doors) { r.AddressWays = append(r.AddressWays, "email_code") }, ways: changed(noCompanySignIn),
			says: "address_ways may not name company",
		},
		"passwords that are shorter than they may be": {
			was:    func(r *identity.TenantRule, _ *Doors) { r.PasswordMinLength = ruleFloor - 2 },
			change: func(r *identity.TenantRule, _ *Doors) { r.GuestsAllowed = false },
		},
		"another length that is too short": {
			was:    func(r *identity.TenantRule, _ *Doors) { r.PasswordMinLength = ruleFloor - 2 },
			change: func(r *identity.TenantRule, _ *Doors) { r.PasswordMinLength = ruleFloor - 1 },
			says:   "password_min_length",
		},
		"what was right, and is wrong by another field": {
			was:    func(r *identity.TenantRule, _ *Doors) { r.AttachedPhonesAllowed = true },
			change: func(_ *identity.TenantRule, d *Doors) { d.Members.Ways = []string{"passkey"} },
			says:   "attached_phones_allowed",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			was, doors := ruleOf(), Doors{}
			test.was(&was, &doors)
			was, doors = tidied(was, doors)
			was, err := WithDoors(was, doors)
			require.NoError(t, err)
			next := was
			test.change(&next, &doors)
			ruleSaid(t, checkRule(ruleChangeFrom(t, was, next, doors), ruleWays(test.ways...), ruleFloor), test.says)
		})
	}
}

func TestChangeTouches(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		fields []string
		field  string
		want   bool
	}{
		"the field":                   {[]string{"guests_allowed", "members.ways"}, "members.ways", true},
		"another of its part":         {[]string{"members.address"}, "members.ways", false},
		"the whole of its part":       {[]string{"ours"}, "ours.ways", true},
		"a part, by a field of it":    {[]string{"members.address"}, "members", true},
		"a part, by a field like it":  {[]string{"guests_allowed"}, "guests", false},
		"a field, by one of its part": {[]string{"guests.ways"}, "guests_allowed", false},
		"nothing":                     {nil, "members", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, test.want, change{fields: test.fields}.touches(test.field))
		})
	}
}

func TestFaultsOf(t *testing.T) {
	t.Parallel()

	t.Run("everything that is wrong, each once", func(t *testing.T) {
		t.Parallel()
		rule, err := WithDoors(ruleOf(func(r *identity.TenantRule) {
			r.AppPasswordsAllowed, r.GuestsEndAfterDays, r.AddressWays = true, -1, []string{"password"}
			r.AttachedPhonesAllowed, r.AttachedAddressesAllowed = true, true
		}), Doors{
			Members:  identity.DoorRule{Ways: []string{"passkey"}, IdleSeconds: 1, Networks: []string{"here"}},
			Guests:   identity.DoorRule{Ways: []string{"authenticator"}},
			Ours:     &identity.DoorRule{Ways: []string{"phone_code"}},
			NonHuman: identity.NonHumanRule{MayAdd: "later", Networks: []string{"there"}},
			Programs: &identity.ProgramRule{Allowed: "later", LongestSeconds: 1},
		})
		require.NoError(t, err)
		found, err := faultsOf(rule, ruleWays(ruleWithout("phone_code", "email_code"), func(ways *identity.ProjectWays) { ways.AppPasswords = false }))
		require.NoError(t, err)
		fields := make([]string, len(found))
		for i, wrong := range found {
			fields[i] = wrong.field
			assert.Contains(t, wrong.says, wrong.field+" ")
		}
		assert.ElementsMatch(t, []string{
			"members.idle_seconds", "members.networks", "guests", "ours.ways", "app_passwords_allowed", "guests_end_after_days",
			"address_ways", "attached_phones_allowed", "attached_addresses_allowed", "non_human.may_add", "non_human.networks",
			"programs.allowed", "programs.longest_seconds",
		}, fields)
	})

	t.Run("a field that is wrong by another one", func(t *testing.T) {
		t.Parallel()
		rule, err := WithDoors(ruleOf(func(r *identity.TenantRule) {
			r.AddressWays, r.AddressProviders, r.GuestsEndAfterDays = []string{"provider"}, []string{"apple"}, -1
		}), Doors{Ours: &identity.DoorRule{Ways: []string{"provider"}, Providers: []string{"google"}, Address: identity.AddressOnOurDomains}})
		require.NoError(t, err)
		found, err := faultsOf(rule, ruleWays(func(ways *identity.ProjectWays) { ways.Allowed = []string{"phone_code", "provider"} }))
		require.NoError(t, err)
		assert.Equal(t, []string{"guests_end_after_days", "ours.ways"}, []string{found[0].field, found[1].field})
		assert.Len(t, found, 2, "a provider none of whose addresses count is wrong once, with or without the ways")
	})

	t.Run("a project nobody can come in to", func(t *testing.T) {
		t.Parallel()
		_, err := faultsOf(ruleOf(), ruleWays(func(ways *identity.ProjectWays) { ways.Allowed = nil }))
		assert.ErrorContains(t, err, "wrong in members even without it", "it is not asked for ever")
	})

	t.Run("a rule that cannot be read", func(t *testing.T) {
		t.Parallel()
		_, err := faultsOf(ruleOf(func(r *identity.TenantRule) { r.Members = ruleRaw(`{"later":1}`) }), ruleWays())
		assert.ErrorContains(t, err, "judging the rule of company acme")
	})
}

// Whatever a rule may be wrong in can be taken out of it, so that what is wrong behind it is found too.
func TestWithout(t *testing.T) {
	t.Parallel()
	never := []string{"guests_allowed", "guests_elsewhere", "guests_elsewhere_tenant_ids", "password_min_length"} // The door never says these.
	full := ruleOf(func(r *identity.TenantRule) {
		r.Members, r.Guests, r.Ours, r.Children = ruleRaw(`{"two_steps":true}`), ruleRaw(`{"two_steps":true}`), ruleRaw(`{"two_steps":true}`), ruleRaw(`{"two_steps":true}`)
	})
	for _, field := range ruleFields() {
		rule, err := without(full, field)
		if slices.Contains(never, field) {
			require.ErrorContains(t, err, "cannot do without", field)
			continue
		}
		require.NoError(t, err, field)
		_, err = ReadDoors(rule)
		require.NoError(t, err, field)
	}
	rule, err := without(full, "members.two_steps")
	require.NoError(t, err)
	assert.JSONEq(t, `{}`, string(rule.Members))
	assert.JSONEq(t, `{"two_steps":true}`, string(rule.Guests))
	assert.JSONEq(t, `{"two_steps":true}`, string(full.Members), "the rule given is as it was")
	rule, err = without(full, "ours")
	require.NoError(t, err)
	assert.JSONEq(t, `{}`, string(rule.Ours))
	_, err = without(ruleOf(func(r *identity.TenantRule) { r.Members = ruleRaw(`[]`) }), "members.ways")
	assert.ErrorContains(t, err, "reading members of the rule of company acme")
}

func TestCheckDoor(t *testing.T) {
	t.Parallel()
	const year = 366 * 24 * 3600
	manyNetworks := make([]string, 101)
	for n := range manyNetworks {
		manyNetworks[n] = "10.0." + strconv.Itoa(n) + ".0/24"
	}
	for name, test := range map[string]struct {
		part string
		door identity.DoorRule
		ways []func(ways *identity.ProjectWays)
		says string
	}{
		"one that asks nothing":               {},
		"a way the project does not allow":    {door: identity.DoorRule{Ways: []string{"passkey", "password"}}, ways: []func(*identity.ProjectWays){ruleWithout("password")}, says: "members.ways"},
		"a way there is not":                  {door: identity.DoorRule{Ways: []string{"passkey", "later"}}, says: "members.ways"},
		"a recovery code by name":             {door: identity.DoorRule{Ways: []string{"password", "recovery_code"}}, says: "recovery_code"},
		"a provider, and which":               {door: identity.DoorRule{Ways: []string{"provider"}, Providers: []string{"google"}}},
		"which provider where any way is":     {door: identity.DoorRule{Providers: []string{"google"}}},
		"which provider without the way":      {door: identity.DoorRule{Ways: []string{"passkey"}, Providers: []string{"google"}}, says: "members.providers"},
		"which provider where there are none": {door: identity.DoorRule{Providers: []string{"google"}}, ways: []func(*identity.ProjectWays){ruleWithout("provider")}, says: "members.providers"},
		"a word for addresses nobody knows":   {door: identity.DoorRule{Address: "later"}, says: "members.address"},
		"members on its own domains":          {door: identity.DoorRule{Address: identity.AddressOnOurDomains}},
		"guests on its own domains":           {part: "guests", door: identity.DoorRule{Address: identity.AddressOnOurDomains}, says: "guests.address"},
		"again after 299 seconds":             {door: identity.DoorRule{AgainAfterSeconds: 299}, says: "members.again_after_seconds"},
		"again after 300 seconds":             {door: identity.DoorRule{AgainAfterSeconds: 300}},
		"again after less than none":          {door: identity.DoorRule{AgainAfterSeconds: -300}, says: "members.again_after_seconds"},
		"again after more than a year":        {door: identity.DoorRule{AgainAfterSeconds: year + 1}, says: "members.again_after_seconds"},
		"unused for 299 seconds":              {door: identity.DoorRule{IdleSeconds: 299}, says: "members.idle_seconds"},
		"unused for 300 seconds":              {door: identity.DoorRule{IdleSeconds: 300}},
		"unused for more than a year":         {door: identity.DoorRule{IdleSeconds: year + 1}, says: "members.idle_seconds"},
		"countries of a phone not asked for":  {door: identity.DoorRule{PhoneCallingCodes: []string{"44"}}, says: "members.phone_calling_codes"},
		"countries of a phone":                {door: identity.DoorRule{VerifiedPhone: true, PhoneCallingCodes: []string{"1", "1684", "44"}}},
		"a country with a letter":             {door: identity.DoorRule{VerifiedPhone: true, PhoneCallingCodes: []string{"4a"}}, says: "members.phone_calling_codes"},
		"a country with a zero before it":     {door: identity.DoorRule{VerifiedPhone: true, PhoneCallingCodes: []string{"044"}}, says: "members.phone_calling_codes"},
		"a country of five digits":            {door: identity.DoorRule{VerifiedPhone: true, PhoneCallingCodes: []string{"12345"}}, says: "members.phone_calling_codes"},
		"every company's steps and some":      {door: identity.DoorRule{TakesOtherTenantsSteps: true, TakesStepsOfTenantIDs: []string{"beta"}}, says: "members.takes_steps_of_tenant_ids"},
		"every company's steps":               {door: identity.DoorRule{TakesOtherTenantsSteps: true}},
		"some companies' steps":               {door: identity.DoorRule{TakesStepsOfTenantIDs: []string{"beta"}}},
		"networks":                            {door: identity.DoorRule{Networks: []string{"192.0.2.7", "2001:db8::/32"}}},
		"a network that is none":              {door: identity.DoorRule{Networks: []string{"192.0.2.0/33"}}, says: "members.networks"},
		"two networks written as one":         {door: identity.DoorRule{Networks: []string{"192.0.2.0/24, 198.51.100.0/24"}}, says: "members.networks"},
		"every address":                       {door: identity.DoorRule{Networks: []string{"192.0.2.0/24", "0.0.0.0/0"}}, says: "members.networks"},
		"every address of the longer kind":    {door: identity.DoorRule{Networks: []string{"::/0"}}, says: "members.networks"},
		"as many networks as may be":          {door: identity.DoorRule{Networks: manyNetworks[1:]}},
		"one network more":                    {door: identity.DoorRule{Networks: manyNetworks}, says: "members.networks"},
		"two steps with codes alone":          {door: identity.DoorRule{Ways: []string{"email_code"}, TwoSteps: true}, says: "members cannot be met"},
		"nothing but an authenticator":        {part: "children", door: identity.DoorRule{Ways: []string{"authenticator"}}, says: "children cannot be met"},
		"a proved phone where there are none": {door: identity.DoorRule{VerifiedPhone: true}, ways: []func(*identity.ProjectWays){ruleWithout("phone_code")}, says: "members cannot be met"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			doors := Doors{Members: test.door}
			switch test.part {
			case partGuests:
				doors = Doors{Guests: test.door}
			case partChildren:
				doors = Doors{Children: &test.door}
			}
			ruleSaid(t, ruleChecked(t, ruleOf(), doors, test.ways...), test.says)
		})
	}

	t.Run("guests on its own domains where it takes no guests", func(t *testing.T) {
		t.Parallel()
		rule := ruleOf(func(r *identity.TenantRule) { r.GuestsAllowed = false })
		require.NoError(t, ruleChecked(t, rule, Doors{Guests: identity.DoorRule{Address: identity.AddressOnOurDomains}}))
	})
}

func TestCheckProviders(t *testing.T) {
	t.Parallel()
	google := identity.DoorRule{Providers: []string{"google"}}
	apple := identity.DoorRule{Providers: []string{"apple", "google"}}
	proves := func(providers ...string) identity.TenantRule {
		return ruleOf(func(r *identity.TenantRule) { r.AddressWays, r.AddressProviders = []string{"provider"}, providers })
	}
	for name, test := range map[string]struct {
		rule  identity.TenantRule
		doors Doors
		says  string
	}{
		"none named":                 {rule: ruleOf()},
		"one it offers":              {rule: proves("google"), doors: Doors{Members: google, Ours: &google}},
		"another for members":        {rule: ruleOf(), doors: Doors{Members: apple}, says: "members.providers"},
		"another for guests":         {rule: ruleOf(), doors: Doors{Guests: apple}, says: "guests.providers"},
		"another for its own":        {rule: ruleOf(), doors: Doors{Ours: &apple}, says: "ours.providers"},
		"another for children":       {rule: ruleOf(), doors: Doors{Children: &apple}, says: "children.providers"},
		"another to prove addresses": {rule: proves("apple"), says: "address_providers"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ruleSaid(t, checkProviders(ruleChangeFrom(t, ruleOf(), test.rule, test.doors), []string{"google"}), test.says)
		})
	}

	t.Run("one it offers no more", func(t *testing.T) {
		t.Parallel()
		was, err := WithDoors(ruleOf(), Doors{Members: apple})
		require.NoError(t, err)
		require.NoError(t, checkProviders(ruleChangeFrom(t, was, was, Doors{Members: apple, Guests: google}), []string{"google"}), "nobody touched it")
		alone := identity.DoorRule{Providers: []string{"apple"}}
		ruleSaid(t, checkProviders(ruleChangeFrom(t, was, was, Doors{Members: alone}), []string{"google"}), "members.providers")
	})
}

func TestCheckAddressWays(t *testing.T) {
	t.Parallel()
	by := func(ways ...string) identity.TenantRule {
		return ruleOf(func(r *identity.TenantRule) { r.AddressWays = ways })
	}
	google := by("provider")
	google.AddressProviders = []string{"google"}
	asks := func(address string, ways ...string) identity.DoorRule {
		return identity.DoorRule{Address: address, Ways: ways}
	}
	ours := func(address string, ways ...string) *identity.DoorRule { d := asks(address, ways...); return &d }
	for name, test := range map[string]struct {
		rule  identity.TenantRule
		doors Doors
		ways  []func(ways *identity.ProjectWays)
		says  string
	}{
		"nothing said":                 {rule: by()},
		"a code":                       {rule: by("email_code")},
		"a provider":                   {rule: google},
		"its own sign-in":              {rule: by("company")},
		"a password":                   {rule: by("password"), says: "address_ways"},
		"a phone":                      {rule: by("email_code", "phone_code"), says: "address_ways"},
		"one the project does not use": {rule: google, ways: []func(*identity.ProjectWays){ruleWithout("provider")}, says: "address_ways"},
		"a provider without its name":  {rule: by("provider"), says: "address_providers"},
		"its own sign-in where companies have none": {
			rule: by("company"), ways: []func(*identity.ProjectWays){func(w *identity.ProjectWays) { w.CompanySignIn = false }}, says: "address_ways",
		},
		"members by codes, their addresses by a provider": {
			rule: google, doors: Doors{Members: asks(identity.AddressOnOurDomains, "email_code")}, says: "members.ways",
		},
		"members by a provider, their addresses by the code nobody named": {
			rule: by(), doors: Doors{Members: asks(identity.AddressOnOurDomains, "provider")}, says: "members.ways",
		},
		"members by their own sign-in, their addresses by what is usual": {rule: by(), doors: Doors{Members: asks(identity.AddressOnOurDomains, "company")}},
		"members by a passkey, their addresses by a provider":            {rule: google, doors: Doors{Members: asks(identity.AddressOnOurDomains, "passkey")}},
		"members by codes to any address":                                {rule: google, doors: Doors{Members: asks(identity.AddressAny, "email_code")}},
		"members by codes to the address they belong by, which may be on no domain of its own": {
			rule: google, doors: Doors{Members: asks(identity.AddressTheOneTheyBelong, "email_code")},
		},
		"any way of members":                              {rule: google, doors: Doors{Members: asks(identity.AddressOnOurDomains)}},
		"its own by codes, their addresses by a provider": {rule: google, doors: Doors{Ours: ours(identity.AddressTheOneTheyBelong, "email_code")}, says: "ours.ways"},
		"its own by codes to any address":                 {rule: google, doors: Doors{Ours: ours(identity.AddressAny, "email_code")}},
		"its own by a password too":                       {rule: google, doors: Doors{Ours: ours(identity.AddressOnOurDomains, "email_code", "password")}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ruleSaid(t, ruleChecked(t, test.rule, test.doors, test.ways...), test.says)
		})
	}
}

func TestCheckElsewhere(t *testing.T) {
	t.Parallel()
	many := make([]string, elsewhereMost+1)
	for n := range many {
		many[n] = "company-" + strconv.Itoa(n)
	}
	for name, test := range map[string]struct {
		word      string
		tenantIDs []string
		says      string
	}{
		"anywhere":            {word: identity.GuestsElsewhereAnywhere},
		"nowhere":             {word: identity.GuestsElsewhereNowhere},
		"named":               {word: identity.GuestsElsewhereNamed, tenantIDs: []string{"beta"}},
		"another word":        {word: "later", says: "guests_elsewhere must"},
		"named with none":     {word: identity.GuestsElsewhereNamed, says: "guests_elsewhere_tenant_ids"},
		"the company itself":  {word: identity.GuestsElsewhereNamed, tenantIDs: []string{"acme", "beta"}, says: "guests_elsewhere_tenant_ids"},
		"as many as there be": {word: identity.GuestsElsewhereNamed, tenantIDs: many[1:]},
		"one more":            {word: identity.GuestsElsewhereNamed, tenantIDs: many, says: "guests_elsewhere_tenant_ids"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ruleSaid(t, checkElsewhere(ruleOf(func(r *identity.TenantRule) {
				r.GuestsElsewhere, r.GuestsElsewhereTenantIDs = test.word, test.tenantIDs
			})), test.says)
		})
	}
}

func TestCheckAttached(t *testing.T) {
	t.Parallel()
	phones := ruleOf(func(r *identity.TenantRule) { r.AttachedPhonesAllowed = true })
	addresses := ruleOf(func(r *identity.TenantRule) { r.AttachedAddressesAllowed = true })
	by := func(ways ...string) identity.DoorRule { return identity.DoorRule{Ways: ways} }
	byPhone, byPasskey := by("phone_code"), by("passkey")
	for name, test := range map[string]struct {
		rule  identity.TenantRule
		doors Doors
		ways  []func(ways *identity.ProjectWays)
		says  string
	}{
		"neither":                                 {rule: ruleOf(), doors: Doors{Members: byPasskey, Guests: byPasskey}},
		"phones where members come by them":       {rule: phones, doors: Doors{Members: by("password", "phone_code"), Guests: byPasskey}},
		"phones where only guests do":             {rule: phones, doors: Doors{Members: byPasskey, Guests: byPhone}, says: "attached_phones_allowed"},
		"phones where only its own do":            {rule: phones, doors: Doors{Members: byPasskey, Ours: &byPhone}},
		"phones where only children do":           {rule: phones, doors: Doors{Members: byPasskey, Children: &byPhone}},
		"phones where nobody does":                {rule: phones, doors: Doors{Members: byPasskey, Ours: &byPasskey}, says: "attached_phones_allowed"},
		"addresses where nobody takes a code":     {rule: addresses, doors: Doors{Members: byPhone}, says: "attached_addresses_allowed"},
		"addresses where members take one":        {rule: addresses, doors: Doors{Members: by("email_code")}},
		"no way named, and the project has it":    {rule: phones},
		"no way named, and the project has not":   {rule: phones, ways: []func(*identity.ProjectWays){ruleWithout("phone_code")}, says: "attached_phones_allowed"},
		"no way named, and the project mails not": {rule: addresses, ways: []func(*identity.ProjectWays){ruleWithout("email_code")}, says: "attached_addresses_allowed"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ruleSaid(t, ruleChecked(t, test.rule, test.doors, test.ways...), test.says)
		})
	}
}

func TestCheckNonHuman(t *testing.T) {
	t.Parallel()
	const most = int64(90 * 24 * 3600)
	for name, test := range map[string]struct {
		rule identity.NonHumanRule
		ways []func(ways *identity.ProjectWays)
		says string
	}{
		"nothing said":                   {},
		"nobody":                         {rule: identity.NonHumanRule{MayAdd: identity.NonHumanAddNobody}},
		"owners and admins":              {rule: identity.NonHumanRule{MayAdd: identity.NonHumanAddOwnersAdmins}},
		"members":                        {rule: identity.NonHumanRule{MayAdd: identity.NonHumanAddMembers}},
		"another word":                   {rule: identity.NonHumanRule{MayAdd: "admins"}, says: "non_human.may_add"},
		"a key as old as the project's":  {rule: identity.NonHumanRule{MaxKeyAgeSeconds: most}},
		"a key older than the project's": {rule: identity.NonHumanRule{MaxKeyAgeSeconds: most + 1}, says: "non_human.max_key_age_seconds"},
		"any age where the project says none": {
			rule: identity.NonHumanRule{MaxKeyAgeSeconds: most + 1},
			ways: []func(*identity.ProjectWays){func(w *identity.ProjectWays) { w.NonHumanKeyMaxAgeSeconds = 0 }},
		},
		"a key of an hour":               {rule: identity.NonHumanRule{MaxKeyAgeSeconds: 3600}},
		"a key of a second less":         {rule: identity.NonHumanRule{MaxKeyAgeSeconds: 3599}, says: "non_human.max_key_age_seconds"},
		"its owner within an hour":       {rule: identity.NonHumanRule{OwnerWithinSeconds: 3600}},
		"its owner within a second less": {rule: identity.NonHumanRule{OwnerWithinSeconds: 3599}, says: "non_human.owner_within_seconds"},
		"a time before now":              {rule: identity.NonHumanRule{OwnerWithinSeconds: -3600}, says: "non_human.owner_within_seconds"},
		"a network":                      {rule: identity.NonHumanRule{Networks: []string{"192.0.2.0/24"}}},
		"a network that is none":         {rule: identity.NonHumanRule{Networks: []string{"the office"}}, says: "non_human.networks"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ruleSaid(t, ruleChecked(t, ruleOf(), Doors{NonHuman: test.rule}, test.ways...), test.says)
		})
	}
}

func TestTakesOnlyItsOwnSignIn(t *testing.T) {
	t.Parallel()
	byItself := identity.TenantRule{AddressWays: []string{"company"}}
	ours := func(ways ...string) *identity.DoorRule {
		return &identity.DoorRule{Ways: ways, Address: identity.AddressAny}
	}
	for name, test := range map[string]struct {
		rule    identity.TenantRule
		members identity.DoorRule
		ours    *identity.DoorRule
		want    bool
	}{
		"no way named":                      {members: ruleAny()},
		"its own sign-in":                   {members: *ours("company"), want: true},
		"and a passkey":                     {members: *ours("passkey", "company")},
		"and an authenticator after it":     {members: *ours("company", "authenticator"), want: true},
		"and a code to any address":         {rule: byItself, members: *ours("email_code", "company")},
		"nothing of its own":                {members: *ours("passkey")},
		"for its own alone":                 {members: ruleAny(), ours: ours("company"), want: true},
		"for members, and more for its own": {members: *ours("company"), ours: ours("passkey"), want: true},
		"and a code, while only it proves an address": {
			rule: byItself, members: identity.DoorRule{Ways: []string{"email_code", "company"}, Address: identity.AddressOnOurDomains}, want: true,
		},
		"and a code, while a code proves an address too": {
			rule:    identity.TenantRule{AddressWays: []string{"email_code", "company"}},
			members: identity.DoorRule{Ways: []string{"email_code", "company"}, Address: identity.AddressOnOurDomains},
		},
		"and a password, while only it proves an address": {
			rule: byItself, members: identity.DoorRule{Ways: []string{"password", "company"}, Address: identity.AddressOnOurDomains},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, test.want, takesOnlyItsOwnSignIn(test.rule, Doors{Members: test.members, Ours: test.ours}))
		})
	}
}

func TestCheckBreakGlass(t *testing.T) {
	t.Parallel()
	owners := []string{"alice", "bob"} // Carol is an admin, and Dave an owner whose place is paused.
	for name, test := range map[string]struct {
		named, ready []string
		onlyOwn      bool
		reason       refusal.Reason
	}{
		"one owner":              {named: []string{"alice"}},
		"both":                   {named: owners},
		"an admin":               {named: []string{"alice", "carol"}, reason: refusal.RuleBreakGlassNotOwner},
		"an owner who is paused": {named: []string{"dave"}, reason: refusal.RuleBreakGlassNotOwner},
		"nobody":                 {reason: refusal.RuleBreakGlassNotOwner},
		"only its own sign-in, and nobody has a second": {named: owners, onlyOwn: true, reason: refusal.RuleNeedsBreakGlass},
		"only its own sign-in, and one of two is ready": {named: owners, ready: []string{"bob"}, onlyOwn: true},
		"only its own sign-in, and who is ready is not named": {
			named: []string{"alice"}, ready: []string{"bob"}, onlyOwn: true, reason: refusal.RuleNeedsBreakGlass,
		},
		"another rule, and nobody has a second": {named: owners},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := checkBreakGlass(test.named, owners, test.ready, test.onlyOwn)
			if test.reason == "" {
				require.NoError(t, err)
				return
			}
			ruleRefused(t, err, connect.CodeFailedPrecondition, test.reason, "break_glass_user_ids")
		})
	}
}
