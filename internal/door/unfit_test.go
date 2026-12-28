package door

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// unfitProject allows every way, and app passwords.
func unfitProject(without ...string) identity.ProjectWays {
	project := identity.ProjectWays{AppPasswords: true, CompanySignIn: true, NonHumanKeyMaxAgeSeconds: 86400}
	for _, way := range []string{
		identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey, identity.WayProvider,
		identity.WayCompany, identity.WayAuthenticator, identity.WayRecoveryCode,
	} {
		left := false
		for _, gone := range without {
			left = left || gone == way
		}
		if !left {
			project.Allowed = append(project.Allowed, way)
		}
	}
	return project
}

// unfitRule is a rule that takes whatever the project allows, with what change does to it.
func unfitRule(change func(rule *identity.TenantRule)) identity.TenantRule {
	rule := identity.TenantRule{Members: json.RawMessage(`{}`), Guests: json.RawMessage(`{}`), NonHuman: json.RawMessage(`{}`), GuestsAllowed: true}
	change(&rule)
	return rule
}

func TestUnfitDoor(t *testing.T) {
	t.Parallel()
	all := unfitProject()
	for _, tc := range []struct {
		name    string
		project identity.ProjectWays
		door    string
		want    string // what follows the name of the door, and empty where it fits
	}{
		{"nothing asked", all, `{}`, ""},
		{"everything asked", all, `{"ways":["passkey","provider"],"providers":["google"],"address":"the_one_they_belong_by","two_steps":true,"again_after_seconds":300,"idle_seconds":31622400,"verified_phone":true,"phone_calling_codes":["1","1684"],"own_way_too":true,"takes_steps_of_tenant_ids":["acme"],"networks":["203.0.113.0/24"]}`, ""},
		{"a recovery code by name", all, `{"ways":["authenticator","passkey","recovery_code"]}`, ".ways may not name recovery_code, which is taken wherever an authenticator is"},
		{"a way that is off", unfitProject(identity.WayPhoneCode), `{"ways":["phone_code","passkey"]}`, ".ways has a way that this product does not allow"},
		{"a provider without the way", all, `{"ways":["passkey"],"providers":["google"]}`, ".providers must be empty where %.ways does not take a provider"},
		{"a provider where the project has none", unfitProject(identity.WayProvider), `{"providers":["google"]}`, ".providers must be empty where %.ways does not take a provider"},
		{"a provider in capitals", all, `{"providers":["Google"]}`, ".providers must have each provider by its name here, in small letters"},
		{"a provider without a name", all, `{"providers":[""]}`, ".providers must have each provider by its name here, in small letters"},
		{"another word for the address", all, `{"address":"elsewhere"}`, ".address must be one of its words"},
		{"steps again too soon", all, `{"again_after_seconds":299}`, ".again_after_seconds must be 0, or from 300 to a year"},
		{"steps again too late", all, `{"again_after_seconds":31622401}`, ".again_after_seconds must be 0, or from 300 to a year"},
		{"a time below zero", all, `{"again_after_seconds":-1}`, ".again_after_seconds must be 0, or from 300 to a year"},
		{"closed too soon", all, `{"idle_seconds":1}`, ".idle_seconds must be 0, or from 300 to a year"},
		{"countries of a phone that is not asked for", all, `{"phone_calling_codes":["44"]}`, ".phone_calling_codes must be empty where %.verified_phone is off"},
		{"a country with a zero", all, `{"verified_phone":true,"phone_calling_codes":["044"]}`, ".phone_calling_codes must be calling codes of one to four digits, without a zero before them"},
		{"every company's steps and one's", all, `{"takes_other_tenants_steps":true,"takes_steps_of_tenant_ids":["acme"]}`, ".takes_steps_of_tenant_ids must be empty where %.takes_other_tenants_steps is on, which takes every company's"},
		{"a second step alone", all, `{"ways":["authenticator"]}`, " cannot be met: nobody could come in with the ways this product allows"},
		{"two steps nobody can do", unfitProject(identity.WayPasskey, identity.WayCompany, identity.WayAuthenticator), `{"two_steps":true}`, " cannot be met: nobody could come in with the ways this product allows"},
		{"a phone nobody can prove", unfitProject(identity.WayPhoneCode), `{"verified_phone":true}`, " cannot be met: nobody could come in with the ways this product allows"},
		{"one address and no network", all, `{"networks":["203.0.113.7"]}`, ".networks must be networks such as 203.0.113.0/24, written in full, and none of them every address"},
		{"more networks than anybody reads", all, `{"networks":["203.0.113.0/24"` + strings.Repeat(`,"203.0.113.0/24"`, 100) + `]}`, ".networks may name at most 100"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for name, rule := range map[string]identity.TenantRule{
				partMembers:  unfitRule(func(rule *identity.TenantRule) { rule.Members = json.RawMessage(tc.door) }),
				partGuests:   unfitRule(func(rule *identity.TenantRule) { rule.Guests = json.RawMessage(tc.door) }),
				partOurs:     unfitRule(func(rule *identity.TenantRule) { rule.Ours = json.RawMessage(tc.door) }),
				partChildren: unfitRule(func(rule *identity.TenantRule) { rule.Children = json.RawMessage(tc.door) }),
				GroupPart(1): unfitRule(func(rule *identity.TenantRule) { rule.Groups = groupRuledList("nurses", `{}`, "doctors", tc.door) }),
			} {
				want := ""
				if tc.want != "" {
					want = name + strings.ReplaceAll(tc.want, "%", name)
				}
				got, err := Unfit(rule, tc.project)
				require.NoError(t, err, name)
				assert.Equal(t, want, got)
			}
		})
	}
}

func TestUnfit(t *testing.T) {
	t.Parallel()
	all := unfitProject()
	const onOurs, nobody = `{"address":"on_our_domains"}`, `{"ways":["authenticator"]}`
	for _, tc := range []struct {
		name    string
		project identity.ProjectWays
		change  func(rule *identity.TenantRule)
		want    string // empty where it fits
	}{
		{"nothing said", all, func(*identity.TenantRule) {}, ""},
		{"everything on", all, func(rule *identity.TenantRule) {
			rule.AppPasswordsAllowed, rule.AttachedPhonesAllowed, rule.AttachedAddressesAllowed = true, true, true
			rule.GuestsEndAfterDays = 3650
			rule.AddressWays, rule.AddressProviders = []string{identity.WayEmailCode, identity.WayProvider, identity.WayCompany}, []string{"google"}
			rule.NonHuman = json.RawMessage(`{"may_add":"members","max_key_age_seconds":86400,"owner_within_seconds":3600,"networks":["2001:db8::/32"]}`)
		}, ""},
		{"a door for guests nobody can meet", all, func(rule *identity.TenantRule) { rule.Guests = json.RawMessage(nobody) }, "guests cannot be met: nobody could come in with the ways this product allows"},
		{"the same, and no guests", all, func(rule *identity.TenantRule) { rule.Guests, rule.GuestsAllowed = json.RawMessage(nobody), false }, ""},
		{"guests with an address of the company's", all, func(rule *identity.TenantRule) { rule.Guests = json.RawMessage(onOurs) }, "guests.address may not ask for an address on the company's own domains, as no guest from elsewhere has one"},
		{"the same, and no guests at all", all, func(rule *identity.TenantRule) { rule.Guests, rule.GuestsAllowed = json.RawMessage(onOurs), false }, ""},
		{"no app passwords in the project", identity.ProjectWays{Allowed: all.Allowed}, func(rule *identity.TenantRule) { rule.AppPasswordsAllowed = true }, "app_passwords_allowed must be off, as this product has no app passwords"},
		{"guests for longer than anybody plans", all, func(rule *identity.TenantRule) { rule.GuestsEndAfterDays = 3651 }, "guests_end_after_days must be from 0 to 3650"},
		{"guests for less than a day", all, func(rule *identity.TenantRule) { rule.GuestsEndAfterDays = -1 }, "guests_end_after_days must be from 0 to 3650"},
		{"an address proved by a password", all, func(rule *identity.TenantRule) { rule.AddressWays = []string{identity.WayPassword} }, "address_ways may be email_code, provider and company, as nothing else proves an address"},
		{"an address proved by a way that is off", unfitProject(identity.WayCompany), func(rule *identity.TenantRule) { rule.AddressWays = []string{identity.WayCompany} }, "address_ways has a way that this product does not allow"},
		{"an address proved by a provider, and none named", all, func(rule *identity.TenantRule) {
			rule.AddressWays = []string{identity.WayEmailCode, identity.WayProvider}
		}, "address_providers must name the providers that prove the company's addresses"},
		{"an address proved by a provider in capitals", all, func(rule *identity.TenantRule) {
			rule.AddressWays, rule.AddressProviders = []string{identity.WayProvider}, []string{"Google"}
		}, "address_providers must have each provider by its name here, in small letters"},
		{"members with an address nothing can prove", unfitProject(identity.WayEmailCode, identity.WayCompany), func(rule *identity.TenantRule) { rule.Members = json.RawMessage(onOurs) }, "members.address asks for an address on the company's domains, which no way this product allows could prove"},
		{"own people whose address their door does not prove", all, func(rule *identity.TenantRule) {
			rule.Ours, rule.AddressWays = json.RawMessage(`{"address":"the_one_they_belong_by","ways":["email_code"]}`), []string{identity.WayCompany}
		}, "ours.ways takes none of address_ways, so nobody could prove the address it asks for"},
		{"a phone attached that opens nothing", all, func(rule *identity.TenantRule) {
			rule.AttachedPhonesAllowed, rule.Members = true, json.RawMessage(`{"ways":["passkey"]}`)
		}, "attached_phones_allowed must be off where none of the company's own people come in by a code to a phone"},
		{"an address attached that opens nothing", all, func(rule *identity.TenantRule) {
			rule.AttachedAddressesAllowed, rule.Members = true, json.RawMessage(`{"ways":["passkey"]}`)
		}, "attached_addresses_allowed must be off where none of the company's own people come in by a code to an address"},
		{"a phone attached that opens the door of children", all, func(rule *identity.TenantRule) {
			rule.AttachedPhonesAllowed, rule.Members, rule.Children = true, json.RawMessage(`{"ways":["passkey"]}`), json.RawMessage(`{"ways":["phone_code"]}`)
		}, ""},
		{"another word for who adds", all, func(rule *identity.TenantRule) { rule.NonHuman = json.RawMessage(`{"may_add":"guests"}`) }, "non_human.may_add must be one of its words"},
		{"a key for less than an hour", all, func(rule *identity.TenantRule) { rule.NonHuman = json.RawMessage(`{"max_key_age_seconds":3599}`) }, "non_human.max_key_age_seconds must be 0 or at least an hour"},
		{"a key for longer than the project's", all, func(rule *identity.TenantRule) { rule.NonHuman = json.RawMessage(`{"max_key_age_seconds":86401}`) }, "non_human.max_key_age_seconds must be at most what this product allows"},
		{"an owner within less than an hour", all, func(rule *identity.TenantRule) { rule.NonHuman = json.RawMessage(`{"owner_within_seconds":-1}`) }, "non_human.owner_within_seconds must be 0 or at least an hour"},
		{"everything said of programs", all, func(rule *identity.TenantRule) {
			rule.Programs = json.RawMessage(`{"allowed":"listed","changes_allowed":false,"longest_seconds":315360000,"tokens_by_hand_allowed":true,"codes_allowed":true,"any_network":true,"non_human_allowed":false,"guests_allowed":true,"group_ids":["a","b"]}`)
		}, ""},
		{"nothing said of programs", all, func(rule *identity.TenantRule) { rule.Programs = json.RawMessage(`{}`) }, ""},
		{"programs by another word", all, func(rule *identity.TenantRule) { rule.Programs = json.RawMessage(`{"allowed":"most"}`) }, "programs.allowed must be one of its words"},
		{"programs by no word", all, func(rule *identity.TenantRule) { rule.Programs = json.RawMessage(`{"allowed":""}`) }, "programs.allowed must be one of its words"},
		{"programs for five minutes", all, func(rule *identity.TenantRule) { rule.Programs = json.RawMessage(`{"longest_seconds":300}`) }, ""},
		{"programs for less", all, func(rule *identity.TenantRule) { rule.Programs = json.RawMessage(`{"longest_seconds":299}`) }, "programs.longest_seconds must be 0, or from 300 to ten years"},
		{"programs for longer than anybody plans", all, func(rule *identity.TenantRule) { rule.Programs = json.RawMessage(`{"longest_seconds":315360001}`) }, "programs.longest_seconds must be 0, or from 300 to ten years"},
		{"a group twice", all, func(rule *identity.TenantRule) { rule.Programs = json.RawMessage(`{"group_ids":["a","b","a"]}`) }, "programs.group_ids must name each group once, and none that is empty"},
		{"a group without an id", all, func(rule *identity.TenantRule) { rule.Programs = json.RawMessage(`{"group_ids":[""]}`) }, "programs.group_ids must name each group once, and none that is empty"},
		{"more groups than anybody reads", all, func(rule *identity.TenantRule) {
			rule.Programs = json.RawMessage(`{"group_ids":["a"` + strings.Repeat(`,"a"`, 100) + `]}`)
		}, "programs.group_ids may name at most 100"},
		{"a network that is every address", all, func(rule *identity.TenantRule) { rule.NonHuman = json.RawMessage(`{"networks":["0.0.0.0/0"]}`) }, "non_human.networks must be networks such as 203.0.113.0/24, written in full, and none of them every address"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := Unfit(unfitRule(tc.change), tc.project)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
	for name, change := range map[string]func(rule *identity.TenantRule){
		partMembers: func(rule *identity.TenantRule) { rule.Members = json.RawMessage(`{"later":1}`) },
		partOurs:    func(rule *identity.TenantRule) { rule.Ours = json.RawMessage(`["password"]`) },
		"non_human": func(rule *identity.TenantRule) { rule.NonHuman = json.RawMessage(`{"later":1}`) },
		"programs":  func(rule *identity.TenantRule) { rule.Programs = json.RawMessage(`{"later":1}`) },
	} {
		t.Run(name+" that cannot be read", func(t *testing.T) {
			t.Parallel()
			got, err := Unfit(unfitRule(change), all)
			require.ErrorContains(t, err, "reading "+name)
			assert.Empty(t, got)
		})
	}
}

func TestOpensToOurs(t *testing.T) {
	t.Parallel()
	on := func(name, asks string, addressWays []string, providers ...string) identity.TenantRule {
		return unfitRule(func(rule *identity.TenantRule) {
			switch name {
			case partMembers:
				rule.Members = json.RawMessage(asks)
			case partGuests:
				rule.Guests = json.RawMessage(asks)
			case partOurs:
				rule.Ours = json.RawMessage(asks)
			}
			rule.AddressWays, rule.AddressProviders = addressWays, providers
		})
	}
	const onOurs = `{"address":"on_our_domains"}`
	provider, noCode := []string{identity.WayProvider}, unfitProject(identity.WayEmailCode)
	for _, tc := range []struct {
		name     string
		rule     identity.TenantRule
		project  identity.ProjectWays
		signInOn bool
		want     bool
	}{
		{"by a code, where nothing is said", on(partMembers, onOurs, nil), unfitProject(), false, true},
		{"by no code, where nothing is said", on(partMembers, onOurs, nil), noCode, false, false},
		{"by the company's sign-in, where nothing is said", on(partMembers, onOurs, nil), noCode, true, true},
		{"by a provider that is named", on(partMembers, onOurs, provider, "google"), noCode, false, true},
		{"by a provider, and none is named", on(partMembers, onOurs, provider), unfitProject(), true, false},
		{"by a provider that the door does not take", on(partMembers, `{"address":"on_our_domains","ways":["provider"],"providers":["github"]}`, provider, "google"), unfitProject(), false, false},
		{"by a provider that the door takes", on(partMembers, `{"address":"on_our_domains","ways":["provider"],"providers":["google"]}`, provider, "google"), unfitProject(), false, true},
		{"by a phone, which proves no address", on(partMembers, `{"address":"on_our_domains","ways":["phone_code"]}`, nil), unfitProject(), false, false},
		{"by a code the company does not take", on(partMembers, `{"address":"on_our_domains","ways":["email_code"]}`, provider, "google"), unfitProject(), false, false},
		{"by a password, once the address was proved", on(partMembers, `{"address":"on_our_domains","ways":["password"]}`, provider, "google"), unfitProject(), false, true},
		{"by a passkey, once the address was proved", on(partMembers, `{"address":"on_our_domains","ways":["passkey"]}`, nil), unfitProject(), false, true},
		{"members by the address they belong by", on(partMembers, `{"address":"the_one_they_belong_by"}`, nil), noCode, false, true},
		{"its own people by the address they belong by", on(partOurs, `{"address":"the_one_they_belong_by"}`, nil), noCode, false, false},
		{"its own people by any address", on(partOurs, `{"address":"any"}`, nil), noCode, false, true},
		{"guests", on(partGuests, onOurs, nil), noCode, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			allowed := append([]string{}, tc.project.Allowed...)
			got, err := Opens(tc.rule, tc.project, tc.signInOn)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, allowed, tc.project.Allowed, "what the project allows stays as it is")
		})
	}
	t.Run("guests, where there are none", func(t *testing.T) {
		t.Parallel()
		rule := on(partGuests, onOurs, nil)
		rule.GuestsAllowed = false
		got, err := Opens(rule, noCode, false)
		require.NoError(t, err)
		assert.True(t, got)
	})
	t.Run("a rule that cannot be read opens nothing", func(t *testing.T) {
		t.Parallel()
		got, err := Opens(on(partMembers, `{"address":"elsewhere"}`, nil), unfitProject(), true)
		require.ErrorContains(t, err, "reading members")
		assert.False(t, got)
	})
}

func TestIsNetwork(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]bool{
		"203.0.113.0/24":         true,
		"203.0.113.7/32":         true,
		"2001:db8::/32":          true,
		"203.0.113.7":            false,
		"203.0.113.7/24":         false, // It says one address and means 256.
		"0.0.0.0/0":              false,
		"::/0":                   false,
		"::ffff:203.0.113.0/120": false, // Callers with an address of this kind are seen by the shorter one.
		"203.0.113.0/33":         false,
		" " + "203.0.113.0/24":   false,
		"example.com":            false,
	} {
		assert.Equal(t, want, IsNetwork(text), text)
	}
}

func TestIsCallingCode(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]bool{"": false, "1": true, "44": true, "1684": true, "0": false, "044": false, "12345": false, "+44": false, "4 4": false, "de": false} {
		assert.Equal(t, want, IsCallingCode(text), text)
	}
}
