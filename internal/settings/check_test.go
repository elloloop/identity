package settings

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// requireWaysRefusal asks for a refusal with a reason, whose sentence says something, and returns it.
func requireWaysRefusal(t *testing.T, err error, reason refusal.Reason, say string) identity.Refusal {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, reason, refused.Reason)
	assert.Contains(t, refused.Say, say)
	return *refused
}

// waysWith are the default ways with what change does to them.
func waysWith(change func(w *identity.ProjectWays)) identity.ProjectWays {
	ways := DefaultWays()
	change(&ways)
	return ways
}

// waysAllowing are the default ways with these allowed, and with a company's own sign-in on where it is among them.
func waysAllowing(allowed ...string) identity.ProjectWays {
	return waysWith(func(w *identity.ProjectWays) {
		w.Allowed, w.CompanySignIn = allowed, slices.Contains(allowed, identity.WayCompany)
	})
}

func TestCheckWays(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		ways identity.ProjectWays
	}{
		{"the defaults", DefaultWays()},
		{"a product with no companies", waysWith(func(w *identity.ProjectWays) {
			w.Companies, w.CompanySignIn = companiesNone, false
			w.Allowed = []string{identity.WayEmailCode, identity.WayPasskey, identity.WayProvider}
			w.AdminsMayChange, w.MergeAccounts = []string{}, true
		})},
		{"a school", waysWith(func(w *identity.ProjectWays) {
			w.DomainsVerifiedBy, w.OwnAddresses, w.BasicAuth = domainsByStaff, ownPublicMail, basicAuthTenantPassword
			w.AdminsMayChange = []string{"members.two_steps", "password_min_length"}
			w.DefaultRule = json.RawMessage(`{"guests_allowed":false,"password_min_length":10,"ours":{"ways":["company","password"]},
				"children":{"ways":["password"],"address":"on_our_domains"},"non_human":{"may_add":"nobody"}}`)
		})},
		{"a product whose people stay unnamed", waysWith(func(w *identity.ProjectWays) {
			w.OwnAddresses, w.AddressesKept, w.AddressInTokens, w.AddressesListed = ownPublicMail, keptDigestOfWork, false, false
			w.DefaultRule = json.RawMessage(`{"members":{"address":"the_one_they_belong_by"},"address_ways":["email_code"]}`)
		})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			require.NoError(t, CheckWays(tc.ways))
		})
	}
	for path, change := range map[string]func(w *identity.ProjectWays){
		"ways.max_emails":        func(w *identity.ProjectWays) { w.MaxEmails = 0 },
		"ways.allowed":           func(w *identity.ProjectWays) { w.CompanySignIn = false },
		"ways.mail_domains":      func(w *identity.ProjectWays) { w.MailDomains = []string{"Mail.example"} },
		"ways.address_in_tokens": func(w *identity.ProjectWays) { w.OwnAddresses, w.AddressesKept = ownPublicMail, keptDigestOfWork },
		"ways.times.proof_kept_seconds": func(w *identity.ProjectWays) {
			w.Times.ProofSeconds, w.Times.OneCallSeconds, w.Times.ProofKeptSeconds = 3600, 3600, 3600
		},
		"ways.default_rule.members": func(w *identity.ProjectWays) {
			w.DefaultRule = json.RawMessage(`{"members":{"ways":["authenticator"]}}`)
		},
	} {
		t.Run("a bad "+path, func(t *testing.T) {
			t.Parallel()
			refused := requireWaysRefusal(t, CheckWays(waysWith(change)), refusal.SettingInvalid, path)
			assert.Equal(t, connect.CodeInvalidArgument, refused.Code)
		})
	}
}

func TestCheckValues(t *testing.T) {
	t.Parallel()
	hosts := func(n int) string {
		list := make([]string, n)
		for i := range list {
			list[i] = `"` + strconv.Itoa(i) + `.example.com"`
		}
		return `{"logo_hosts":[` + strings.Join(list, ",") + `]}`
	}
	for _, tc := range []struct{ name, section, raw string }{
		{"nothing", sectionWays, `{}`},
		{"at the least", sectionWays, `{"max_emails":1}`},
		{"at the most", sectionWays, `{"max_emails":20}`},
		{"0 where that is the least", sectionWays, `{"times":{"recovery_hold_days":0}}`},
		{"a word", sectionWays, `{"companies":"people"}`},
		{"an empty text whose default is empty", sectionLook, `{"name":""}`},
		{"a text of exactly the most characters, that is longer in bytes", sectionLook, `{"name":"` + strings.Repeat("é", 80) + `"}`},
		{"a list as long as it may be", sectionLook, hosts(20)},
		{"an empty list", sectionWays, `{"admins_may_change":[]}`},
		{"a switch", sectionWays, `{"merge_accounts":true}`},
		{"a key nobody knows", sectionWays, `{"later":4711}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			require.NoError(t, checkValues(tc.section, json.RawMessage(tc.raw)))
		})
	}
	for _, tc := range []struct{ name, section, raw, say string }{
		{"below the least", sectionWays, `{"max_emails":0}`, "ways.max_emails must be between 1 and 20."},
		{"above the most", sectionWays, `{"max_emails":21}`, "ways.max_emails must be between 1 and 20."},
		{"a time above the most", sectionWays, `{"times":{"recovery_hold_days":31}}`, "ways.times.recovery_hold_days must be between 0 and 30."},
		{"a word there is not", sectionWays, `{"companies":"4711"}`, "ways.companies must be one of none, people, staff."},
		{"a word in capitals", sectionWays, `{"companies":"Staff"}`, "ways.companies must be one of none, people, staff."},
		{"an empty word", sectionWays, `{"companies":""}`, "ways.companies must be one of none, people, staff."},
		{"a text that is too long", sectionLook, `{"name":"` + strings.Repeat("é", 81) + `"}`, "look.name must be at most 80 characters long."},
		{"a list with one too many", sectionLook, hosts(21), "look.logo_hosts may have at most 20 members."},
		{"a member twice", sectionWays, `{"allowed":["passkey","password","passkey"]}`, "ways.allowed has the same member twice."},
		{"an empty member", sectionWays, `{"allowed":["passkey",""]}`, "ways.allowed has an empty member."},
		{"a member there is not", sectionWays, `{"allowed":["passkey","4711"]}`, "Each member of ways.allowed must be one of email_code, phone_code,"},
		{"a member among many", sectionWays, `{"admins_may_change":["4711"]}`, "Each member of ways.admins_may_change must be one of those DescribeProjectSettings lists for it."},
		{"a kind of message that may not be stopped", sectionLook, `{"stopped":["sign_in_code"]}`, "Each member of look.stopped must be one of guests_paused,"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := checkValues(tc.section, json.RawMessage(tc.raw))
			requireWaysRefusal(t, err, refusal.SettingInvalid, tc.say)
			assert.NotContains(t, err.Error(), "4711")
		})
	}
}

// waysPathsOf are the paths of every setting of a section, each with the kind of its value.
func waysPathsOf(section reflect.Type, under string) map[string]reflect.Kind {
	paths := map[string]reflect.Kind{}
	for field := range section.Fields() {
		path := under + "." + jsonName(field)
		if field.Type.Kind() == reflect.Struct {
			maps.Copy(paths, waysPathsOf(field.Type, path))
			continue
		}
		paths[path] = field.Type.Kind()
	}
	return paths
}

func TestEverySettingHasARow(t *testing.T) {
	t.Parallel()
	settings := waysPathsOf(reflect.TypeFor[Sections](), "")
	want := map[string]reflect.Kind{}
	for path, kind := range settings {
		want[strings.TrimPrefix(path, ".")] = kind
	}
	delete(want, rulePath)
	maps.Copy(want, waysPathsOf(reflect.TypeFor[RuleShape](), rulePath))

	var paths []string
	for _, row := range Rows() {
		paths = append(paths, row.Path)
		assert.True(t, strings.HasSuffix(row.Says, "."), "%s says what it changes, in sentences", row.Path)
		value, err := Default(row.Path)
		require.NoError(t, err)
		switch want[row.Path] {
		case reflect.Int, reflect.Int32, reflect.Int64:
			if assert.NotNil(t, row.Bounds, "%s has bounds", row.Path) {
				number, err := strconv.ParseInt(string(value), 10, 64)
				require.NoError(t, err)
				assert.True(t, row.Bounds.Least <= number && number <= row.Bounds.Most, "the default of %s is within its bounds", row.Path)
			}
		case reflect.String, reflect.Slice:
			assert.Nil(t, row.Bounds, row.Path)
			// Which companies' steps count, and which groups may use programs, is each company's own to say, so a
			// project's list of them is always empty.
			if !strings.HasSuffix(row.Path, ".takes_steps_of_tenant_ids") && !strings.HasSuffix(row.Path, ".programs.group_ids") {
				assert.True(t, len(row.Words) > 0 || row.Longest > 0, "%s says what its texts may be", row.Path)
			}
		default:
			assert.Nil(t, row.Bounds, row.Path)
			assert.Nil(t, row.Words, row.Path)
		}
	}
	assert.ElementsMatch(t, slices.Collect(maps.Keys(want)), paths, "each setting has one row, and each row a setting")
}

func TestCheckAllowed(t *testing.T) {
	t.Parallel()
	twoSteps := func(allowed ...string) identity.ProjectWays {
		ways := waysAllowing(allowed...)
		ways.TwoSteps = true
		return ways
	}
	for _, tc := range []struct {
		name string
		ways identity.ProjectWays
		say  string // empty where it passes
	}{
		{"none", waysAllowing(), "ways.allowed must have a way that opens an account by itself"},
		{"an authenticator alone", waysAllowing(identity.WayAuthenticator), "ways.allowed must have a way that opens an account by itself"},
		{"an authenticator and its recovery codes", waysAllowing(identity.WayAuthenticator, identity.WayRecoveryCode), "ways.allowed must have a way that opens an account by itself"},
		{"a passkey alone", waysAllowing(identity.WayPasskey), ""},
		{"company with company_sign_in off", waysWith(func(w *identity.ProjectWays) { w.CompanySignIn = false }), "ways.allowed must have company when ways.company_sign_in is on, and only then"},
		{"company_sign_in with company left out", waysWith(func(w *identity.ProjectWays) { w.Allowed = []string{identity.WayPasskey} }), "ways.allowed must have company when ways.company_sign_in is on, and only then"},
		{"recovery codes beside a password", waysAllowing(identity.WayPassword, identity.WayRecoveryCode), "ways.allowed may have recovery_code only beside authenticator"},
		{"an authenticator without recovery codes", waysAllowing(identity.WayPassword, identity.WayAuthenticator), ""},
		{"two steps with codes only", twoSteps(identity.WayEmailCode, identity.WayPhoneCode), "ways.two_steps needs passkey, company or authenticator"},
		{"two steps with a password and an authenticator", twoSteps(identity.WayPassword, identity.WayAuthenticator), ""},
		{"two steps with a passkey", twoSteps(identity.WayPasskey), ""},
		{"two steps with a company's sign-in only", twoSteps(identity.WayCompany), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := checkAllowed(tc.ways)
			if tc.say == "" {
				require.NoError(t, err)
				return
			}
			requireWaysRefusal(t, err, refusal.SettingInvalid, tc.say)
		})
	}
}

func TestCheckTogether(t *testing.T) {
	t.Parallel()
	digests := func(change func(w *identity.ProjectWays)) identity.ProjectWays {
		return waysWith(func(w *identity.ProjectWays) {
			w.OwnAddresses, w.AddressesKept, w.AddressInTokens, w.AddressesListed = ownPublicMail, keptDigestOfWork, false, false
			change(w)
		})
	}
	tenantPassword := func(ways identity.ProjectWays) identity.ProjectWays {
		ways.BasicAuth = basicAuthTenantPassword
		return ways
	}
	for _, tc := range []struct {
		name string
		ways identity.ProjectWays
		say  string // empty where it passes
	}{
		{"a company's password for programs, and no passwords", tenantPassword(waysAllowing(identity.WayPasskey)), "ways.basic_auth may be tenant_password_too only with password"},
		{"a company's password for programs, and passwords", tenantPassword(waysAllowing(identity.WayPassword)), ""},
		{"no passwords, and a password made for a program", waysAllowing(identity.WayPasskey), ""},
		{"digests of every address", digests(func(w *identity.ProjectWays) { w.OwnAddresses = ownAny }), "ways.addresses_kept may be digest_of_work only where ways.own_addresses is public_mail"},
		{"digests, and addresses in tokens", digests(func(w *identity.ProjectWays) { w.AddressInTokens = true }), "ways.address_in_tokens must be off"},
		{"digests, and addresses in lists", digests(func(w *identity.ProjectWays) { w.AddressesListed = true }), "ways.addresses_listed must be off"},
		{"digests, and neither", digests(func(*identity.ProjectWays) {}), ""},
		{"public mail alone is a person's own, and every address is kept", waysWith(func(w *identity.ProjectWays) { w.OwnAddresses = ownPublicMail }), ""},
		{"no numbers, and codes to numbers", waysWith(func(w *identity.ProjectWays) { w.MaxPhones = 0 }), "ways.max_phones must be 1 at least"},
		{"no numbers, and no codes to them", func() identity.ProjectWays {
			ways := waysAllowing(identity.WayEmailCode)
			ways.MaxPhones, ways.MaxProviders = 0, 0
			return ways
		}(), ""},
		{"no accounts at providers, and providers", waysWith(func(w *identity.ProjectWays) { w.MaxProviders = 0 }), "ways.max_providers must be 1 at least"},
		{"no companies, and what is said of them at its default", waysWith(func(w *identity.ProjectWays) { w.Companies = companiesNone }), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := checkTogether(tc.ways)
			if tc.say == "" {
				require.NoError(t, err)
				return
			}
			requireWaysRefusal(t, err, refusal.SettingInvalid, tc.say)
		})
	}
}

func TestCheckTimes(t *testing.T) {
	t.Parallel()
	require.NoError(t, checkTimes(DefaultWays().Times))
	for _, tc := range []struct {
		path         string
		edge, beyond func(times *identity.Times)
	}{
		{
			"ways.times.tenant_account_token_seconds",
			func(times *identity.Times) { times.TenantAccountTokenSeconds, times.TenantTokenSeconds = 300, 300 },
			func(times *identity.Times) { times.TenantAccountTokenSeconds, times.TenantTokenSeconds = 301, 300 },
		},
		{
			"ways.times.proof_kept_seconds",
			func(times *identity.Times) {
				times.ProofSeconds, times.OneCallSeconds, times.ProofKeptSeconds = 1800, 1800, 3600
			},
			func(times *identity.Times) {
				times.ProofSeconds, times.OneCallSeconds, times.ProofKeptSeconds = 1801, 1800, 3600
			},
		},
		{
			"ways.times.replay_seconds",
			func(times *identity.Times) { times.ReplaySeconds, times.ProofSeconds = 299, 300 },
			func(times *identity.Times) { times.ReplaySeconds, times.ProofSeconds = 300, 300 },
		},
		{
			"ways.times.new_address_days",
			func(times *identity.Times) { times.NewAddressDays, times.AuditKeptDays = 40, 40 },
			func(times *identity.Times) { times.NewAddressDays, times.AuditKeptDays = 41, 40 },
		},
	} {
		t.Run(tc.path, func(t *testing.T) {
			t.Parallel()
			times := DefaultWays().Times
			tc.edge(&times)
			require.NoError(t, checkTimes(times))
			tc.beyond(&times)
			requireWaysRefusal(t, checkTimes(times), refusal.SettingInvalid, tc.path)
		})
	}
}

func TestCheckDefaultRule(t *testing.T) {
	t.Parallel()
	noSecond := waysAllowing(identity.WayEmailCode, identity.WayPassword)
	for _, tc := range []struct {
		name string
		ways identity.ProjectWays
		rule string
		say  string // empty where it passes
	}{
		{"nothing set", DefaultWays(), ``, ""},
		{"an empty object", DefaultWays(), `{}`, ""},
		{"null", DefaultWays(), `null`, ""},
		{"nobody else's guests", DefaultWays(), `{"guests_elsewhere":"nowhere","guests_allowed":false}`, ""},
		{"members with two steps", DefaultWays(), `{"members":{"two_steps":true}}`, ""},
		{"members with two steps nobody can do", noSecond, `{"members":{"two_steps":true}}`, "ways.default_rule.members cannot be met"},
		{"a door nobody can meet", DefaultWays(), `{"ours":{"ways":["authenticator"]}}`, "ways.default_rule.ours cannot be met"},
		{"a proved number where there are none", noSecond, `{"guests":{"verified_phone":true}}`, "ways.default_rule.guests cannot be met"},
		{"a door for guests, where there are none", noSecond, `{"guests_allowed":false,"guests":{"verified_phone":true}}`, ""},
		{"a way the project does not allow", noSecond, `{"children":{"ways":["passkey","password"]}}`, "ways.default_rule.children.ways has a way that this product does not allow."},
		{"a way to prove an address the project does not allow", noSecond, `{"address_ways":["provider"]}`, "ways.default_rule.address_ways has a way that this product does not allow."},
		{"a recovery code by name", DefaultWays(), `{"members":{"ways":["passkey","recovery_code"]}}`, "Each member of ways.default_rule.members.ways must be one of"},
		{"the ids of companies", DefaultWays(), `{"members":{"takes_steps_of_tenant_ids":["acme"]}}`, "ways.default_rule.members.takes_steps_of_tenant_ids must be empty"},
		{"the companies its people may be guests at", DefaultWays(), `{"guests_elsewhere_tenant_ids":["acme"]}`, "ways.default_rule.guests_elsewhere_tenant_ids"},
		{"an owner named", DefaultWays(), `{"break_glass_user_ids":["alice"]}`, "ways.default_rule.break_glass_user_ids"},
		{"attached phones", DefaultWays(), `{"attached_phones_allowed":true}`, "ways.default_rule.attached_phones_allowed"},
		{"attached addresses, turned off", DefaultWays(), `{"attached_addresses_allowed":false}`, "ways.default_rule.attached_addresses_allowed"},
		{"a rule for a group", DefaultWays(), `{"groups":[{"group_id":"makers","rule":{}}]}`, "ways.default_rule.groups"},
		{"an unknown key", DefaultWays(), `{"members":{"later":1}}`, "ways.default_rule.members.later"},
		{"named", DefaultWays(), `{"guests_elsewhere":"named"}`, "ways.default_rule.guests_elsewhere must be one of anywhere, nowhere"},
		{"a network", DefaultWays(), `{"members":{"networks":["203.0.113.0/24","2001:db8::/32"]}}`, ""},
		{"a network that is no prefix", DefaultWays(), `{"members":{"networks":["203.0.113.7"]}}`, "ways.default_rule.members.networks must be networks"},
		{"a network of a non-human identity that is no prefix", DefaultWays(), `{"non_human":{"networks":["203.0.113.7"]}}`, "ways.default_rule.non_human.networks must be networks"},
		{"programs", DefaultWays(), `{"programs":{"allowed":"known","changes_allowed":false,"longest_seconds":300,"codes_allowed":true}}`, ""},
		{"nothing said of programs", DefaultWays(), `{"programs":{}}`, ""},
		{"programs by another word", DefaultWays(), `{"programs":{"allowed":"most"}}`, "ways.default_rule.programs.allowed must be one of any, known, listed, nobody"},
		{"programs by no word", DefaultWays(), `{"programs":{"allowed":""}}`, "ways.default_rule.programs.allowed must be one of any, known, listed, nobody"},
		{"programs, and no object", DefaultWays(), `{"programs":["any"]}`, "ways.default_rule.programs"},
		{"programs for less time than anybody can use", DefaultWays(), `{"programs":{"longest_seconds":299}}`, "ways.default_rule.programs.longest_seconds must be 0, or from 300"},
		{"programs for less than no time", DefaultWays(), `{"programs":{"longest_seconds":-1}}`, "ways.default_rule.programs.longest_seconds must be between 0 and"},
		{"the groups that may use programs", DefaultWays(), `{"programs":{"group_ids":["acme"]}}`, "ways.default_rule.programs.group_ids must be empty"},
		{"an unknown key of programs", DefaultWays(), `{"programs":{"later":1}}`, "ways.default_rule.programs.later"},
		{"a negative time", DefaultWays(), `{"guests":{"idle_seconds":-1}}`, "ways.default_rule.guests.idle_seconds must be between 0 and"},
		{"calling codes", DefaultWays(), `{"members":{"verified_phone":true,"phone_calling_codes":["44","1"]}}`, ""},
		{"a calling code with a plus", DefaultWays(), `{"members":{"phone_calling_codes":["+44"]}}`, "Each member of ways.default_rule.members.phone_calling_codes must be a calling code"},
		{"what no company could write either", DefaultWays(), `{"members":{"phone_calling_codes":["44"]}}`, "ways.default_rule.members.phone_calling_codes must be empty where members.verified_phone is off."},
		{"providers for addresses, and none named", DefaultWays(), `{"address_ways":["provider"]}`, "ways.default_rule.address_providers must name the providers"},
		{"a provider for addresses, by its name", DefaultWays(), `{"address_ways":["provider"],"address_providers":["google"]}`, ""},
		{"a rule for the company's own people", DefaultWays(), `{"members":{"two_steps":true},"ours":{"two_steps":false}}`, ""},
		{"an empty rule for the company's own people", DefaultWays(), `{"members":{"two_steps":true},"ours":{}}`, "ways.default_rule.ours must say something or be left out"},
		{"an empty rule for children", DefaultWays(), `{"members":{"two_steps":true},"children":{ }}`, "ways.default_rule.children must say something or be left out"},
		{"no rule for the company's own people or children", DefaultWays(), `{"ours":null,"children":null}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ways := tc.ways
			ways.DefaultRule = json.RawMessage(tc.rule)
			err := checkDefaultRule(ways)
			if tc.say == "" {
				require.NoError(t, err)
				return
			}
			requireWaysRefusal(t, err, refusal.SettingInvalid, tc.say)
			for _, value := range []string{"acme", "alice", "203.0.113.7", "+44"} {
				assert.NotContains(t, err.Error(), value)
			}
		})
	}
}

func TestPrograms(t *testing.T) {
	t.Parallel()
	start := DefaultWays().Programs
	assert.False(t, start.On, "no program acts for anybody until the project says so")
	assert.False(t, start.RegisteredWeb || start.Codes || start.TokensByHand)
	assert.Equal(t, []string{identity.ProgramByAddress, identity.ProgramByRegistration, identity.ProgramByApp}, start.KnownBy)

	for name, tc := range map[string]struct {
		change func(p *identity.ProgramSettings)
		say    string // empty where it passes
	}{
		"as they start":              {func(*identity.ProgramSettings) {}, ""},
		"on":                         {func(p *identity.ProgramSettings) { p.On = true }, ""},
		"known in no way":            {func(p *identity.ProgramSettings) { p.On, p.KnownBy = true, []string{} }, ""},
		"known in one way":           {func(p *identity.ProgramSettings) { p.KnownBy = []string{identity.ProgramByApp} }, ""},
		"known in a way there isn't": {func(p *identity.ProgramSettings) { p.KnownBy = []string{identity.ProgramByApp, "name"} }, "Each member of ways.programs.known_by must be one of address, registration, app"},
		"known in the way of nobody": {func(p *identity.ProgramSettings) { p.KnownBy = []string{""} }, "ways.programs.known_by has an empty member."},
		"the least of everything": {func(p *identity.ProgramSettings) {
			p.TokenSeconds, p.LongestDays, p.UnusedDays, p.ByHandDays, p.MostGrants, p.RegistrationsAnHour = 60, 0, 1, 1, 1, 1
		}, ""},
		"the most of everything": {func(p *identity.ProgramSettings) {
			p.TokenSeconds, p.LongestDays, p.UnusedDays, p.ByHandDays, p.MostGrants, p.RegistrationsAnHour = 600, 3650, 365, 366, 1000, 1000
		}, ""},
		"a token for a moment":        {func(p *identity.ProgramSettings) { p.TokenSeconds = 59 }, "ways.programs.token_seconds must be between 60 and 600"},
		"a token for too long":        {func(p *identity.ProgramSettings) { p.TokenSeconds = 601 }, "ways.programs.token_seconds must be between 60 and 600"},
		"a yes for less than no time": {func(p *identity.ProgramSettings) { p.LongestDays = -1 }, "ways.programs.longest_days must be between 0 and 3650"},
		"a yes for longer than that":  {func(p *identity.ProgramSettings) { p.LongestDays = 3651 }, "ways.programs.longest_days must be between 0 and 3650"},
		"unused for no day":           {func(p *identity.ProgramSettings) { p.UnusedDays = 0 }, "ways.programs.unused_days must be between 1 and 365"},
		"unused for over a year":      {func(p *identity.ProgramSettings) { p.UnusedDays = 366 }, "ways.programs.unused_days must be between 1 and 365"},
		"by hand for no day":          {func(p *identity.ProgramSettings) { p.ByHandDays = 0 }, "ways.programs.by_hand_days must be between 1 and 366"},
		"by hand for over a year":     {func(p *identity.ProgramSettings) { p.ByHandDays = 367 }, "ways.programs.by_hand_days must be between 1 and 366"},
		"no program at all":           {func(p *identity.ProgramSettings) { p.MostGrants = 0 }, "ways.programs.most_grants must be between 1 and 1000"},
		"more than anybody reads":     {func(p *identity.ProgramSettings) { p.MostGrants = 1001 }, "ways.programs.most_grants must be between 1 and 1000"},
		"no registration":             {func(p *identity.ProgramSettings) { p.RegistrationsAnHour = 0 }, "ways.programs.registrations_an_hour must be between 1 and 1000"},
		"a flood of registrations":    {func(p *identity.ProgramSettings) { p.RegistrationsAnHour = 1001 }, "ways.programs.registrations_an_hour must be between 1 and 1000"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ways := DefaultWays()
			tc.change(&ways.Programs)
			err := CheckWays(ways)
			if tc.say == "" {
				require.NoError(t, err)
				return
			}
			requireWaysRefusal(t, err, refusal.SettingInvalid, tc.say)
		})
	}
}

// waysFill gives every field of a struct a value that is not its zero, so that none is left out when it is encoded.
func waysFill(t *testing.T, value reflect.Value) {
	t.Helper()
	for field, part := range value.Fields() {
		switch part.Kind() {
		case reflect.Struct:
			waysFill(t, part)
		case reflect.Bool:
			part.SetBool(true)
		case reflect.Int32, reflect.Int64:
			part.SetInt(1)
		case reflect.String:
			part.SetString("a word")
		case reflect.Slice:
			part.Set(reflect.ValueOf([]string{"a word"}))
		default:
			t.Fatalf("%s is of a kind nobody thought of", field.Name)
		}
	}
}

func TestRuleShapeIsWhatTheDoorReads(t *testing.T) {
	t.Parallel()
	var shape RuleShape
	waysFill(t, reflect.ValueOf(&shape).Elem())
	raw, err := json.Marshal(shape)
	require.NoError(t, err)
	rule, err := door.Default(identity.ProjectWays{DefaultRule: raw}, "acme")
	require.NoError(t, err)

	parts := map[string]json.RawMessage{"members": rule.Members, "guests": rule.Guests, "ours": rule.Ours, "children": rule.Children, "non_human": rule.NonHuman, "programs": rule.Programs}
	var sent map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &sent))
	for name, part := range parts {
		assert.JSONEq(t, string(sent[name]), string(part), name)
	}
	assert.Equal(t, shape.GuestsElsewhere, rule.GuestsElsewhere)
	assert.Equal(t, shape.GuestsEndAfterDays, rule.GuestsEndAfterDays)
	assert.Equal(t, shape.PasswordMinLength, rule.PasswordMinLength)
	assert.Equal(t, shape.AddressWays, rule.AddressWays)
	assert.Equal(t, shape.AddressProviders, rule.AddressProviders)
	assert.True(t, rule.GuestsAllowed && rule.AppPasswordsAllowed)
	assert.False(t, rule.AttachedPhonesAllowed || rule.AttachedAddressesAllowed, "only a company turns these on")

	for _, name := range []string{
		"later", "break_glass_user_ids", "groups", "guests_elsewhere_tenant_ids", "attached_phones_allowed", "attached_addresses_allowed",
		"admins_may_change", "version",
	} {
		_, known := fieldNamed(reflect.TypeFor[RuleShape](), name)
		require.False(t, known, name)
		_, err := door.Default(identity.ProjectWays{DefaultRule: json.RawMessage(`{"` + name + `":null}`)}, "acme")
		require.Error(t, err, name)
	}
}

// Where a default rule cannot be read for programs, none acts for anybody in the whole project. So it is never saved.
func TestADefaultRuleTheDoorRefusesIsNeverSaved(t *testing.T) {
	t.Parallel()
	for _, programs := range []string{
		`{"allowed":""}`, `{"allowed":"most"}`, `{"ALLOWED":"most"}`, `{"allowed":7}`, `{"longest_seconds":-1}`, `{"longest_seconds":1.5}`,
		`{"longest_seconds":"60"}`, `{"changes_allowed":"no"}`, `{"group_ids":"acme"}`, `{"later":null}`, `[]`, `"any"`, `7`,
	} {
		t.Run(programs, func(t *testing.T) {
			t.Parallel()
			ways := DefaultWays()
			ways.DefaultRule = json.RawMessage(`{"programs":` + programs + `}`)
			_, err := door.Programs(identity.TenantRule{}, ways)
			require.Error(t, err, "the door cannot read it")
			requireWaysRefusal(t, CheckWays(ways), refusal.SettingInvalid, "ways.default_rule.programs")
		})
	}
}

func TestCheckTheLook(t *testing.T) {
	t.Parallel()
	errDrawn := identity.Refuse(connect.CodeInvalidArgument, refusal.SettingInvalid, "look.color must be a colour.")
	for _, tc := range []struct {
		name   string
		change func(look *identity.ProjectLook)
		fits   error
		say    string // empty where it passes
		asked  int
	}{
		{"the default", func(*identity.ProjectLook) {}, nil, "", 1},
		{"an unknown source", func(look *identity.ProjectLook) { look.Source = "elsewhere" }, nil, "look.source must be one of project, host_default.", 0},
		{"a kind of message that may not be stopped", func(look *identity.ProjectLook) { look.Stopped = []string{"sign_in_code"} }, nil, "look.stopped", 0},
		{"a number out of bounds", func(look *identity.ProjectLook) { look.ReportDays = 31 }, errDrawn, "look.report_days must be between 1 and 30.", 0},
		{"what cannot be drawn", func(look *identity.ProjectLook) { look.Color = "blue" }, errDrawn, "look.color must be a colour.", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			asked := 0
			look := DefaultLook()
			tc.change(&look)
			s := New(Deps{LookFits: func(given identity.ProjectLook) error {
				asked++
				assert.Equal(t, look, given)
				return tc.fits
			}})
			err := s.checkLook(look)
			assert.Equal(t, tc.asked, asked)
			if tc.say == "" {
				require.NoError(t, err)
				return
			}
			requireWaysRefusal(t, err, refusal.SettingInvalid, tc.say)
			if tc.asked > 0 {
				assert.Equal(t, tc.fits, err, "it comes back unchanged")
			}
		})
	}
}
