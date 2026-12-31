package older

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// moveEmpty is the version with the new tables and nothing in them. The older ones can still be written there.
const moveEmpty = 99

// carryKept stands for the area that owns the settings. It starts with the defaults, judges the ways as they are
// judged, and refuses what the test says besides.
type carryKept struct {
	projects *store.Projects
	shared   identity.ProjectLook
	fits     error
	sends    error
	// logo refuses a look that has a mark.
	logo error
	// shut is how many companies the ways of a project would shut, by project.
	shut map[string]int
}

func (k carryKept) Start() (identity.ProjectWays, identity.ProjectLook) {
	return settings.DefaultWays(), settings.DefaultLook()
}

func (k carryKept) Shared() identity.ProjectLook { return k.shared }

func (k carryKept) Fits(ways identity.ProjectWays, look identity.ProjectLook) error {
	if k.fits != nil {
		return k.fits
	}
	if k.logo != nil && look.LogoURL != "" {
		return k.logo
	}
	return settings.CheckWays(ways)
}

func (k carryKept) Sends(context.Context, string, identity.ProjectLook) error { return k.sends }

func (k carryKept) Settle(_ context.Context, projectID string, ways identity.ProjectWays) (identity.ProjectWays, []string, int, error) {
	return ways, nil, k.shut[projectID], nil
}

func (k carryKept) Put(configJSON string, ways identity.ProjectWays, look identity.ProjectLook) (string, error) {
	return settings.Write(configJSON, settings.Sections{Ways: ways, Look: look})
}

func (k carryKept) Save(ctx context.Context, projectID string, was int64, configJSON string) error {
	next, err := settings.Parse(configJSON)
	if err != nil {
		return err
	}
	if err := k.Fits(next.Ways, next.Look); err != nil {
		return err
	}
	row, err := k.projects.Save(ctx, projectID, was, configJSON, 2)
	if err == nil && row == nil {
		return settings.ErrConflict
	}
	return err
}

// carryOlder reads the older sections of a configuration.
func carryOlder(t *testing.T, config string) olderSections {
	t.Helper()
	old, _, wrong, toCarry, err := readOlder(config)
	require.NoError(t, err)
	require.Empty(t, wrong)
	require.True(t, toCarry)
	return old
}

func TestReadOlder(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, config string
		toCarry      bool
		want         string
		wrong        []setAside
		left         string
	}{
		{name: "nothing set", config: `{}`, toCarry: true},
		{name: "sections nobody carries", config: `{"cors":{"origins":["https://acme.example"]}}`, toCarry: true},
		{name: "it has ways", config: `{"ways":{},"login":{"require_2fa":true}}`},
		{name: "it has a look, in capitals", config: `{"LOOK":{}}`},
		{name: "a list", config: `["alice@acme.example"]`, want: errNoObject.Error()},
		{name: "null", config: `null`, want: errNoObject.Error()},
		{name: "no JSON", config: `{"login":`, want: errNoObject.Error()},
		{
			name: "a value of another kind", config: `{"cors":{},"login":{"lockout_seconds":"alice@acme.example"}}`,
			toCarry: true, wrong: []setAside{{"login.lockout_seconds", "604800"}}, left: `{"cors":{},"login":{"lockout_seconds":604800}}`,
		},
		{
			name: "one under the name of a product", config: `{"products":{"desk":{"branding":{"product_name":7}}},"tenants":{}}`,
			toCarry: true, wrong: []setAside{{"products.desk.branding.product_name", takenNothing}}, left: `{"products":{"desk":{}},"tenants":{}}`,
		},
		{
			name:    "one under the name of a product, beside its age limit",
			config:  `{"products":{"desk":{"minimum_age_band":"adult","branding":{"product_name":7,"terms_url":"a"}},"a.b":{"minimum_age_band":"teen"}}}`,
			toCarry: true, wrong: []setAside{{"products.desk.branding.product_name", takenNothing}},
			left: `{"products":{"desk":{"minimum_age_band":"adult","branding":{"terms_url":"a"}},"a.b":{"minimum_age_band":"teen"}}}`,
		},
		{
			name: "what a product with a dot in its name showed", config: `{"products":{"a.b":{"minimum_age_band":"teen","branding":"Acme"}}}`,
			toCarry: true, wrong: []setAside{{"products.a.b.branding", takenNothing}}, left: `{"products":{"a.b":{"minimum_age_band":"teen"}}}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, left, wrong, toCarry, err := readOlder(tc.config)
			assert.Equal(t, tc.wrong, wrong)
			if tc.left != "" {
				assert.JSONEq(t, tc.left, left)
			}
			if tc.want != "" {
				require.EqualError(t, err, tc.want)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tc.toCarry, toCarry)
		})
	}
}

// A section that holds settings this server still reads, and is no object, may have held any of them.
func TestReadOlderOfASectionThatIsNone(t *testing.T) {
	t.Parallel()
	for path, config := range map[string]string{
		"login":                `{"login":[]}`,
		"tenants":              `{"tenants":"alice@acme.example"}`,
		"sessions":             `{"sessions":7}`,
		"lifetimes":            `{"lifetimes":true}`,
		"non_human_identities": `{"non_human_identities":[]}`,
		"phone":                `{"phone":false}`,
		"console":              `{"console":"none"}`,
		"email_delivery":       `{"email_delivery":"off"}`,
		"email_delivery.smtp":  `{"email_delivery":{"disabled":true,"smtp":[]}}`,
		"products":             `{"products":["desk"]}`,
		"products.desk":        `{"products":{"desk":"adult","shop":{"minimum_age_band":"teen"}}}`,
	} {
		_, _, _, toCarry, err := readOlder(config)
		require.ErrorIs(t, err, errNoObject, path)
		assert.Equal(t, path, unreadSetting(err))
		assert.False(t, toCarry, path)
	}
}

// Each strictest value has its case in TestWhatRestrictsIsTakenAtItsStrictest, and is what the log says was taken.
func TestStrictest(t *testing.T) {
	t.Parallel()
	for path, value := range strictest {
		assert.Contains(t, strictCases, path)
		_, _, wrong, _, err := readOlder(strictCases[path].config)
		require.NoError(t, err, path)
		assert.Equal(t, []setAside{{path, value}}, wrong)
	}
	for _, value := range config.PolicyValues() {
		if value.Path == config.PolicyLockoutSeconds {
			assert.Equal(t, strconv.FormatInt(value.Ceiling, 10), strictest[value.Path])
		}
	}
}

func TestWaysOf(t *testing.T) {
	t.Parallel()
	const day = 24 * 60 * 60
	second := []string{identity.WayAuthenticator, identity.WayRecoveryCode}
	every := append([]string{identity.WayEmailCode, identity.WayPassword, identity.WayPasskey, identity.WayProvider}, second...)
	takes := func(ways ...string) func(*identity.ProjectWays) {
		return func(w *identity.ProjectWays) {
			w.Allowed = append(slices.Clone(second), ways...)
			w.CompanySignIn = slices.Contains(ways, identity.WayCompany)
		}
	}
	for _, tc := range []struct {
		name, config string
		// project is one the server serves for others, where nothing is said.
		project string
		host    Host
		start   func(*identity.ProjectWays)
		// want changes what a project that set nothing has.
		want func(*identity.ProjectWays)
	}{
		{name: "nothing set", config: `{}`},
		{
			name: "nothing set, where the server turned the companies' own sign-in off", config: `{}`,
			start: func(w *identity.ProjectWays) {
				w.CompanySignIn = false
				w.Allowed = slices.DeleteFunc(w.Allowed, func(way string) bool { return way == identity.WayCompany })
			},
			want: func(w *identity.ProjectWays) { w.CompanySignIn, w.Allowed = false, slices.Clone(every) },
		},
		{name: "only a code", config: `{"login":{"allowed_methods":"email_otp"}}`, want: takes(identity.WayEmailCode)},
		{name: "only a password", config: `{"login":{"allowed_methods":"password"}}`, want: takes(identity.WayPassword)},
		{name: "only a passkey", config: `{"login":{"allowed_methods":"passkey"}}`, want: takes(identity.WayPasskey)},
		{name: "only a provider", config: `{"login":{"allowed_methods":"oauth"}}`, want: takes(identity.WayProvider)},
		{name: "only the company's own", config: `{"login":{"allowed_methods":"sso"}}`, want: takes(identity.WayCompany)},
		{name: "all of them", config: `{"login":{"allowed_methods":"email_otp,password,passkey,oauth,sso"}}`},
		{
			name: "spaces, capitals and one that is there twice", config: `{"login":{"allowed_methods":" Email_OTP , PASSKEY,,passkey "}}`,
			want: takes(identity.WayEmailCode, identity.WayPasskey),
		},
		{
			name: "phones", config: `{}`, host: Host{Phones: true},
			want: func(w *identity.ProjectWays) { w.Allowed = append(w.Allowed, identity.WayPhoneCode) },
		},
		{
			name: "phones beside a list, which never named them", config: `{"login":{"allowed_methods":"password"},"phone":{"enabled":true}}`,
			host: Host{Phones: true}, want: takes(identity.WayPassword, identity.WayPhoneCode),
		},
		{name: "phones turned off", config: `{"phone":{"enabled":false}}`, host: Host{Phones: true}},
		{name: "phones on, and the server sends none", config: `{"phone":{"enabled":true}}`},
		{name: "two steps", config: `{"login":{"require_2fa":true}}`, want: func(w *identity.ProjectWays) { w.TwoSteps = true }},
		{
			name: "people make companies", config: `{"tenants":{"self_service":true}}`,
			want: func(w *identity.ProjectWays) { w.Companies = "people" },
		},
		{
			name: "people make companies in the server's own project", config: `{}`, project: "own", host: Host{DefaultProject: "own"},
			start: func(w *identity.ProjectWays) { w.Companies = "people" },
		},
		{
			name: "nobody makes one in the server's own project, and it says nothing", config: `{}`, project: "own", host: Host{DefaultProject: "own"},
			start: func(w *identity.ProjectWays) { w.Companies = "none" },
		},
		{
			name: "nobody makes one in a new project, and the server's own lets people", config: `{"tenants":{"self_service":true}}`,
			project: "own", host: Host{DefaultProject: "own"},
			start: func(w *identity.ProjectWays) { w.Companies = "none" },
			want:  func(w *identity.ProjectWays) { w.Companies = "people" },
		},
		{
			name: "people make companies in a new project, and staff in this one", config: `{}`,
			project: "staff", host: Host{OwnProjects: []string{"own", "staff"}, DefaultProject: "own"},
			start: func(w *identity.ProjectWays) { w.Companies = "people" },
			want:  func(w *identity.ProjectWays) { w.Companies = "staff" },
		},
		{
			name: "recovery addresses, and no number of them", config: `{"recovery_emails":{"enabled":true,"max":0}}`,
			want: func(w *identity.ProjectWays) { w.MaxEmails = 6 },
		},
		{
			name: "three recovery addresses", config: `{"recovery_emails":{"enabled":true,"max":3}}`,
			want: func(w *identity.ProjectWays) { w.MaxEmails = 4 },
		},
		{
			name: "twenty recovery addresses", config: `{"recovery_emails":{"enabled":true,"max":20}}`,
			want: func(w *identity.ProjectWays) { w.MaxEmails = 21 },
		},
		{name: "recovery addresses off, with a number", config: `{"recovery_emails":{"enabled":false,"max":3}}`},
		{
			name: "a hold of a day", config: `{"recovery_emails":{"hold_seconds":86400}}`,
			want: func(w *identity.ProjectWays) { w.Times.RecoveryHoldDays = 1 },
		},
		{
			name: "a hold of a day and a second", config: `{"recovery_emails":{"hold_seconds":86401}}`,
			want: func(w *identity.ProjectWays) { w.Times.RecoveryHoldDays = 2 },
		},
		{
			name: "tokens of a company's accounts", config: `{"sessions":{"managed_access_token_seconds":120}}`,
			want: func(w *identity.ProjectWays) { w.Times.TenantAccountTokenSeconds = 120 },
		},
		{
			name: "codes of five minutes", config: `{"lifetimes":{"email_code_seconds":300}}`,
			want: func(w *identity.ProjectWays) { w.Times.ProofSeconds = 300 },
		},
		{
			name: "codes to a phone that last longer than the server's own", config: `{"lifetimes":{"phone_code_seconds":1200}}`,
			want: func(w *identity.ProjectWays) { w.Times.ProofSeconds = 1200 },
		},
		{
			name:   "all four, of which a link is the shortest",
			config: `{"lifetimes":{"email_code_seconds":900,"phone_code_seconds":800,"email_token_seconds":604800,"magic_link_seconds":120}}`,
			want:   func(w *identity.ProjectWays) { w.Times.ProofSeconds = 120 },
		},
		{name: "links of a day, which make no code last as long", config: `{"lifetimes":{"email_token_seconds":86400,"magic_link_seconds":3600}}`},
		{
			name: "codes of a minute, which is how long an answer may be repeated", config: `{"lifetimes":{"email_code_seconds":60}}`,
			want: func(w *identity.ProjectWays) { w.Times.ProofSeconds, w.Times.ReplaySeconds = 60, 59 },
		},
		{
			name: "codes of an hour, where the server keeps a proof no longer", config: `{"lifetimes":{"email_code_seconds":3600}}`,
			start: func(w *identity.ProjectWays) { w.Times.ProofKeptSeconds = 3600 },
			want:  func(w *identity.ProjectWays) { w.Times.ProofSeconds, w.Times.ProofKeptSeconds = 3600, 4500 },
		},
		{
			name: "keys that live longer than any may", config: `{"non_human_identities":{"key_max_lifetime_days":400}}`,
			want: func(w *identity.ProjectWays) { w.NonHumanKeyMaxAgeSeconds = 400 * day },
		},
		{name: "a server that merges accounts", config: `{}`, start: func(w *identity.ProjectWays) { w.MergeAccounts = true }},
		{name: "a lock shorter than a day", config: `{"login":{"lockout_seconds":900}}`, host: Host{LockoutSeconds: 3 * day}},
		{
			name: "a lock longer than a day", config: `{"login":{"lockout_seconds":172800}}`,
			want: func(w *identity.ProjectWays) { w.Times.ProofKeptSeconds = 2 * day },
		},
		{
			name: "the server's lock is longer than a day", config: `{}`, host: Host{LockoutSeconds: 3 * day},
			want: func(w *identity.ProjectWays) { w.Times.ProofKeptSeconds = 3 * day },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			made := func(changes ...func(*identity.ProjectWays)) identity.ProjectWays {
				ways := settings.DefaultWays()
				for _, change := range changes {
					if change != nil {
						change(&ways)
					}
				}
				return ways
			}
			start, untouched := made(tc.start), made(tc.start)
			want := made(tc.start, func(w *identity.ProjectWays) {
				w.Allowed, w.MaxEmails = append(slices.Clone(every), identity.WayCompany), 2
			}, tc.want)

			ways := waysOf(cmp.Or(tc.project, "acme"), carryOlder(t, tc.config), tc.host, start)
			assert.ElementsMatch(t, want.Allowed, ways.Allowed)
			want.Allowed = ways.Allowed
			assert.Less(t, ways.Times.ReplaySeconds, ways.Times.ProofSeconds)
			assert.Equal(t, want, ways)

			ways.AdminsMayChange[0], ways.DefaultRule[0] = "changed", 'x'
			assert.Equal(t, untouched, start, "what a project starts with is the same for the next one")
		})
	}

	t.Run("a word nobody knows is refused and not left out", func(t *testing.T) {
		t.Parallel()
		ways := waysOf("acme", carryOlder(t, `{"login":{"allowed_methods":"password,fax"}}`), Host{}, settings.DefaultWays())
		assert.Contains(t, ways.Allowed, "fax")
		require.Error(t, settings.CheckWays(ways))
		assert.Equal(t, "ways.allowed", settingIn(settings.CheckWays(ways).Error()))
	})
	for name, config := range map[string]string{
		"what set nothing":  `{}`,
		"a code's shortest": `{"lifetimes":{"email_code_seconds":60}}`,
		"a code's longest":  `{"lifetimes":{"phone_code_seconds":3600}}`,
	} {
		t.Run(name+" fits", func(t *testing.T) {
			t.Parallel()
			require.NoError(t, settings.CheckWays(waysOf("acme", carryOlder(t, config), Host{Phones: true}, settings.DefaultWays())))
		})
	}
}

func TestLookOf(t *testing.T) {
	t.Parallel()
	shared := settings.DefaultLook()
	shared.Name, shared.LogoURL, shared.LogoHosts = "The server", "https://cdn.example.com/mark.png", []string{"cdn.example.com"}
	shared.SenderAddress, shared.SenderName, shared.LinkBase = "post@example.com", "The server", "https://app.example.com"
	host := Host{OwnProjects: []string{"own"}, ConsoleProject: "console", ConsolePath: "/console/"}
	for _, tc := range []struct {
		name, project, domain, config string
		// want changes a look that shows nothing.
		want func(*identity.ProjectLook)
	}{
		{name: "nothing set", config: `{}`},
		{
			name: "every value",
			config: `{"branding":{"source":"project","product_name":"Acme","email_from":"hello@acme.example","email_from_name":"Acme Post",
				"logo_url":"https://CDN.acme.example:8443/mark.png","primary_color":"#102030","support_email":"help@acme.example",
				"list_unsubscribe":"<https://acme.example/stop>","terms_url":"https://acme.example/terms",
				"privacy_url":"https://acme.example/privacy","email_link_base_url":"https://acme.example/account","totp_issuer":"Acme Login"},
				"links":{"app_base_url":"https://app.acme.example"},"email_delivery":{"smtp":{"from":"server@acme.example"}}}`,
			domain: "login.acme.example",
			want: func(l *identity.ProjectLook) {
				l.Name, l.LogoURL, l.LogoHosts = "Acme", "https://CDN.acme.example:8443/mark.png", []string{"cdn.acme.example"}
				l.Color, l.Support = "#102030", "help@acme.example"
				l.TermsURL, l.PrivacyURL = "https://acme.example/terms", "https://acme.example/privacy"
				l.SenderAddress, l.SenderName = "hello@acme.example", "Acme Post"
				l.AuthenticatorName, l.LinkBase = "Acme Login", "https://acme.example/account"
			},
		},
		{
			name: "the server's look by its source", config: `{"branding":{"source":"host_default"}}`,
			want: func(l *identity.ProjectLook) { l.Source = "host_default" },
		},
		{
			name: "the server's own project", project: "own", config: `{}`,
			want: func(l *identity.ProjectLook) { l.Source, l.LinkBase = "host_default", shared.LinkBase },
		},
		{
			name: "the server's own project with a look and links of its own", project: "own",
			config: `{"branding":{"source":"project"},"links":{"source":"none"}}`,
		},
		{
			name:   "its own name, and the links are the server's",
			config: `{"branding":{"source":"project","product_name":"Acme"},"links":{"source":"host_default"}}`,
			want:   func(l *identity.ProjectLook) { l.Name, l.LinkBase = "Acme", shared.LinkBase },
		},
		{
			name: "a mark that is no address", config: `{"branding":{"logo_url":"mark.png"}}`,
			want: func(l *identity.ProjectLook) { l.LogoURL = "mark.png" },
		},
		{
			name: "a mark at an address nobody can read", config: `{"branding":{"logo_url":"https://%zz"}}`,
			want: func(l *identity.ProjectLook) { l.LogoURL = "https://%zz" },
		},
		{
			name: "the sender of its own mail server", config: `{"email_delivery":{"source":"project","smtp":{"from":"server@acme.example"}}}`,
			want: func(l *identity.ProjectLook) { l.SenderAddress = "server@acme.example" },
		},
		{
			name: "links at its app", domain: "login.acme.example",
			config: `{"links":{"source":"host_default","app_base_url":"https://app.acme.example"}}`,
			want:   func(l *identity.ProjectLook) { l.LinkBase = "https://app.acme.example" },
		},
		{
			name: "links at its domain", domain: "login.acme.example", config: `{"links":{"source":"host_default"}}`,
			want: func(l *identity.ProjectLook) { l.LinkBase = "https://login.acme.example" },
		},
		{
			name: "links to the console", project: "console", config: `{"branding":{"email_link_base_url":"https://app.example.com/"}}`,
			want: func(l *identity.ProjectLook) { l.LinkBase = "https://app.example.com/console" },
		},
		{
			name: "links to the console, at the name that says whose it is", project: "console", domain: "console.example.com",
			config: `{"branding":{"email_link_base_url":"https://app.example.com"}}`,
			want:   func(l *identity.ProjectLook) { l.LinkBase = "https://console.example.com/console" },
		},
		{name: "a console whose project names no address for links", project: "console", config: `{"links":{"source":"none"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			start, want := settings.DefaultLook(), settings.DefaultLook()
			start.Stopped, want.Stopped = []string{"way_added"}, []string{"way_added"}
			if tc.want != nil {
				tc.want(&want)
			}
			look := lookOf(tc.project, tc.domain, carryOlder(t, tc.config), host, start, shared)
			assert.Equal(t, want, look)
			look.Stopped[0] = "changed"
			assert.Equal(t, []string{"way_added"}, start.Stopped)
		})
	}
}

func TestLostSettings(t *testing.T) {
	t.Parallel()
	const base = "https://acme.example/account/"
	for _, tc := range []struct {
		name, config, base string
		want               []string
	}{
		{name: "none", config: `{}`},
		{name: "what is carried", config: `{"branding":{"product_name":"Acme"},"login":{"require_2fa":true},"phone":{"unique":true}}`},
		{name: "one time for every code", config: `{"lifetimes":{"email_code_seconds":300,"phone_code_seconds":300}}`},
		{
			name: "codes and links of other times", config: `{"lifetimes":{"email_code_seconds":300,"phone_code_seconds":400,"email_token_seconds":500,"magic_link_seconds":600}}`,
			want: []string{"lifetimes.email_token_seconds", "lifetimes.magic_link_seconds", "lifetimes.phone_code_seconds"},
		},
		{name: "a link that was shorter than the code", config: `{"lifetimes":{"email_code_seconds":300,"magic_link_seconds":60}}`, want: []string{"lifetimes.email_code_seconds"}},
		{
			name: "what owners could change of the ways", config: `{"console":{"owner_editable_settings":["access","login"]}}`,
			want: []string{"console.owner_editable_settings"},
		},
		{name: "owners who could not", config: `{"console":{"owner_editable_settings":["access","branding","links"]}}`},
		{name: "a way out of a list", config: `{"branding":{"list_unsubscribe":"<https://acme.example/stop>"}}`, want: []string{"branding.list_unsubscribe"}},
		{
			name: "a page elsewhere to accept an invitation", config: `{"links":{"tenant_invitation_page_url":"https://other.example/join"}}`,
			base: base, want: []string{"links.tenant_invitation_page_url"},
		},
		{
			name: "a page beside the base for the members", config: `{"links":{"tenant_members_page_url":"https://acme.example/accounts"}}`,
			base: base, want: []string{"links.tenant_members_page_url"},
		},
		{
			name: "pages where there is no base", config: `{"links":{"tenant_members_page_url":"https://acme.example/members"}}`,
			want: []string{"links.tenant_members_page_url"},
		},
		{
			name: "pages under the base", base: base,
			config: `{"links":{"tenant_invitation_page_url":"https://acme.example/account/join","tenant_members_page_url":"https://acme.example/account"}}`,
		},
		{name: "a number on several accounts", config: `{"phone":{"unique":false}}`, want: []string{"phone.unique"}},
		{name: "a number on several accounts, and phones are off", config: `{"phone":{"enabled":false,"unique":false}}`},
		{
			name: "a number that goes to the next", config: `{"phone":{"unique":true,"reassign_after_seconds":60}}`,
			want: []string{"phone.reassign_after_seconds"},
		},
		{
			name: "how long ago they may have signed in", config: `{"recovery_emails":{"reauth_max_age_seconds":60}}`,
			want: []string{"recovery_emails.reauth_max_age_seconds"},
		},
		{
			name:   "products, of which one shows the same",
			config: `{"branding":{"product_name":"Acme"},"products":{"wiki":{"branding":{"product_name":"Acme Wiki"}},"notes":{"branding":{"product_name":"Acme"}},"mail":{}}}`,
			want:   []string{"products.wiki.branding"},
		},
		{
			name:   "all of it is in order",
			config: `{"phone":{"unique":false},"branding":{"list_unsubscribe":"<https://acme.example/stop>"},"products":{"b":{"branding":{"primary_color":"#000000"}},"a":{"branding":{"totp_issuer":"A"}}}}`,
			want:   []string{"branding.list_unsubscribe", "phone.unique", "products.a.branding", "products.b.branding"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			old := carryOlder(t, tc.config)
			lost := lostSettings(old, waysOf("acme", old, Host{}, settings.DefaultWays()), identity.ProjectLook{LinkBase: tc.base})
			if len(tc.want) == 0 {
				assert.Empty(t, lost)
				return
			}
			assert.Equal(t, tc.want, lost)
		})
	}
}

// TestDiffers sets one value after the other, so none is forgotten.
func TestDiffers(t *testing.T) {
	t.Parallel()
	project := olderBranding{Source: "project", ProductName: "Acme"}
	for name, product := range map[string]olderBranding{
		"product_name":        {ProductName: "Acme Wiki"},
		"email_from":          {EmailFrom: "wiki@acme.example"},
		"email_from_name":     {EmailFromName: "Acme Wiki"},
		"logo_url":            {LogoURL: "https://acme.example/wiki.png"},
		"primary_color":       {PrimaryColor: "#102030"},
		"support_email":       {SupportEmail: "wiki@acme.example"},
		"list_unsubscribe":    {ListUnsubscribe: "<https://acme.example/stop>"},
		"terms_url":           {TermsURL: "https://acme.example/terms"},
		"privacy_url":         {PrivacyURL: "https://acme.example/privacy"},
		"email_link_base_url": {EmailLinkBaseURL: "https://wiki.acme.example"},
		"totp_issuer":         {TOTPIssuer: "Acme Wiki"},
	} {
		assert.True(t, product.differs(project), name)
	}
	assert.False(t, olderBranding{}.differs(project), "it shows what its project shows")
	assert.False(t, project.differs(project))
	assert.False(t, olderBranding{Source: "host_default"}.differs(project), "a product never had a source of its own")
}

func TestWithout(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, config, want string }{
		{"nothing set", `{}`, `{}`},
		{"login", `{"login":{"allowed_methods":"password","password_min_length":12,"require_2fa":true}}`, `{"login":{"password_min_length":12}}`},
		{"a section that is left empty", `{"login":{"allowed_methods":"password","require_2fa":false}}`, `{}`},
		{"tenants", `{"tenants":{"self_service":true}}`, `{}`},
		{"recovery addresses", `{"recovery_emails":{"enabled":true,"sign_in":true}}`, `{}`},
		{"sessions", `{"sessions":{"access_token_seconds":60,"managed_access_token_seconds":60}}`, `{"sessions":{"access_token_seconds":60}}`},
		{"keys", `{"non_human_identities":{"key_max_lifetime_days":30,"max_per_owner":3}}`, `{"non_human_identities":{"max_per_owner":3}}`},
		{
			"phones", `{"phone":{"allowed_calling_codes":["44"],"enabled":true,"reassign_after_seconds":60,"unique":true}}`,
			`{"phone":{"allowed_calling_codes":["44"]}}`,
		},
		{"branding and links", `{"branding":{"product_name":"Acme"},"links":{"source":"project"}}`, `{}`},
		{
			"what owners may change", `{"console":{"max_projects_per_account":3,"owner_editable_settings":["access","branding","links","recovery_emails"]}}`,
			`{"console":{"max_projects_per_account":3,"owner_editable_settings":["access","look"]}}`,
		},
		{"the one thing owners could change", `{"console":{"owner_editable_settings":["recovery_emails"]}}`, `{"console":{"owner_editable_settings":[]}}`},
		{"owners who may change what is still called so", `{"console":{"owner_editable_settings": [ "access" ]}}`, `{"console":{"owner_editable_settings": [ "access" ]}}`},
		{"owners who may change the usual", `{"console":{"owner_editable_settings":null}}`, `{"console":{"owner_editable_settings":null}}`},
		{
			"the sender, and no secret beside it", `{"email_delivery":{"smtp":{"from":"server@acme.example","password_enc":"sealed"},"source":"project"}}`,
			`{"email_delivery":{"smtp":{"password_enc":"sealed"},"source":"project"}}`,
		},
		{"a mail server with a sender only", `{"email_delivery":{"smtp":{"from":"server@acme.example"}}}`, `{}`},
		{
			"products", `{"products":{"notes":{"branding":{"product_name":"Notes"}},"wiki":{"branding":{},"minimum_age_band":"teen"}}}`,
			`{"products":{"notes":{},"wiki":{"minimum_age_band":"teen"}}}`,
		},
		{
			"the console", `{"console":{"enabled":true,"reauthentication_max_age_seconds":60}}`,
			`{"console":{"enabled":true}}`,
		},
		{"in capitals", `{"Login":{"Allowed_Methods":"password"},"BRANDING":{}}`, `{}`},
		{
			"what nobody knows stays to the byte", `{ "later" : { "b" : 1.50, "a" : "<\u00e9&>" }, "branding": {}, "access": {} }`,
			`{"access":{},"later":{ "b" : 1.50, "a" : "<\u00e9&>" }}`,
		},
		{"nothing to take out", `{ "later" : [ 1, 2 ] }`, `{ "later" : [ 1, 2 ] }`},
		{"a section that is none", `{"login":"password","phone":null,"products":[]}`, `{"login":"password","phone":null,"products":[]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := without(tc.config)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			again, err := without(got)
			require.NoError(t, err)
			assert.Equal(t, got, again)
		})
	}
	for name, config := range map[string]string{"no JSON": `{"secret":"hush`, "a list": `["hush"]`, "null": `null`, "empty": ``} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := without(config)
			require.EqualError(t, err, errNoObject.Error())
			assert.Empty(t, got)
		})
	}
}

func TestSettingFindings(t *testing.T) {
	t.Parallel()
	of := func(kind, path string) Finding { return Finding{ProjectID: "one", Kind: kind, ID: path} }
	refuse := func(say string) error { return identity.Refuse(connect.CodeInvalidArgument, refusal.LookInvalid, say) }
	for _, tc := range []struct {
		name, config string
		kept         carryKept
		// nameless is a server that shows no name either.
		nameless bool
		want     []Finding
	}{
		{name: "nothing set", config: `{}`},
		{name: "a name of its own", config: `{"branding":{"source":"project","product_name":"Acme"}}`, nameless: true},
		{
			name: "no name", config: `{"branding":{"source":"project"}}`,
			want: []Finding{of(FoundNameless, "branding.product_name")},
		},
		{
			name: "no name, and the server has none", config: `{}`, nameless: true,
			want: []Finding{of(FoundNameless, "branding.product_name")},
		},
		{
			name: "out of bounds", config: `{"non_human_identities":{"key_max_lifetime_days":400}}`,
			want: []Finding{of(FoundSetting, "ways.non_human_key_max_age_seconds")},
		},
		{
			name: "a mark that is not https", config: `{"branding":{"logo_url":"http://acme.example/mark.png"}}`,
			kept: carryKept{logo: refuse("look.logo_url must be an https address.")}, want: []Finding{of(FoundSetting, "look.logo_url")},
		},
		{
			name: "a sender on a domain that is not shown to be its own", config: `{"branding":{"email_from":"hello@beta.example"}}`,
			kept: carryKept{sends: refuse("look.sender_address is on a domain that is not shown to be the product's own.")},
			want: []Finding{of(FoundSender, "look.sender_address")},
		},
		{
			name: "two that say nothing any more", config: `{"phone":{"unique":true,"reassign_after_seconds":60},"recovery_emails":{"reauth_max_age_seconds":60}}`,
			want: []Finding{of(FoundSettingLost, "phone.reassign_after_seconds"), of(FoundSettingLost, "recovery_emails.reauth_max_age_seconds")},
		},
		{
			name: "one that stops and one that is lost", config: `{"login":{"allowed_methods":"fax"},"branding":{"list_unsubscribe":"<https://acme.example/stop>"}}`,
			want: []Finding{of(FoundSetting, "ways.allowed"), of(FoundSettingLost, "branding.list_unsubscribe")},
		},
		{name: "it has both sections", config: `{"ways":{},"look":{},"login":{"allowed_methods":"fax"}}`},
		{name: "a section of another kind", config: `{"login":[]}`, want: []Finding{of(FoundSetting, "login")}},
		{
			name: "two of another kind", config: `{"login":{"lockout_seconds":"9","require_2fa":"yes"}}`,
			want: []Finding{of(FoundSetting, "login.lockout_seconds"), of(FoundSetting, "login.require_2fa")},
		},
		{name: "no object", config: `[]`, want: []Finding{of(FoundSetting, "")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if !tc.nameless {
				tc.kept.shared.Name = "The server"
			}
			s := New(Deps{Kept: tc.kept, Host: Host{OwnProjects: []string{"one"}}})
			found, err := s.settingFindings(t.Context(), store.MoveProject{ProjectRow: store.ProjectRow{ID: "one", ConfigJSON: tc.config}})
			require.NoError(t, err)
			assert.Equal(t, tc.want, found)
		})
	}
	t.Run("a fault is no finding", func(t *testing.T) {
		t.Parallel()
		fault := errors.New("a fault")
		s := New(Deps{Kept: carryKept{sends: fault}})
		found, err := s.settingFindings(t.Context(), store.MoveProject{ProjectRow: store.ProjectRow{ID: "one", ConfigJSON: `{}`}})
		require.ErrorIs(t, err, fault)
		assert.Empty(t, found)
	})
}

func TestSettingIn(t *testing.T) {
	t.Parallel()
	for say, want := range map[string]string{
		"ways.max_emails must be between 1 and 20.":                      "ways.max_emails",
		"Each member of ways.allowed must be a way.":                     "ways.allowed",
		"This must not be more than look.name.":                          "look.name",
		"This would leave a company that nobody could enter.":            "",
		"ways.two_steps needs a passkey or a company in ways.allowed, …": "ways.two_steps",
	} {
		assert.Equal(t, want, settingIn(say), say)
	}
}

// What one project set stops no move: a sender that is not ready and a value no project may have are told.
func TestASenderStopsNoMove(t *testing.T) {
	t.Parallel()
	for _, found := range []struct {
		kind string
		stop bool
	}{{FoundSender, false}, {FoundSetting, false}, {FoundLockedOut, true}} {
		var said strings.Builder
		stop, err := Print(&said, []Finding{{ProjectID: "one", Kind: found.kind, ID: "look.sender_address"}})
		require.NoError(t, err)
		assert.Equal(t, found.stop, stop, found.kind)
		assert.Contains(t, said.String(), "project one: 1 "+found.kind+". A")
	}
}

// carryProject adds a project with an id of its own to a database that is one test's alone.
func carryProject(t *testing.T, db *store.DB, id, status, config string) {
	t.Helper()
	ctx := identity.WithProject(t.Context(), identity.Project{ID: id})
	_, err := db.Exec(ctx, `
		INSERT INTO projects (id, storage_scope_id, name, status, config_json, created_at_ms, updated_at_ms)
		VALUES ($1, $1, 'Acme', $2, $3::jsonb, 1, 1)`, id, status, config)
	require.NoError(t, err)
}

// carryRows is every project of a database as it is stored, by its id.
func carryRows(t *testing.T, db *store.DB) map[string]store.ProjectRow {
	t.Helper()
	projects, err := store.NewOlderMove(db).Projects(t.Context())
	require.NoError(t, err)
	rows := map[string]store.ProjectRow{}
	for _, project := range projects {
		rows[project.ID] = project.ProjectRow
	}
	return rows
}

func carryService(db *store.DB, kept carryKept) *Service {
	kept.projects = store.NewProjects(db)
	return New(Deps{
		DB: db, Steps: store.NewUpgradeSteps(db), Move: store.NewOlderMove(db), Kept: kept, Host: Host{OwnProjects: []string{"own"}},
	})
}

// A section the carrying reads and the settings do not know as one would let its project be served before it is carried.
func TestTheSettingsKnowEverySectionThatIsCarried(t *testing.T) {
	t.Parallel()
	var read []string
	for field := range reflect.TypeFor[olderSections]().Fields() {
		read = append(read, field.Tag.Get("json"))
	}
	assert.ElementsMatch(t, read, settings.OlderSections)
	for _, path := range carriedPaths {
		section, _, _ := strings.Cut(path, ".")
		assert.Contains(t, settings.OlderSections, section)
	}
}

func TestCarrySettings(t *testing.T) {
	t.Parallel()
	const config = `{"cors":{"origins":["https://acme.example"]},"login":{"allowed_methods":"email_otp,passkey","password_min_length":12}}`

	t.Run("every project, once", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.At(t, moveEmpty)
		has, err := settings.Write(`{}`, settings.Defaults())
		require.NoError(t, err)
		carryProject(t, db, "one", "active", config)
		carryProject(t, db, "two", "active", `{}`)
		carryProject(t, db, "three", "active", `{"tenants":{"self_service":true}}`)
		carryProject(t, db, "own", "active", `{}`)
		carryProject(t, db, "shut", "suspended", `{"login":{"require_2fa":true}}`)
		carryProject(t, db, "has", "active", has)
		before := carryRows(t, db)
		s := carryService(db, carryKept{shared: identity.ProjectLook{Name: "The server", LinkBase: "https://app.example.com"}})

		changed, err := s.CarrySettings(t.Context())
		require.NoError(t, err)
		assert.Equal(t, 5, changed)

		after := carryRows(t, db)
		read := func(id string) settings.Sections {
			sections, err := settings.Read(after[id].ConfigJSON)
			require.NoError(t, err)
			return sections
		}
		assert.Equal(t, before["has"], after["has"])
		assert.ElementsMatch(t, []string{"email_code", "passkey", "authenticator", "recovery_code"}, read("one").Ways.Allowed)
		assert.Contains(t, after["one"].ConfigJSON, `"cors": {"origins": ["https://acme.example"]}`)
		assert.Contains(t, after["one"].ConfigJSON, `"login": {"password_min_length": 12}`)
		assert.Contains(t, read("two").Ways.Allowed, identity.WayPassword)
		assert.Equal(t, "project", read("two").Look.Source)
		assert.Empty(t, read("two").Look.LinkBase)
		assert.Equal(t, "people", read("three").Ways.Companies)
		assert.Equal(t, "host_default", read("own").Look.Source)
		assert.Equal(t, "https://app.example.com", read("own").Look.LinkBase)
		assert.Empty(t, read("own").Look.Name, "it is shown by the source, and is nobody's own")
		assert.True(t, read("shut").Ways.TwoSteps)
		assert.Equal(t, "suspended", after["shut"].Status)

		changed, err = s.CarrySettings(t.Context())
		require.NoError(t, err)
		assert.Zero(t, changed)
		assert.Equal(t, after, carryRows(t, db))
	})
	// carryLogged carries the settings of a database, and returns the lines that say something of a project.
	carryLogged := func(t *testing.T, db *store.DB, kept carryKept) (int, *observer.ObservedLogs) {
		t.Helper()
		core, lines := observer.New(zap.InfoLevel)
		s := carryService(db, kept)
		s.Log = zap.New(core)
		changed, err := s.CarrySettings(t.Context())
		require.NoError(t, err)
		return changed, lines
	}
	named := func(lines *observer.ObservedLogs, message string) []string {
		var said []string
		for _, line := range lines.FilterMessage(message).All() {
			said = append(said, fmt.Sprint(line.ContextMap()["project_id"], " ", line.ContextMap()["setting"]))
		}
		return said
	}
	ofProject := func(t *testing.T, db *store.DB, id string) settings.Sections {
		t.Helper()
		sections, err := settings.Read(carryRows(t, db)[id].ConfigJSON)
		require.NoError(t, err)
		return sections
	}

	t.Run("a value out of bounds is left at what a project starts with", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.At(t, moveEmpty)
		carryProject(t, db, "one", "active", config)
		carryProject(t, db, "two", "active", `{"non_human_identities":{"key_max_lifetime_days":400}}`)

		changed, lines := carryLogged(t, db, carryKept{})
		assert.Equal(t, 2, changed)
		assert.Equal(t, settings.DefaultWays().NonHumanKeyMaxAgeSeconds, ofProject(t, db, "two").Ways.NonHumanKeyMaxAgeSeconds)
		assert.Equal(t, []string{"two ways.non_human_key_max_age_seconds"}, named(lines, "project_setting_set_aside"))
	})
	t.Run("a way nobody knows is dropped, and nothing is opened for it", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.At(t, moveEmpty)
		carryProject(t, db, "one", "active", `{"login":{"allowed_methods":"passkey,fax"},"phone":{"enabled":false}}`)
		carryProject(t, db, "two", "active", `{"login":{"allowed_methods":"fax"},"phone":{"enabled":false}}`)

		_, lines := carryLogged(t, db, carryKept{})
		assert.Equal(t, []string{"passkey", "authenticator", "recovery_code"}, ofProject(t, db, "one").Ways.Allowed)
		assert.Equal(t, []string{"authenticator", "recovery_code", "email_code"}, ofProject(t, db, "two").Ways.Allowed)
		assert.Equal(t, []string{"one ways.allowed", "two ways.allowed"}, named(lines, "project_setting_set_aside"))
	})
	t.Run("what is of another kind is set aside, and the rest is carried", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.At(t, moveEmpty)
		carryProject(t, db, "one", "active",
			`{"login":{"allowed_methods":["alice@acme.example"],"require_2fa":true},"branding":{"product_name":"Acme"}}`)

		changed, lines := carryLogged(t, db, carryKept{})
		assert.Equal(t, 1, changed)
		got := ofProject(t, db, "one")
		assert.Equal(t, []string{"email_code", "authenticator", "recovery_code"}, got.Ways.Allowed[:3], "nothing is opened that may have been closed")
		assert.NotContains(t, got.Ways.Allowed, identity.WayPassword)
		assert.True(t, got.Ways.TwoSteps)
		assert.Equal(t, "Acme", got.Look.Name)
		assert.Equal(t, []string{"one login.allowed_methods"}, named(lines, "project_setting_set_aside"))
		assert.Equal(t, `"email_otp"`, lines.FilterMessage("project_setting_set_aside").All()[0].ContextMap()["taken"])
		for _, line := range lines.All() {
			assert.NotContains(t, fmt.Sprint(line.Message, line.ContextMap()), "alice")
		}
	})
	t.Run("settings that are not one object are left, and named", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.At(t, moveEmpty)
		carryProject(t, db, "one", "active", config)
		carryProject(t, db, "two", "active", `[]`)
		before := carryRows(t, db)

		changed, lines := carryLogged(t, db, carryKept{})
		assert.Equal(t, 1, changed)
		assert.Equal(t, before["two"], carryRows(t, db)["two"])
		require.Len(t, lines.FilterMessage("project_settings_unreadable").All(), 1)
		assert.Equal(t, "two", lines.FilterMessage("project_settings_unreadable").All()[0].ContextMap()["project_id"])
	})
	t.Run("one that was passed over is carried once it can be read, and no other twice", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.At(t, moveEmpty)
		carryProject(t, db, "one", "active", config)
		carryProject(t, db, "two", "active", `[]`)
		carryProject(t, db, "three", "active", `{"login":[],"tenants":{"self_service":true}}`)
		set := func(id, config string) {
			_, err := db.Exec(lookCtx(t.Context(), id), `UPDATE projects SET config_json = $2::jsonb WHERE id = $1`, id, config)
			require.NoError(t, err)
		}

		changed, lines := carryLogged(t, db, carryKept{})
		assert.Equal(t, 1, changed)
		assert.Len(t, lines.FilterMessage("project_settings_unreadable").All(), 2)
		one := carryRows(t, db)["one"]

		set("two", `{"login":{"allowed_methods":"passkey","require_2fa":true}}`)
		changed, lines = carryLogged(t, db, carryKept{})
		assert.Equal(t, 1, changed)
		assert.True(t, ofProject(t, db, "two").Ways.TwoSteps)
		assert.NotContains(t, ofProject(t, db, "two").Ways.Allowed, identity.WayPassword)
		assert.Len(t, lines.FilterMessage("project_settings_unreadable").All(), 1)

		set("three", `{"login":{"require_2fa":true},"tenants":{"self_service":true}}`)
		changed, _ = carryLogged(t, db, carryKept{})
		assert.Equal(t, 1, changed)
		assert.True(t, ofProject(t, db, "three").Ways.TwoSteps)
		assert.Equal(t, "people", ofProject(t, db, "three").Ways.Companies)
		assert.Equal(t, one, carryRows(t, db)["one"])

		carryProject(t, db, "new", "active", `{"login":{"require_2fa":true}}`)
		changed, _ = carryLogged(t, db, carryKept{})
		assert.Zero(t, changed, "the step is over once nobody waits for it")
	})
	t.Run("a company nobody could enter is named", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.At(t, moveEmpty)
		carryProject(t, db, "one", "active", config)
		carryProject(t, db, "two", "active", config)
		carryCompany(t, db, "two", "acme", "password")
		carryCompany(t, db, "two", "beta", "passkey,password")

		changed, lines := carryLogged(t, db, carryKept{shut: map[string]int{"two": 1}})
		assert.Equal(t, 2, changed)
		shut := lines.FilterMessage("project_companies_shut_out").All()
		require.Len(t, shut, 1)
		assert.Equal(t, "two", shut[0].ContextMap()["project_id"])
		assert.Equal(t, []any{"acme"}, shut[0].ContextMap()["tenant_ids"], "the people of beta come in with a passkey")
	})
	t.Run("two servers at once", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.At(t, moveEmpty)
		for _, id := range []string{"one", "two", "three"} {
			carryProject(t, db, id, "active", config)
		}
		var (
			both    sync.WaitGroup
			start   = make(chan struct{})
			changed [2]int
			errs    [2]error
		)
		for i := range changed {
			s := carryService(db, carryKept{})
			both.Go(func() {
				<-start
				changed[i], errs[i] = s.CarrySettings(t.Context())
			})
		}
		close(start)
		both.Wait()
		require.NoError(t, errors.Join(errs[:]...))
		assert.ElementsMatch(t, []int{0, 3}, changed[:])
		for id, row := range carryRows(t, db) {
			assert.EqualValues(t, 1, row.ConfigVersion, id)
		}
	})
}

// carryCompany adds a company with one member to a project, whose older rule takes these methods.
func carryCompany(t *testing.T, db *store.DB, projectID, tenantID, methods string) {
	t.Helper()
	ctx := identity.WithProject(t.Context(), identity.Project{ID: projectID})
	member := tenantID + "-member"
	for _, add := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users (id, project_id, email, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, 1, 1)`, []any{member, projectID, member + "@example.com"}},
		{`INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($1, $2, 'Acme', 'claimed', 1, 1)`, []any{tenantID, projectID}},
		{`INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, source, created_at_ms, updated_at_ms)
			VALUES ($1, $2, $3, $4, 'invited', 1, 1)`, []any{tenantID + "-place", projectID, tenantID, member}},
		{`INSERT INTO login_policies (id, project_id, tenant_id, allowed_methods, created_at_ms, updated_at_ms)
			VALUES ($1, $2, $3, $4, 1, 1)`, []any{tenantID + "-rule", projectID, tenantID, methods}},
	} {
		_, err := db.Exec(ctx, add.sql, add.args...)
		require.NoError(t, err)
	}
}
