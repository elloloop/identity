package older_test

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/connection"
	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// copyPolicy is a company's older rule, with what else a test says of it.
func copyPolicy(tenantID string, more copyRow) copySeed {
	row := copyRow{"id": "policy-" + tenantID, "tenant_id": tenantID, "updated_at_ms": 7}
	maps.Copy(row, more)
	return copySeed{"login_policies", row}
}

// copyEveryWay is a project that offers every way there is.
var copyEveryWay = identity.ProjectWays{
	Allowed: []string{
		identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey, identity.WayProvider,
		identity.WayCompany, identity.WayAuthenticator, identity.WayRecoveryCode,
	},
	CompanySignIn: true,
}

// copyRulesAsTheyWere holds every rule of the project of ctx to what was so before a company could say otherwise.
func copyRulesAsTheyWere(ctx context.Context, t *testing.T, w *copyWorld) {
	t.Helper()
	assert.Empty(t, w.lines(ctx, t, `
		SELECT tenant_id FROM tenant_rules
		WHERE project_id = $1 AND NOT (guests = members AND children IS NULL AND ours IS NULL AND non_human = '{}'
			AND guests_allowed AND guests_elsewhere = 'anywhere' AND guests_elsewhere_tenant_ids = '{}' AND guests_end_after_days = 0
			AND NOT app_passwords_allowed AND NOT attached_phones_allowed AND NOT attached_addresses_allowed
			AND address_providers = '{}' AND admins_may_change = '{}' AND version = 1 AND updated_by = '' AND updated_at_ms = 7)`),
		"a rule that says what its company never did")
}

// TestCopyRules turns each company's older rule into the new one, field for field.
//
// A list of ways that is empty stays empty, which is every way of the project. The older rule asked nothing of the
// address, and nobody but the product's staff could change it. A word in the list that is no way stops the migration:
// leaving it out would open or shut a door nobody asked for.
func TestCopyRules(t *testing.T) {
	t.Parallel()
	t.Run("the fields", func(t *testing.T) {
		t.Parallel()
		code, company := []string{identity.WayEmailCode}, []string{identity.WayCompany}
		cases := []struct {
			name        string
			policy      copyRow
			want        identity.DoorRule
			addressWays []string
			password    int32
		}{
			{name: "nothing", addressWays: code},
			{
				name: "one way", policy: copyRow{"allowed_methods": "password"},
				want: identity.DoorRule{Ways: []string{identity.WayPassword}}, addressWays: code,
			},
			{
				name: "each way, in the order of the list", policy: copyRow{"allowed_methods": "sso,passkey,oauth,email_otp,password"},
				want: identity.DoorRule{Ways: []string{
					identity.WayCompany, identity.WayPasskey, identity.WayProvider, identity.WayEmailCode, identity.WayPassword,
				}}, addressWays: code,
			},
			{
				name: "spaces, capitals, a way twice and one comma too many", policy: copyRow{"allowed_methods": " Password , EMAIL_OTP,\tpassword,, "},
				want: identity.DoorRule{Ways: []string{identity.WayPassword, identity.WayEmailCode}}, addressWays: code,
			},
			{name: "a list of spaces", policy: copyRow{"allowed_methods": "  "}, addressWays: code},
			{
				name: "only a provider, which cannot say which one proves an address", policy: copyRow{"allowed_methods": "oauth"},
				want: identity.DoorRule{Ways: []string{identity.WayProvider}}, addressWays: code,
			},
			{
				name: "only the company's own", policy: copyRow{"allowed_methods": "sso"},
				want: identity.DoorRule{Ways: company}, addressWays: company,
			},
			{
				name: "the company's own is asked for, with passwords listed", policy: copyRow{"allowed_methods": "password,sso", "sso_required": true},
				want: identity.DoorRule{Ways: company}, addressWays: company,
			},
			{
				name: "the company's own is asked for, with nothing listed", policy: copyRow{"sso_required": true},
				want: identity.DoorRule{Ways: company}, addressWays: company,
			},
			{name: "two steps", policy: copyRow{"require_2fa": true}, want: identity.DoorRule{TwoSteps: true}, addressWays: code},
			{
				name: "two steps, the first by a password", policy: copyRow{"require_2fa": true, "allowed_methods": "password"},
				want: identity.DoorRule{TwoSteps: true, Ways: []string{identity.WayPassword, identity.WayAuthenticator}}, addressWays: code,
			},
			{
				name: "two steps, which a passkey is", policy: copyRow{"require_2fa": true, "allowed_methods": "passkey"},
				want: identity.DoorRule{TwoSteps: true, Ways: []string{identity.WayPasskey}}, addressWays: code,
			},
			{
				name: "two steps, the first by the company's own", policy: copyRow{"require_2fa": true, "sso_required": true},
				want: identity.DoorRule{TwoSteps: true, Ways: []string{identity.WayCompany, identity.WayAuthenticator}}, addressWays: company,
			},
			{name: "again after a day", policy: copyRow{"session_absolute_timeout_seconds": 86400}, want: identity.DoorRule{AgainAfterSeconds: 86400}, addressWays: code},
			{name: "idle for an hour", policy: copyRow{"session_idle_timeout_seconds": 3600}, want: identity.DoorRule{IdleSeconds: 3600}, addressWays: code},
			{name: "a phone", policy: copyRow{"require_verified_phone": true}, want: identity.DoorRule{VerifiedPhone: true}, addressWays: code},
			{
				name: "a phone of two countries", policy: copyRow{"require_verified_phone": true, "phone_calling_codes": []string{"44", "1"}},
				want: identity.DoorRule{VerifiedPhone: true, PhoneCallingCodes: []string{"44", "1"}}, addressWays: code,
			},
			{name: "a long password", policy: copyRow{"password_min_length": 14}, addressWays: code, password: 14},
			{
				name: "all of it",
				policy: copyRow{
					"allowed_methods": "password,passkey", "require_2fa": true, "session_absolute_timeout_seconds": 43200, "session_idle_timeout_seconds": 1800,
					"require_verified_phone": true, "phone_calling_codes": []string{"44"}, "password_min_length": 12,
				},
				want: identity.DoorRule{
					Ways: []string{identity.WayPassword, identity.WayPasskey, identity.WayAuthenticator}, TwoSteps: true,
					AgainAfterSeconds: 43200, IdleSeconds: 1800, VerifiedPhone: true, PhoneCallingCodes: []string{"44"},
				},
				addressWays: code, password: 12,
			},
		}
		w := newCopyWorld(t)
		var seeds []copySeed
		for i, c := range cases {
			id := "company" + strconv.Itoa(i)
			seeds = append(seeds, copySeed{"tenants", copyRow{"id": id}}, copyPolicy(id, c.policy))
		}
		ctx := w.project(t, "shop", append(seeds, copySeed{"tenants", copyRow{"id": "without"}})...)
		w.newest(t)
		copyRulesAsTheyWere(ctx, t, w)
		rules := store.NewTenantRules(w.db)
		for i, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				t.Parallel()
				got, err := rules.Of(ctx, "shop-company"+strconv.Itoa(i))
				require.NoError(t, err)
				require.NotNil(t, got)
				asked, err := door.Read(got.Members)
				require.NoError(t, err)
				c.want.Address = identity.AddressAny
				assert.Equal(t, c.want, asked)
				assert.Equal(t, c.addressWays, got.AddressWays)
				assert.Equal(t, c.password, got.PasswordMinLength)
			})
		}
		none, err := rules.Of(ctx, "shop-without")
		require.NoError(t, err)
		assert.Nil(t, none, "a company that said nothing has the project's own")
	})

	// Each of the 32 lists, with and without two steps, and with and without the company's own sign-in asked for. What
	// the older rule meant is written here once more, as its server decided it.
	t.Run("what each list means", func(t *testing.T) {
		t.Parallel()
		methods := []string{"password", "email_otp", "oauth", "passkey", "sso"}
		ways := []string{identity.WayPassword, identity.WayEmailCode, identity.WayProvider, identity.WayPasskey, identity.WayCompany}
		type policy struct {
			listed   []string
			required bool
			twoSteps bool
		}
		older := func(p policy, method string) (taken, alone bool) {
			if p.required && method != "sso" {
				return false, false
			}
			if !p.required && len(p.listed) > 0 && !slices.Contains(p.listed, method) {
				return false, false
			}
			return true, !p.twoSteps || method == "passkey" || method == "sso"
		}

		var policies []policy
		var seeds []copySeed
		for set := range 1 << len(methods) {
			var listed []string
			for i, method := range methods {
				if set&(1<<i) != 0 {
					listed = append(listed, method)
				}
			}
			for _, required := range []bool{false, true} {
				for _, twoSteps := range []bool{false, true} {
					id := "company" + strconv.Itoa(len(policies))
					policies = append(policies, policy{listed, required, twoSteps})
					seeds = append(seeds, copySeed{"tenants", copyRow{"id": id}}, copyPolicy(id, copyRow{
						"allowed_methods": strings.Join(listed, ","), "sso_required": required, "require_2fa": twoSteps,
					}))
				}
			}
		}
		w := newCopyWorld(t)
		ctx := w.project(t, "shop", seeds...)
		w.newest(t)
		copyRulesAsTheyWere(ctx, t, w)
		rules := store.NewTenantRules(w.db)
		for i, p := range policies {
			got, err := rules.Of(ctx, "shop-company"+strconv.Itoa(i))
			require.NoError(t, err)
			require.NotNil(t, got)
			for _, role := range []string{identity.RoleMember, identity.RoleGuest} {
				rule, err := door.RuleFor(identity.Visitor{
					Rule: *got, Project: copyEveryWay, Membership: identity.TenantMembership{ID: "place", Role: role},
				})
				require.NoError(t, err)
				assert.Equal(t, p.twoSteps, rule.TwoSteps, "%+v", p)
				assert.True(t, door.CanBeMet(rule, copyEveryWay), "somebody can come in under %+v", p)
				for m, method := range methods {
					taken, alone := older(p, method)
					assert.Equal(t, taken, slices.Contains(rule.Ways, ways[m]), "%s under %+v", method, p)
					if taken && !alone {
						assert.Contains(t, rule.Ways, identity.WayAuthenticator, "the step after %s under %+v", method, p)
					}
				}
			}
		}
	})

	t.Run("a word that is no way", func(t *testing.T) {
		t.Parallel()
		company := func(id, listed string) []copySeed {
			return []copySeed{{"tenants", copyRow{"id": id}}, copyPolicy(id, copyRow{"allowed_methods": listed})}
		}
		w := newCopyWorld(t)
		clean := w.project(t, "clean", company("acme", "password")...)
		other := w.project(t, "other", company("acme", "password,magic")...)
		shop := w.project(t, "shop", slices.Concat(company("beta", "sms"), company("acme", ", ,"), company("gamma", "passkey"))...)
		stopped := copyStopped(t, w.to(copyDone))
		assert.Equal(t, copyBadData, stopped.Code)
		assert.Equal(t, "nothing was copied, as this has to be put right first:"+
			"\nproject other: 1 login policies whose allowed_methods has a word that is no way in, or none. The companies: other-acme."+
			"\nproject shop: 2 login policies whose allowed_methods has a word that is no way in, or none. The companies: shop-acme, shop-beta.",
			stopped.Message)
		for _, ctx := range []context.Context{clean, other, shop} {
			w.nothingCopied(ctx, t)
		}
	})

	t.Run("of a company of another project", func(t *testing.T) {
		t.Parallel()
		w := newCopyWorld(t)
		other := w.project(t, "other", copySeed{"tenants", copyRow{"id": "acme"}})
		ctx := w.project(t, "shop", slices.Concat(
			[]copySeed{{"tenants", copyRow{"id": "acme"}}, copyPolicy("acme", nil)},
			// What it lists stops nothing, as it is nobody's rule.
			[]copySeed{copyPolicy("lost", copyRow{"tenant_id": copyAsIs("other-acme"), "allowed_methods": "magic"})})...)
		assert.Contains(t, w.told(t)["shop"], "1 rules, left out: 1 of no company here")
		assert.Equal(t, []string{"acme"}, w.lines(ctx, t, `SELECT tenant_id FROM tenant_rules WHERE project_id = $1`))
		assert.Empty(t, w.lines(other, t, `SELECT tenant_id FROM tenant_rules WHERE project_id = $1`))
	})
}

// TestCopyBreakGlass gives every rule the owners who may come in past it: whoever made the company, while they are an
// owner of it who can sign in, and else every owner who can. A company without one gets an empty list, and its
// product's staff can act for it.
func TestCopyBreakGlass(t *testing.T) {
	t.Parallel()
	made := copySeed{"tenants", copyRow{"id": "acme", "created_by": "alice"}}
	policy := copyPolicy("acme", nil)
	alice, bob, carol := copyHolds("alice", "alice@acme.example", 5), copyHolds("bob", "bob@acme.example", 5), copyHolds("carol", "carol@acme.example", 5)
	place := func(userID, role string) copySeed { return copyMember("acme", userID, copyRow{"role": role}) }
	account := func(more copyRow) copySeed {
		row := maps.Clone(alice.row)
		maps.Copy(row, more)
		return copySeed{"users", row}
	}
	copyCases(t, []copyCase{
		{"the maker owns it", []copySeed{made, policy, alice, bob, place("alice", "owner"), place("bob", "owner")}, []string{"acme: alice"}},
		{
			"the maker left",
			[]copySeed{made, policy, alice, bob, copyMember("acme", "alice", copyRow{"role": "owner", "status": "inactive"}), place("bob", "owner")},
			[]string{"acme: bob"},
		},
		{"the maker has no place", []copySeed{made, policy, alice, bob, place("bob", "owner")}, []string{"acme: bob"}},
		{"the maker is only a member", []copySeed{made, policy, alice, bob, place("alice", "member"), place("bob", "owner")}, []string{"acme: bob"}},
		{
			"three owners, and nobody knows who made it",
			[]copySeed{{"tenants", copyRow{"id": "acme"}}, policy, carol, alice, bob, place("bob", "owner"), place("carol", "owner"), place("alice", "owner")},
			[]string{"acme: alice, bob, carol"},
		},
		{"no owner", []copySeed{made, policy, alice, bob, place("alice", "admin"), place("bob", "member")}, []string{"acme: "}},
		{"nobody at all", []copySeed{made, policy}, []string{"acme: "}},
		{
			"a maker whose account is suspended",
			[]copySeed{made, policy, account(copyRow{"status": "suspended"}), bob, place("alice", "owner"), place("bob", "owner")},
			[]string{"acme: bob"},
		},
		{
			"an only owner whose account is suspended",
			[]copySeed{made, policy, account(copyRow{"status": "suspended"}), place("alice", "owner")},
			[]string{"acme: "},
		},
		{
			"an owner whose account was merged away",
			[]copySeed{made, policy, bob, account(copyRow{"merged_into_user_id": "bob"}), place("alice", "owner"), place("bob", "owner")},
			[]string{"acme: bob"},
		},
		{
			"an owner of another company",
			[]copySeed{made, policy, {"tenants", copyRow{"id": "beta"}}, alice, bob, copyMember("beta", "alice", copyRow{"role": "owner"}), place("bob", "owner")},
			[]string{"acme: bob"},
		},
		{"a company without a rule", []copySeed{made, alice, place("alice", "owner")}, nil},
	}, func(ctx context.Context, t *testing.T, w *copyWorld) []string {
		t.Helper()
		return w.lines(ctx, t, `SELECT tenant_id || ': ' || array_to_string(break_glass_user_ids, ', ') FROM tenant_rules WHERE project_id = $1`)
	})

	t.Run("those without one are counted", func(t *testing.T) {
		t.Parallel()
		w := newCopyWorld(t)
		w.project(t, "shop", made, policy, alice, place("alice", "owner"), copySeed{"tenants", copyRow{"id": "beta"}}, copyPolicy("beta", nil))
		assert.Contains(t, w.told(t)["shop"], "1 rules no owner may come in past")
	})
}

// copyOrigins is the address of a project's pages.
type copyOrigins string

func (o copyOrigins) Of(context.Context) (string, error) { return string(o), nil }

// TestCopySignIns carries what a company wrote down of its own sign-in, as a draft. Nobody ever came in by one, so none
// is on before somebody tried it. The client secret stood there in the clear and is not carried: an owner types it
// again. What has the shape of neither protocol stays behind, and is counted.
func TestCopySignIns(t *testing.T) {
	t.Parallel()
	const secret = "a-secret-in-the-clear"
	oidc := func(o connection.OIDCSettings) *connection.Settings { return &connection.Settings{OIDC: &o} }
	saml := func(s connection.SAMLSettings) *connection.Settings { return &connection.Settings{SAML: &s} }
	wiki := connection.OIDCSettings{Issuer: "https://login.acme.example", ClientID: "wiki"}
	const metadata = `<EntityDescriptor entityID=\"https://login.acme.example\"/>`
	cases := []struct {
		name    string
		company copyRow
		wrote   string
		called  string // "" is Acme
		want    *connection.Settings
	}{
		{name: "OpenID Connect", wrote: `{"oidc":{"issuer":"https://login.acme.example","client_id":"wiki"}}`, want: oidc(wiki)},
		{name: "OpenID Connect at the top", wrote: `{"issuer":"https://login.acme.example","client_id":"wiki"}`, want: oidc(wiki)},
		{
			name:  "with a claim for the address and one to match",
			wrote: `{"oidc":{"issuer":"https://login.acme.example","client_id":"wiki","address_claim":"upn","must_match":{"org":"acme","none":null}}}`,
			want: oidc(connection.OIDCSettings{
				Issuer: "https://login.acme.example", ClientID: "wiki", AddressClaim: "upn", MustMatch: map[string]string{"org": "acme"},
			}),
		},
		{
			name: "with its secret, nested", wrote: `{"oidc":{"issuer":"https://login.acme.example","client_id":"wiki","client_secret":"` + secret + `"}}`,
			want: oidc(wiki),
		},
		{
			name: "with its secret, at the top", wrote: `{"issuer":"https://login.acme.example","client_id":"wiki","client_secret":"` + secret + `"}`,
			want: oidc(wiki),
		},
		{
			name: "with words nobody reads", wrote: `{"protocol":"oidc","oidc":{"issuer":"https://login.acme.example","client_id":"wiki","scopes":["openid"]}}`,
			want: oidc(wiki),
		},
		{
			name: "SAML by its text", wrote: `{"saml":{"metadata_xml":"` + metadata + `"}}`,
			want: saml(connection.SAMLSettings{MetadataXML: `<EntityDescriptor entityID="https://login.acme.example"/>`}),
		},
		{
			name: "SAML by its text, at the top", wrote: `{"metadata_xml":"` + metadata + `"}`,
			want: saml(connection.SAMLSettings{MetadataXML: `<EntityDescriptor entityID="https://login.acme.example"/>`}),
		},
		{
			name: "SAML by an address", wrote: `{"saml":{"metadata_url":"https://login.acme.example/saml"}}`,
			want: saml(connection.SAMLSettings{MetadataURL: "https://login.acme.example/saml"}),
		},
		{
			name: "SAML by an address and a text", wrote: `{"saml":{"metadata_url":"https://login.acme.example/saml","metadata_xml":"` + metadata + `"}}`,
			want: saml(connection.SAMLSettings{MetadataURL: "https://login.acme.example/saml"}),
		},
		{
			name: "both protocols", wrote: `{"saml":{"metadata_url":"https://login.acme.example/saml"},"oidc":{"issuer":"https://login.acme.example","client_id":"wiki"}}`,
			want: oidc(wiki),
		},
		{
			name: "OpenID Connect half written, and SAML", wrote: `{"oidc":{"issuer":"https://login.acme.example"},"saml":{"metadata_url":"https://login.acme.example/saml"}}`,
			want: saml(connection.SAMLSettings{MetadataURL: "https://login.acme.example/saml"}),
		},
		{name: "SAML by an address in the clear", wrote: `{"saml":{"metadata_url":"http://login.acme.example/saml"}}`},
		{name: "no client", wrote: `{"oidc":{"issuer":"https://login.acme.example"}}`},
		{name: "an issuer that is no text", wrote: `{"oidc":{"issuer":7,"client_id":"wiki"}}`},
		{name: "a claim to match that is no text", wrote: `{"oidc":{"issuer":"https://login.acme.example","client_id":"wiki","must_match":{"org":7}}}`},
		{name: "a list", wrote: `[]`},
		{name: "words of neither", wrote: `{"idp":"acme"}`},
		{name: "nothing"},
		{
			name: "a name on two lines", company: copyRow{"name": " Acme\n\tand Beta "}, called: "Acme and Beta",
			wrote: `{"issuer":"https://login.acme.example","client_id":"wiki"}`, want: oidc(wiki),
		},
		{
			name: "a name longer than a button", company: copyRow{"name": strings.Repeat("é", 99) + " and more"}, called: strings.Repeat("é", 99),
			wrote: `{"issuer":"https://login.acme.example","client_id":"wiki"}`, want: oidc(wiki),
		},
		{
			name: "no name but a domain", company: copyRow{"name": " ", "primary_domain": "acme.example"}, called: "acme.example",
			wrote: `{"issuer":"https://login.acme.example","client_id":"wiki"}`, want: oidc(wiki),
		},
		{
			name: "no name at all", company: copyRow{"name": ""}, called: "Company sign-in",
			wrote: `{"issuer":"https://login.acme.example","client_id":"wiki"}`, want: oidc(wiki),
		},
	}

	t.Run("what each wrote", func(t *testing.T) {
		t.Parallel()
		var seeds []copySeed
		carried, neither := 0, 0
		for i, c := range cases {
			id := "company" + strconv.Itoa(i)
			company, policy := copyRow{"id": id}, copyRow{"created_at_ms": 6}
			maps.Copy(company, c.company)
			if c.wrote != "" {
				policy["sso_connection_json"] = c.wrote
			}
			seeds = append(seeds, copySeed{"tenants", company}, copyPolicy(id, policy))
			switch {
			case c.want != nil:
				carried++
			case c.wrote != "":
				neither++
			}
		}
		w := newCopyWorld(t)
		w.project(t, "other", copySeed{"tenants", copyRow{"id": "acme"}})
		ctx := w.project(t, "shop", append(seeds,
			copyPolicy("lost", copyRow{"tenant_id": copyAsIs("other-acme"), "sso_connection_json": cases[0].wrote}))...)
		assert.Contains(t, w.told(t)["shop"],
			strconv.Itoa(carried)+" company sign-ins, left out: "+strconv.Itoa(neither)+" of neither shape, 1 of no company here")
		assert.Equal(t, carried, w.count(ctx, t, `
			SELECT count(*) FROM sign_in_connections
			WHERE project_id = $1 AND id ~ '^[0-9a-f]{32}$' AND state = 'draft' AND secret_encrypted IS NULL AND NOT makes_accounts AND domain_id = ''
				AND replaces_id = '' AND tried_at_ms = 0 AND tried_by = '' AND trier_user_id = '' AND version = 1 AND created_by = ''
				AND created_at_ms = 6 AND last_used_at_ms = 0`), "each is a draft that nobody tried")
		for _, table := range copyFilled {
			assert.Zero(t, w.count(ctx, t, "SELECT count(*) FROM "+table+" AS kept WHERE project_id = $1 AND strpos(kept::text, $2) > 0", secret), table)
		}

		company := connection.New(connection.Deps{Connections: store.NewSignInConnections(w.db), Origins: copyOrigins("https://shop.example.com")})
		for i, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				t.Parallel()
				shown, err := company.List(ctx, "shop-company"+strconv.Itoa(i))
				require.NoError(t, err)
				if c.want == nil {
					assert.Empty(t, shown)
					return
				}
				require.Len(t, shown, 1)
				assert.Equal(t, *c.want, shown[0].Settings)
				if c.called == "" {
					c.called = "Acme"
				}
				assert.Equal(t, c.called, shown[0].Name)
				if c.want.OIDC != nil {
					assert.Equal(t, connection.ProtocolOIDC, shown[0].Protocol)
				} else {
					assert.Equal(t, connection.ProtocolSAML, shown[0].Protocol)
				}
			})
		}
	})

	// At such an issuer anybody can make an organisation of their own, and name any address there. The draft is carried
	// as the company wrote it, and whoever turns it on is told which claim says who they are.
	t.Run("at an issuer that many organisations share", func(t *testing.T) {
		t.Parallel()
		issuers := []string{
			"https://accounts.google.com", "https://login.microsoftonline.com/common/v2.0", "https://login.microsoftonline.com/organizations/v2.0",
		}
		var seeds []copySeed
		for i, issuer := range issuers {
			wrote, err := json.Marshal(map[string]string{"issuer": issuer, "client_id": "wiki"})
			require.NoError(t, err)
			id := "company" + strconv.Itoa(i)
			seeds = append(seeds, copySeed{"tenants", copyRow{"id": id}}, copyPolicy(id, copyRow{"sso_connection_json": string(wrote)}))
		}
		w := newCopyWorld(t)
		w.project(t, "shop", seeds...)
		w.copies(t)
		ctx := identity.WithProject(t.Context(), identity.Project{ID: "shop", Ways: copyEveryWay})
		company := connection.New(connection.Deps{Connections: store.NewSignInConnections(w.db), Origins: copyOrigins("https://shop.example.com")})
		for i, issuer := range issuers {
			claim, shared := connection.SharedIssuer(issuer)
			require.True(t, shared)
			require.NotEmpty(t, claim)
			shown, err := company.List(ctx, "shop-company"+strconv.Itoa(i))
			require.NoError(t, err)
			require.Len(t, shown, 1)
			assert.Equal(t, connection.StateDraft, shown[0].State)
			assert.Equal(t, issuer, shown[0].Settings.OIDC.Issuer)
			_, err = company.Save(ctx, connection.Saving{
				TenantID: shown[0].TenantID, ID: shown[0].ID, Name: shown[0].Name, Protocol: shown[0].Protocol, Settings: shown[0].Settings,
				State: connection.StateOn, ExpectedVersion: shown[0].Version,
			})
			var refused *identity.Refusal
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, refusal.ConnectionIssuerShared, refused.Reason)
			assert.Contains(t, refused.Say, "the claim "+claim)
		}
	})
}
