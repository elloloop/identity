package door

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/identity"
)

// stepsLine is an account at a door, with what its session proved and the rule, and the steps still asked for.
type stepsLine struct {
	name string
	v    identity.Visitor
	want []string
}

// TestDoors is what each way opens, one line for each: an account, what its session proved, the rule, and the steps
// that are still asked for. An empty list is an open door.
func TestDoors(t *testing.T) {
	t.Parallel()

	const (
		workOnly    = `{"address":"the_one_they_belong_by"}`
		twoSteps    = `{"two_steps":true}`
		signIn      = `{"ways":["company"]}`
		network     = `{"networks":["192.0.2.0/24"]}`
		toAdd       = "passkey + or authenticator +"
		acmesPage   = "company acme-sign-in work"
		workOrAdded = "email_code work or passkey + or password +"
	)
	d := New()
	earlier := stepsProved(identity.WayEarlier, "", stepsMinute)
	from := func(address string) stepsWith { return func(v *identity.Visitor) { v.Network = address } }
	// The company asks for a code to the work address each month, and for a way of the person's own beside it.
	nobodys := func(changes ...stepsWith) identity.Visitor {
		return stepsPersonal(append([]stepsWith{
			func(v *identity.Visitor) { v.Project.OwnAddresses = ownPublicMail },
			stepsRule(`{"ways":["email_code"],"own_way_too":true,"again_after_seconds":2592000}`),
		}, changes...)...)
	}
	password, passkey := stepsHas(HeldPassword, ""), stepsHas(HeldPasskey, "key")
	provedPassword := stepsShows(HeldPassword, "", stepsMinute)
	provedPasskey := stepsShows(HeldPasskey, "key", stepsMinute)
	personal := stepsAddress("home", "alice@example.com")
	codeToWork := stepsProved(identity.WayEmailCode, "work", stepsMinute)
	codeToHome := stepsProved(identity.WayEmailCode, "home", stepsMinute)
	page, throughPage := stepsConnected("acme-sign-in", "work"), stepsSignedInAt("acme-sign-in", "work", true)
	atProvider := func(identifierID string) stepsWith {
		return stepsProof(identity.SessionProof{
			SID: "session", Way: identity.WayProvider, Source: "google", IdentifierID: identifierID, ProvedAtMs: stepsNow,
		})
	}
	accountAtProvider := stepsAll(
		stepsAccountAt("account", identity.KindProvider, "google", "alice@acme.example"),
		stepsOnDomainOf("acme", "account"))
	ofBeta := stepsAll(stepsAddress("other", "alice@beta.example"), stepsOnDomainOf("beta", "other"))
	acmeTakesOnly := func(way string, providers ...string) stepsWith {
		return stepsRuleOf("acme", func(r *identity.TenantRule) {
			r.AddressWays, r.AddressProviders = []string{way}, providers
		})
	}
	// Acme made the account, and lets its person sign in by a phone of their own.
	attached := stepsAttached("shared", "acme", identity.KindPhone, "+15550100")
	codeToAttached := stepsProved(identity.WayPhoneCode, "shared", stepsMinute)

	for _, table := range []struct {
		name  string
		asks  func(v identity.Visitor) identity.Missing
		lines []stepsLine
	}{
		{"a company", d.Company, []stepsLine{
			{"a password", stepsAlice(provedPassword), []string{}},
			{"a passkey", stepsAlice(provedPasskey), []string{}},
			{
				"a password where the rule takes only passkeys",
				stepsAlice(stepsRule(`{"ways":["passkey"]}`), provedPassword, passkey),
				[]string{"passkey"},
			},
			{"a code to the company's address", stepsAlice(codeToWork), []string{}},
			{"a code to a personal address, where any will do", stepsAlice(personal, codeToHome), []string{}},
			{
				"a code to a personal address, where only the one they belong by will",
				stepsAlice(stepsRule(workOnly), personal, codeToHome),
				[]string{workOrAdded},
			},
			{"the company's own sign-in, as two steps", stepsAlice(page, stepsRule(twoSteps), throughPage), []string{}},
			{
				"a password under two steps, with an authenticator",
				stepsAlice(stepsRule(twoSteps), provedPassword, stepsHas(HeldAuthenticator, "")),
				[]string{"authenticator"},
			},
			{"a password under two steps, with nothing else", stepsAlice(stepsRule(twoSteps), provedPassword), []string{toAdd}},
			{
				"an account at a provider that names the company's address",
				stepsAlice(accountAtProvider, atProvider("account")),
				[]string{workOrAdded},
			},
			{
				"the company's address by a provider the company takes",
				stepsAlice(acmeTakesOnly(identity.WayProvider, "google"), atProvider("work")),
				[]string{},
			},
			{
				"an address proved before the company's domain was",
				stepsAlice(stepsClaimed("work", stepsHour), provedPasskey),
				[]string{"email_code work"},
			},
			{
				"a password, by an address the company gave and nobody proved",
				stepsAlice(stepsGiven("work", "acme"), provedPassword),
				[]string{},
			},
			{
				"the same where the rule takes only a code to it",
				stepsAlice(stepsGiven("work", "acme"), stepsRule(`{"ways":["email_code"]}`), provedPassword),
				[]string{"email_code work"},
			},
			{
				"a password, by an address another company gave before the domain was this one's",
				stepsAlice(stepsGiven("work", "beta"), provedPassword),
				[]string{"email_code work"},
			},
			{
				"a passkey, from a network the rule names",
				stepsAlice(stepsRule(network), provedPasskey, from("192.0.2.7")),
				[]string{},
			},
			{
				"a passkey, from any other network",
				stepsAlice(stepsRule(network), provedPasskey, from("198.51.100.7")),
				[]string{stepsNothing},
			},
			{"a session from before proofs were kept", stepsAlice(earlier), []string{}},
			{"it is one step and never two", stepsAlice(stepsRule(twoSteps), earlier), []string{toAdd}},
			{
				"it is nothing where the rule names its ways",
				stepsAlice(stepsRule(`{"ways":["password"]}`), password, earlier),
				[]string{"password"},
			},
		}},
		{"a company, by a work address on a domain nobody verified", d.Company, []stepsLine{
			{"a code to it, which opens no space to add a way in", nobodys(codeToHome), []string{stepsNothing}},
			{
				"a code to it and a passkey, a month later",
				nobodys(stepsProved(identity.WayEmailCode, "home", 31*stepsDay), stepsShows(HeldPasskey, "key", 31*stepsDay)),
				[]string{"email_code home"},
			},
			{
				"nothing yet, with a passkey on the account",
				nobodys(passkey),
				[]string{"email_code home", "passkey"},
			},
		}},
		{"a guest by another company's address", d.Company, []stepsLine{
			{"a code to it", stepsAlice(stepsAtBeta, stepsGuest, codeToWork), []string{}},
			{"the page of the company it is of", stepsAlice(stepsAtBeta, stepsGuest, page, throughPage), []string{}},
			{
				"a code to it, where its company takes only its own page",
				stepsAlice(stepsAtBeta, stepsGuest, page, acmeTakesOnly(identity.WayCompany), codeToWork),
				[]string{acmesPage},
			},
			{
				"that page is one step there, and what they add would be that company's too",
				stepsAlice(stepsAtBeta, stepsGuest, stepsRule(twoSteps), page, throughPage),
				[]string{stepsNothing},
			},
			{
				"and two where the rule takes that company's",
				stepsAlice(stepsAtBeta, stepsGuest, stepsRule(`{"two_steps":true,"takes_steps_of_tenant_ids":["acme"]}`), page,
					throughPage),
				[]string{},
			},
			{
				"but not where it takes somebody else's",
				stepsAlice(stepsAtBeta, stepsGuest, stepsRule(`{"two_steps":true,"takes_steps_of_tenant_ids":["gamma"]}`),
					page, throughPage),
				[]string{stepsNothing},
			},
			{
				"its company lets it be used nowhere else",
				stepsAlice(stepsAtBeta, stepsGuest, codeToWork, stepsRuleOf("acme", func(r *identity.TenantRule) {
					r.GuestsElsewhere = identity.GuestsElsewhereNowhere
				})),
				[]string{stepsNothing},
			},
			{
				"its company names the one it may be used at",
				stepsAlice(stepsAtBeta, stepsGuest, codeToWork, stepsRuleOf("acme", func(r *identity.TenantRule) {
					r.GuestsElsewhere, r.GuestsElsewhereTenantIDs = identity.GuestsElsewhereNamed, []string{"beta"}
				})),
				[]string{},
			},
			{
				"guests asked for more than members",
				stepsAlice(stepsAtBeta, stepsGuest, codeToWork, func(v *identity.Visitor) {
					v.Rule.Guests = []byte(twoSteps)
				}),
				[]string{stepsNothing},
			},
		}},
		{"the company's own people", d.Company, []stepsLine{
			{
				"its page only, for whoever is on its addresses",
				stepsAlice(page, provedPasskey, func(v *identity.Visitor) { v.Rule.Ours = []byte(signIn) }),
				[]string{acmesPage},
			},
			{
				"through its page",
				stepsAlice(page, throughPage, func(v *identity.Visitor) { v.Rule.Ours = []byte(signIn) }),
				[]string{},
			},
			{
				"while the rest use a passkey",
				stepsPersonal(provedPasskey, func(v *identity.Visitor) { v.Rule.Ours = []byte(signIn) }),
				[]string{},
			},
		}},
		{"a child", d.Company, []stepsLine{
			{
				"asked less than their parents",
				stepsPersonal(provedPassword, stepsRule(twoSteps), func(v *identity.Visitor) {
					v.Kind, v.ManagedChild, v.Rule.Children = identity.ClaimChild, true, []byte(`{"ways":["password"]}`)
				}),
				[]string{},
			},
			{
				"asked as everybody, where the company has no rule for children",
				stepsPersonal(provedPassword, stepsRule(twoSteps), func(v *identity.Visitor) {
					v.Kind, v.ManagedChild = identity.ClaimChild, true
				}),
				[]string{toAdd},
			},
			{
				"asked as everybody, where no member of the company manages the child",
				stepsPersonal(provedPassword, stepsRule(twoSteps), func(v *identity.Visitor) {
					v.Kind, v.Rule.Children = identity.ClaimChild, []byte(`{"ways":["password"]}`)
				}),
				[]string{toAdd},
			},
		}},
		{"the own space", d.OwnSpace, []stepsLine{
			{"a password", stepsAlice(provedPassword), []string{}},
			{"a passkey", stepsAlice(provedPasskey), []string{}},
			{"a code to a personal address", stepsAlice(personal, codeToHome), []string{}},
			{"a code to a company's address", stepsAlice(password, personal, codeToWork), []string{"password or email_code home"}},
			{"a company's page", stepsAlice(page, password, throughPage), []string{"password"}},
			{
				"an account at a provider that nobody controls",
				stepsPersonal(stepsAccountAt("account", identity.KindProvider, "google", "alice@example.com"),
					atProvider("account")),
				[]string{},
			},
			{"a session from before proofs were kept, where no company has a way", stepsPersonal(earlier), []string{}},
			{"a session from before, where one has", stepsAlice(password, earlier), []string{"password"}},
			{"an account whose every way is one company's", stepsAlice(codeToWork), []string{}},
			{
				"an anonymous account", stepsAlice(func(v *identity.Visitor) { v.Kind, v.Identifiers = identity.ClaimAnonymous, nil }),
				[]string{},
			},
		}},
		{"the own space of an account held by two", d.OwnSpace, []stepsLine{
			{"a way of the one", stepsAlice(ofBeta, codeToWork), []string{"email_code other"}},
			{
				"a way of the other", stepsAlice(ofBeta, stepsProved(identity.WayEmailCode, "other", stepsMinute)),
				[]string{"email_code work"},
			},
			{
				"a way of each, together",
				stepsAlice(ofBeta, codeToWork, stepsProved(identity.WayEmailCode, "other", 0)),
				[]string{},
			},
			{
				"a way of each, not together",
				stepsAlice(ofBeta, codeToWork, stepsProved(identity.WayEmailCode, "other", stepsDay)),
				[]string{"email_code other"},
			},
		}},
		{"an account the company made, at the company", d.Company, []stepsLine{
			{"a phone attached to it", stepsAlice(stepsRule(workOnly), attached, codeToAttached), []string{}},
			{
				"a phone attached to it, under two steps",
				stepsAlice(stepsRule(twoSteps), attached, codeToAttached),
				[]string{toAdd},
			},
			{
				"the setting is off",
				stepsAlice(attached, codeToAttached, func(v *identity.Visitor) { v.Rule.AttachedPhonesAllowed = false }),
				[]string{workOrAdded},
			},
			{
				"it was not used for 90 days",
				stepsAlice(attached, codeToAttached, func(v *identity.Visitor) {
					v.Attached[0].LastUsedAtMs = stepsNow - 90*stepsDay
				}),
				[]string{workOrAdded},
			},
			{
				"at another company it counts for nothing",
				stepsAlice(attached, stepsAtBeta, codeToAttached),
				[]string{"email_code work"},
			},
		}},
		{"an account the company made, in its own space", d.OwnSpace, []stepsLine{
			{"a phone attached to it", stepsAlice(attached, codeToAttached), []string{"email_code work"}},
			{"the company's own way", stepsAlice(attached, codeToWork), []string{}},
		}},
		{"past the rule", d.BreakGlass, []stepsLine{
			{
				"a named owner with a passkey of their own, while only the company's page is taken",
				stepsAlice(stepsOwner("alice"), stepsRule(signIn), provedPasskey),
				[]string{},
			},
			{
				"a named owner with one step of two",
				stepsAlice(stepsOwner("alice"), stepsRule(signIn), provedPassword, stepsHas(HeldAuthenticator, "")),
				[]string{"authenticator"},
			},
			{
				"a named owner by the company's page, with a passkey of their own",
				stepsAlice(stepsOwner("alice"), page, throughPage, passkey),
				[]string{"passkey"},
			},
			{"an owner nobody named", stepsAlice(stepsOwner("bob"), provedPasskey), []string{stepsNothing}},
			{
				"a member the rule names",
				stepsAlice(provedPasskey, func(v *identity.Visitor) { v.Rule.BreakGlassUserIDs = []string{"alice"} }),
				[]string{stepsNothing},
			},
		}},
	} {
		for _, line := range table.lines {
			t.Run(table.name+"/"+line.name, func(t *testing.T) {
				t.Parallel()
				assert.Equal(t, line.want, stepsMissing(table.asks(line.v)))
			})
		}
	}
}
