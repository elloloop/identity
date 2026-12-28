package door

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// stepsAsk asks one step of a visitor, under the rule that holds for them and with the proofs that count there.
func stepsAsk(
	t *testing.T, v identity.Visitor, step func(identity.Visitor, identity.DoorRule, []standing) []identity.Need,
) string {
	t.Helper()
	rule, err := RuleFor(v)
	require.NoError(t, err)
	return stepsSay(step(v, rule, countedAt(v, rule)))
}

func TestFirstStep(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name string
		v    identity.Visitor
		want string
	}{
		{"met by a code", stepsAlice(stepsProved(identity.WayEmailCode, "work", stepsMinute)), stepsMet},
		{
			"met by a password",
			stepsAlice(stepsHas(HeldPassword, ""), stepsProved(identity.WayPassword, "", stepsMinute)), stepsMet,
		},
		{
			"met by a passkey",
			stepsAlice(stepsHas(HeldPasskey, "key"), stepsProved(identity.WayPasskey, "key", stepsMinute)), stepsMet,
		},
		{
			"met by its own sign-in",
			stepsAlice(stepsConnected("acme-sign-in", "work"), stepsSignedInAt("acme-sign-in", "work", false)), stepsMet,
		},
		{
			"met by a session from before proofs were kept, where any way will do",
			stepsAlice(stepsProved(identity.WayEarlier, "", stepsDay)), stepsMet,
		},
		{
			"not by such a session where the rule names its ways",
			stepsAlice(stepsRule(`{"ways":["email_code"]}`), stepsProved(identity.WayEarlier, "", stepsDay)),
			"email_code work",
		},
		{
			"not by an authenticator",
			stepsAlice(stepsHas(HeldAuthenticator, ""), stepsProved(identity.WayAuthenticator, "", stepsMinute)),
			"email_code work or passkey + or password +",
		},
		{
			"not met, with a password and an address to offer", stepsAlice(stepsHas(HeldPassword, "")),
			"email_code work or password or passkey +",
		},
		{"not met, with nothing to offer", stepsAlice(stepsRule(`{"ways":["company"]}`)), stepsNothing},
		{
			"an address of another company is not offered",
			stepsAlice(stepsAddress("other", "alice@beta.example"), stepsOnDomainOf("beta", "other")),
			"email_code work or passkey +",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, stepsAsk(t, c.v, firstStep))
		})
	}
}

func TestFirstStepOffersWhatCanBeAdded(t *testing.T) {
	t.Parallel()

	passkey, password := stepsRule(`{"ways":["passkey"]}`), stepsRule(`{"ways":["password"]}`)
	phoneOnly := func(v *identity.Visitor) {
		v.Identifiers = nil
		v.Membership.IdentifierID = "mobile"
		stepsPhone("mobile", "+15550100")(v)
	}
	for _, c := range []struct {
		name string
		v    identity.Visitor
		want string
	}{
		{"a passkey, where the rule takes nothing else and they have none", stepsAlice(passkey), "passkey +"},
		{
			"a passkey after the code they can have now",
			stepsAlice(stepsRule(`{"ways":["passkey","email_code"]}`)), "email_code work or passkey +",
		},
		{"no passkey to add where they have one", stepsAlice(passkey, stepsHas(HeldPasskey, "key")), "passkey"},
		{
			"nothing where the project has no passkeys",
			stepsAlice(passkey, stepsAllowed(identity.WayEmailCode, identity.WayPassword)), stepsNothing,
		},
		{
			"a passkey of their own where the one they have is a company's that the rule does not take",
			stepsPersonal(passkey, stepsHas(HeldPasskey, "key"), stepsMarked("beta", HeldPasskey, "key")), "passkey +",
		},
		{"a password, where they have none", stepsAlice(password), "password +"},
		{"no password to add where they have one", stepsAlice(password, stepsHas(HeldPassword, "")), "password"},
		{
			"nothing where the project has no passwords",
			stepsAlice(password, stepsAllowed(identity.WayEmailCode, identity.WayPasskey)), stepsNothing,
		},
		{
			"nothing where the one password is a company's that the rule does not take",
			stepsPersonal(password, stepsHas(HeldPassword, ""), stepsMarked("beta", HeldPassword, "")), stepsNothing,
		},
		{"no password without an address for the link", stepsAlice(password, phoneOnly), stepsNothing},
		{
			"no password by an address nobody proved",
			stepsAlice(password, phoneOnly, stepsAddress("home", "alice@example.com"), stepsIn("home", identity.IdentifierUnproved)),
			stepsNothing,
		},
		{
			"a password by that address once it is proved",
			stepsAlice(password, phoneOnly, stepsAddress("home", "alice@example.com")), "password +",
		},
		{
			"no password by an address that only gets the account back",
			stepsAlice(password, phoneOnly, stepsAddress("home", "alice@example.com"), stepsForRecovery("home")), stepsNothing,
		},
		{
			"no password by an address of a company that does not hold the account",
			stepsAlice(password, stepsPhone("mobile", "+15550100")), stepsNothing,
		},
		{"no password by an address whose mailbox opens with this login", stepsAlice(password, stepsOpensHere("work")), stepsNothing},
		{"a passkey, and then a password", stepsAlice(stepsRule(`{"ways":["password","passkey"]}`)), "passkey + or password +"},
		{"no address, number or account at a provider", stepsAlice(stepsRule(`{"ways":["phone_code","provider"]}`)), stepsNothing},
		{"nothing for the company's own sign-in", stepsAlice(stepsRule(`{"ways":["company"]}`)), stepsNothing},
		{
			"nothing where another company holds the account, as what they add would be its way",
			stepsAlice(stepsAtBeta, passkey), stepsNothing,
		},
		{
			"a passkey where the rule takes the ways of that company",
			stepsAlice(stepsAtBeta, stepsRule(`{"ways":["passkey"],"takes_steps_of_tenant_ids":["acme"]}`)), "passkey +",
		},
		{
			"nothing for an account without a name",
			stepsAlice(passkey, func(v *identity.Visitor) { v.Kind = identity.ClaimAnonymous }), stepsNothing,
		},
		{
			"nothing where no way opens the own space, from which it is added",
			stepsAlice(passkey, func(v *identity.Visitor) { v.Identifiers = nil },
				stepsAttached("shared", "acme", identity.KindPhone, "+15550101")),
			stepsNothing,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, stepsAsk(t, c.v, firstStep))
			assert.Equal(t, c.want == stepsNothing, IsNever(New().Company(c.v)), "the door is shut for good")
		})
	}
}

func TestBelongStep(t *testing.T) {
	t.Parallel()

	claimed := stepsClaimed("work", stepsHour)
	for _, c := range []struct {
		name string
		v    identity.Visitor
		want string
	}{
		{"proved before the domain was", stepsAlice(claimed), "email_code work"},
		{"proved after", stepsAlice(), stepsMet},
		{
			"proved again in this session",
			stepsAlice(claimed, stepsProved(identity.WayEmailCode, "work", stepsMinute)), stepsMet,
		},
		{
			"proved in this session, before the domain was",
			stepsAlice(claimed, stepsProved(identity.WayEmailCode, "work", 2*stepsHour)), "email_code work",
		},
		{
			"a passkey only",
			stepsAlice(claimed, stepsHas(HeldPasskey, "key"), stepsProved(identity.WayPasskey, "key", stepsMinute)),
			"email_code work",
		},
		{
			"proved by the company's sign-in, which names it",
			stepsAlice(claimed, stepsAccountAt("sign-in", identity.KindCompany, "acme-sign-in", "alice@acme.example"),
				stepsOnDomainOf("acme", "sign-in"), stepsConnected("acme-sign-in", "sign-in"),
				stepsSignedInAt("acme-sign-in", "sign-in", false)),
			stepsMet,
		},
		{
			"proved as its company says, whatever the ways of the door",
			stepsAlice(claimed, stepsRule(`{"ways":["passkey"]}`)), "email_code work",
		},
		{
			"no code goes to a mailbox that opens with this login: signing in proves the address",
			stepsAlice(claimed, stepsOpensHere("work"), stepsHas(HeldPassword, "")), "password or passkey +",
		},
		{
			"such an address, with a passkey",
			stepsAlice(claimed, stepsOpensHere("work"), stepsHas(HeldPasskey, "key"),
				stepsProved(identity.WayPasskey, "key", stepsMinute)),
			stepsMet,
		},
		{
			"such an address, with a password",
			stepsAlice(claimed, stepsOpensHere("work"), stepsHas(HeldPassword, ""),
				stepsProved(identity.WayPassword, "", stepsMinute)),
			stepsMet,
		},
		{
			"such an address, with a code to an address elsewhere",
			stepsAlice(claimed, stepsOpensHere("work"), stepsHas(HeldPasskey, "key"), stepsAddress("home", "alice@example.com"),
				stepsProved(identity.WayEmailCode, "home", stepsMinute)),
			"passkey or password +",
		},
		{
			"such an address that nobody proved is proved by nothing here",
			stepsAlice(claimed, stepsOpensHere("work"), stepsNobodyProved("work"), stepsHas(HeldPasskey, "key"),
				stepsProved(identity.WayPasskey, "key", stepsMinute)),
			stepsNothing,
		},
		{
			"nobody knows since when the domain is the company's",
			stepsAlice(func(v *identity.Visitor) { delete(v.ControlledSince, "work") }), "email_code work",
		},
		{"given by the company, with no mailbox behind it", stepsAlice(stepsGiven("work", "acme")), stepsMet},
		{
			"given by the company, whose domain went and came back since it was proved",
			stepsAlice(claimed, stepsChanged("work", func(i *identity.Identifier) { i.OfferedByTenantID = "acme" })), stepsMet,
		},
		{"given by another company, before the domain was this one's", stepsAlice(stepsGiven("work", "beta")), "email_code work"},
		{"in use, given by nobody and never proved", stepsAlice(stepsGiven("work", "")), "email_code work"},
		{
			"only offered by the company",
			stepsAlice(stepsGiven("work", "acme"), stepsIn("work", identity.IdentifierOffered)), "email_code work",
		},
		{"an address on nobody's domain", stepsPersonal(), stepsMet},
		{"an address of another company", stepsAlice(claimed, stepsAtBeta), stepsMet},
		{
			"a place with no identifier",
			stepsAlice(claimed, func(v *identity.Visitor) { v.Membership.IdentifierID = "" }), stepsMet,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, stepsAsk(t, c.v, belongStep))
		})
	}
}

func TestSecondStep(t *testing.T) {
	t.Parallel()

	const (
		two   = `{"two_steps":true}`
		toAdd = "passkey + or authenticator +"
	)
	withPassword := func(changes ...stepsWith) identity.Visitor {
		return stepsAlice(append([]stepsWith{
			stepsRule(two), stepsHas(HeldPassword, ""), stepsProved(identity.WayPassword, "", stepsMinute),
		}, changes...)...)
	}
	for _, c := range []struct {
		name string
		v    identity.Visitor
		want string
	}{
		{"not asked for", withPassword(stepsRule(`{}`)), stepsMet},
		{
			"met by a passkey",
			stepsAlice(stepsRule(two), stepsHas(HeldPasskey, "key"), stepsProved(identity.WayPasskey, "key", 0)), stepsMet,
		},
		{
			"a passkey that was not unlocked is one step, and any other makes the second",
			stepsAlice(stepsRule(two), stepsHas(HeldPasskey, "key"), stepsTouched("key", 0)),
			"email_code work or passkey or " + toAdd,
		},
		{
			"the same with an authenticator to use",
			stepsAlice(stepsRule(two), stepsHas(HeldPasskey, "key"), stepsHas(HeldAuthenticator, ""), stepsTouched("key", 0)),
			"email_code work or passkey or authenticator",
		},
		{
			"the same at a door that takes no other way",
			stepsAlice(stepsRule(`{"two_steps":true,"ways":["passkey"]}`), stepsHas(HeldPasskey, "key"), stepsTouched("key", 0)),
			"passkey or passkey +",
		},
		{
			"met by such a passkey and a password", withPassword(stepsHas(HeldPasskey, "key"), stepsTouched("key", 0)), stepsMet,
		},
		{
			"met by a password and an authenticator",
			withPassword(stepsHas(HeldAuthenticator, ""), stepsProved(identity.WayAuthenticator, "", 0)), stepsMet,
		},
		{
			"a password and a code are one step twice",
			withPassword(stepsProved(identity.WayEmailCode, "work", 0)), toAdd,
		},
		{"an authenticator to use", withPassword(stepsHas(HeldAuthenticator, "")), "authenticator"},
		{
			"an authenticator and its recovery codes",
			withPassword(stepsHas(HeldAuthenticator, ""), stepsHas(HeldRecoveryCodes, "")),
			"authenticator or recovery_code",
		},
		{"only adding is left", withPassword(), toAdd},
		{
			"an authenticator of another company, not taken",
			withPassword(stepsHas(HeldAuthenticator, ""), stepsMarked("beta", HeldAuthenticator, "")), toAdd,
		},
		{
			"an authenticator of another company, taken",
			withPassword(stepsRule(`{"two_steps":true,"takes_steps_of_tenant_ids":["beta"]}`),
				stepsHas(HeldAuthenticator, ""), stepsMarked("beta", HeldAuthenticator, "")),
			"authenticator",
		},
		{
			"the project has no authenticator", withPassword(stepsAllowed(
				identity.WayEmailCode, identity.WayPassword, identity.WayPasskey)),
			"passkey +",
		},
		{
			"the project has nothing for a second step",
			withPassword(stepsAllowed(identity.WayEmailCode, identity.WayPassword)), stepsNothing,
		},
		{
			"the company's own sign-in beside what may be added", withPassword(stepsConnected("acme-sign-in", "work")),
			"company acme-sign-in work or " + toAdd,
		},
		{
			"another company's sign-in, not taken",
			withPassword(stepsAtBeta, stepsConnected("acme-sign-in", "work")), toAdd,
		},
		{
			"whose every way is another company's, not taken, so nothing they add counts",
			stepsAlice(stepsAtBeta, stepsRule(two), stepsProved(identity.WayEmailCode, "work", 0)), stepsNothing,
		},
		{
			"whose every way is another company's, taken",
			stepsAlice(stepsAtBeta, stepsRule(`{"two_steps":true,"takes_steps_of_tenant_ids":["acme"]}`),
				stepsProved(identity.WayEmailCode, "work", 0)),
			toAdd,
		},
		{
			"whose every way is this company's", stepsAlice(stepsRule(two), stepsProved(identity.WayEmailCode, "work", 0)), toAdd,
		},
		{
			"another company's sign-in, taken",
			withPassword(stepsAtBeta, stepsConnected("acme-sign-in", "work"),
				stepsRule(`{"two_steps":true,"takes_other_tenants_steps":true}`)),
			"company acme-sign-in work or " + toAdd,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, stepsAsk(t, c.v, secondStep))
		})
	}
}

func TestTwoSteps(t *testing.T) {
	t.Parallel()

	of := func(way, tenantID string, saysTwo bool) standing {
		return standing{
			SessionProof: identity.SessionProof{Way: way, TwoSteps: saysTwo}, TenantID: tenantID, Own: tenantID == "",
		}
	}
	own := func(way string) standing { return of(way, "", false) }
	takesBeta := identity.DoorRule{TakesStepsOfTenantIDs: []string{"beta"}}
	for _, c := range []struct {
		name    string
		rule    identity.DoorRule
		counted []standing
		want    bool
	}{
		{name: "nothing", want: false},
		{name: "a passkey that was unlocked", counted: []standing{of(identity.WayPasskey, "", true)}, want: true},
		{name: "a passkey that was only touched", counted: []standing{own(identity.WayPasskey)}, want: false},
		{
			name: "two passkeys that were only touched", want: false,
			counted: []standing{own(identity.WayPasskey), own(identity.WayPasskey)},
		},
		{
			name: "a touched passkey and a code", want: true,
			counted: []standing{own(identity.WayPasskey), of(identity.WayEmailCode, "acme", false)},
		},
		{
			name: "a touched passkey and an authenticator", want: true,
			counted: []standing{own(identity.WayPasskey), own(identity.WayAuthenticator)},
		},
		{
			name: "another company's passkey, unlocked, not taken", want: false,
			counted: []standing{of(identity.WayPasskey, "beta", true), own(identity.WayPassword)},
		},
		{
			name: "another company's passkey, unlocked, taken", rule: takesBeta, want: true,
			counted: []standing{of(identity.WayPasskey, "beta", true)},
		},
		{name: "a password", counted: []standing{own(identity.WayPassword)}, want: false},
		{
			name: "a password and a code", want: false,
			counted: []standing{own(identity.WayPassword), of(identity.WayEmailCode, "acme", false)},
		},
		{
			name: "a code to a mailbox and one to a phone", want: false,
			counted: []standing{own(identity.WayEmailCode), own(identity.WayPhoneCode)},
		},
		{
			name: "a password and an authenticator", want: true,
			counted: []standing{own(identity.WayPassword), own(identity.WayAuthenticator)},
		},
		{
			name: "an authenticator before the password", want: true,
			counted: []standing{own(identity.WayAuthenticator), own(identity.WayPassword)},
		},
		{
			name: "a code and a recovery code", want: true,
			counted: []standing{own(identity.WayEmailCode), own(identity.WayRecoveryCode)},
		},
		{name: "an authenticator alone", counted: []standing{own(identity.WayAuthenticator)}, want: false},
		{
			name: "the company's sign-in that says two", want: true,
			counted: []standing{of(identity.WayCompany, "acme", true)},
		},
		{
			name: "one that says one", want: false,
			counted: []standing{of(identity.WayCompany, "acme", false)},
		},
		{
			name: "one that says one, and an authenticator", want: true,
			counted: []standing{of(identity.WayCompany, "acme", false), own(identity.WayAuthenticator)},
		},
		{
			name: "another company's that says two, not taken", want: false,
			counted: []standing{of(identity.WayCompany, "beta", true)},
		},
		{
			name: "another company's that says two, taken", rule: takesBeta, want: true,
			counted: []standing{of(identity.WayCompany, "beta", true)},
		},
		{
			name: "a sign-in that says two, of nobody knows which company", rule: takesBeta, want: false,
			counted: []standing{of(identity.WayCompany, "", true)},
		},
		{
			name: "a provider that says two, which does not count at a door", want: false,
			counted: []standing{of(identity.WayProvider, "", true)},
		},
		{
			name: "a password and another company's authenticator, not taken", want: false,
			counted: []standing{own(identity.WayPassword), of(identity.WayAuthenticator, "beta", false)},
		},
		{
			name: "a password and another company's authenticator, taken", rule: takesBeta, want: true,
			counted: []standing{own(identity.WayPassword), of(identity.WayAuthenticator, "beta", false)},
		},
		{
			name: "a session from before proofs were kept, whatever it says", want: false,
			counted: []standing{of(identity.WayEarlier, "", true)},
		},
		{
			name: "such a session and an authenticator", want: true,
			counted: []standing{own(identity.WayEarlier), own(identity.WayAuthenticator)},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, twoSteps(c.rule, "acme", c.counted))
		})
	}
}

func TestOwnStep(t *testing.T) {
	t.Parallel()

	const ownToo = `{"own_way_too":true,"again_after_seconds":3600}`
	code := stepsProved(identity.WayEmailCode, "work", stepsMinute)
	// Whose ways are of two companies has none of their own, and none of the two holds the account.
	ofTwo := stepsAll(stepsRule(ownToo), stepsAddress("other", "alice@beta.example"), stepsOnDomainOf("beta", "other"))
	for _, c := range []struct {
		name string
		v    identity.Visitor
		want string
	}{
		{"not asked for", stepsAlice(code), stepsMet},
		{
			"an own passkey used last month in this session",
			stepsAlice(stepsRule(ownToo), stepsHas(HeldPasskey, "key"),
				stepsProved(identity.WayPasskey, "key", 30*stepsDay), code),
			stepsMet,
		},
		{
			"an own password the door itself does not take",
			stepsAlice(stepsRule(`{"own_way_too":true,"ways":["email_code"]}`), stepsHas(HeldPassword, ""),
				stepsProved(identity.WayPassword, "", stepsMinute), code),
			stepsMet,
		},
		{"only the company's code", stepsAlice(stepsRule(ownToo), stepsHas(HeldPassword, ""), code), "password"},
		{
			"a passkey to use, and an address of their own",
			stepsAlice(stepsRule(ownToo), stepsHas(HeldPasskey, "key"), stepsAddress("home", "alice@example.com"), code),
			"passkey or email_code home",
		},
		{"nothing of their own, a passkey to add", stepsAlice(ofTwo, code), "passkey +"},
		{
			"nothing of their own where passkeys are off",
			stepsAlice(ofTwo, stepsAllowed(identity.WayEmailCode, identity.WayPhoneCode), code),
			"phone_code + or email_code +",
		},
		{
			"nothing of their own where only an address can be added",
			stepsAlice(ofTwo, stepsAllowed(identity.WayEmailCode, identity.WayPassword), code), "email_code +",
		},
		{
			"nothing of their own and nothing to add", stepsAlice(ofTwo, stepsAllowed(identity.WayCompany)),
			stepsNothing,
		},
		{
			"a session from before proofs were kept, which a company's way may have opened",
			stepsAlice(ofTwo, stepsProved(identity.WayEarlier, "", stepsMinute)), "passkey +",
		},
		{"an account one company holds, whose every new way is that company's", stepsAlice(stepsRule(ownToo), code), stepsNothing},
		{
			"such an account with a passkey, which counts as the company's",
			stepsAlice(stepsRule(ownToo), stepsHas(HeldPasskey, "key"), stepsMarked("acme", HeldPasskey, "key"),
				stepsProved(identity.WayPasskey, "key", stepsMinute)),
			stepsNothing,
		},
		{
			"a work address nobody verified alone, which opens no space to add a way in",
			stepsPersonal(stepsRule(ownToo), stepsProved(identity.WayEmailCode, "home", stepsMinute), func(v *identity.Visitor) {
				v.Project.OwnAddresses = ownPublicMail
			}),
			stepsNothing,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			rule, err := RuleFor(c.v)
			require.NoError(t, err)
			assert.Equal(t, c.want, stepsSay(ownStep(c.v, rule)))
		})
	}
}

func TestOffers(t *testing.T) {
	t.Parallel()

	every := append(slices.Clone(firstWays), identity.WayAuthenticator, identity.WayRecoveryCode)
	for _, c := range []struct {
		name string
		v    identity.Visitor
		ways []string
		want string
	}{
		{
			"a password and two passkeys",
			stepsAlice(stepsRule(`{"ways":["password","passkey"]}`), stepsHas(HeldPassword, ""),
				stepsHas(HeldPasskey, "one"), stepsHas(HeldPasskey, "two")),
			every, "password or passkey",
		},
		{
			"two addresses of which one counts",
			stepsPersonal(stepsRule(`{"ways":["email_code"]}`), stepsAddress("other", "alice@beta.example"),
				stepsOnDomainOf("beta", "other")),
			every, "email_code home",
		},
		{
			"two addresses where only the one they belong by counts",
			stepsAlice(stepsRule(`{"ways":["email_code"],"address":"the_one_they_belong_by"}`),
				stepsAddress("home", "alice@example.com")),
			every, "email_code work",
		},
		{
			"two addresses where any counts",
			stepsAlice(stepsRule(`{"ways":["email_code"]}`), stepsAddress("home", "alice@example.com")),
			every, "email_code work or email_code home",
		},
		{
			"a provider the rule leaves out",
			stepsPersonal(stepsRule(`{"ways":["provider"],"providers":["google"]}`),
				stepsAccountAt("one", identity.KindProvider, "google", "alice@example.com"),
				stepsAccountAt("two", identity.KindProvider, "github", "alice@example.com")),
			every, "provider google one",
		},
		{
			"an account at a provider that names an address on a company's domain",
			stepsAlice(stepsRule(`{"ways":["provider"]}`),
				stepsAccountAt("one", identity.KindProvider, "google", "alice@acme.example"), stepsOnDomainOf("acme", "one")),
			every, stepsNothing,
		},
		{
			"an address its company lets a provider prove",
			stepsAlice(stepsRule(`{"ways":["provider"]}`), stepsRuleOf("acme", func(r *identity.TenantRule) {
				r.AddressWays, r.AddressProviders = []string{identity.WayProvider}, []string{"google"}
			})),
			every, "provider google work",
		},
		{
			"its sign-in with a connection",
			stepsAlice(stepsRule(`{"ways":["company"]}`), stepsConnected("acme-sign-in", "work")),
			every, "company acme-sign-in work",
		},
		{"its sign-in with none", stepsAlice(stepsRule(`{"ways":["company"]}`)), every, stepsNothing},
		{
			"an attached phone",
			stepsAlice(stepsRule(`{"ways":["phone_code"]}`),
				stepsAttached("shared", "acme", identity.KindPhone, "+15550100")),
			every, "phone_code shared",
		},
		{
			"an attached address",
			stepsAlice(stepsRule(`{"ways":["email_code"],"address":"on_our_domains"}`),
				stepsAttached("shared", "acme", identity.KindEmail, "alice@example.com")),
			every, "email_code work or email_code shared",
		},
		{
			"a phone attached at another company",
			stepsAlice(stepsRule(`{"ways":["phone_code"]}`),
				stepsAttached("shared", "beta", identity.KindPhone, "+15550100")),
			every, stepsNothing,
		},
		{
			"a suspended address, one that is only offered and one for recovery",
			stepsPersonal(stepsRule(`{"ways":["email_code"]}`),
				stepsAddress("one", "alice.one@example.com"), stepsIn("one", identity.IdentifierSuspended),
				stepsAddress("two", "alice.two@example.com"), stepsIn("two", identity.IdentifierOffered),
				stepsAddress("three", "alice.three@example.com"), stepsForRecovery("three")),
			every, "email_code home",
		},
		{
			"a passkey marked as another company's",
			stepsAlice(stepsRule(`{"ways":["passkey"]}`), stepsHas(HeldPasskey, "key"),
				stepsMarked("beta", HeldPasskey, "key")),
			every, stepsNothing,
		},
		{
			"one of that and one of their own",
			stepsAlice(stepsRule(`{"ways":["passkey"]}`), stepsHas(HeldPasskey, "key"),
				stepsMarked("beta", HeldPasskey, "key"), stepsHas(HeldPasskey, "mine")),
			every, "passkey",
		},
		{
			"only the ways that are asked about",
			stepsAlice(stepsHas(HeldPassword, ""), stepsHas(HeldPasskey, "key"), stepsHas(HeldAuthenticator, "")),
			secondWays, "passkey or authenticator",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			rule, err := RuleFor(c.v)
			require.NoError(t, err)
			assert.Equal(t, c.want, stepsSay(offers(c.v, rule, c.ways)))
		})
	}
}

func TestProvable(t *testing.T) {
	t.Parallel()

	v := stepsAlice(
		stepsHas(HeldPassword, ""), stepsHas(HeldPasskey, "one"), stepsHas(HeldPasskey, "two"),
		stepsHas(HeldAuthenticator, ""), stepsHas(HeldRecoveryCodes, ""), stepsConnected("acme-sign-in", "work"),
		stepsPhone("mobile", "+15550100"),
		stepsAddress("suspended", "alice@example.com"), stepsIn("suspended", identity.IdentifierSuspended),
		stepsAddress("recovery", "alice@example.org"), stepsForRecovery("recovery"),
		stepsAttached("shared", "acme", identity.KindPhone, "+15550101"),
		stepsAttached("private", "acme", identity.KindEmail, "alice@example.net"),
	)
	at := func(proof identity.SessionProof) identity.SessionProof {
		proof.ProvedAtMs = stepsNow
		return proof
	}
	all := []identity.SessionProof{
		at(identity.SessionProof{Way: identity.WayPassword}),
		at(identity.SessionProof{Way: identity.WayPasskey, CredentialID: "one", TwoSteps: true}),
		at(identity.SessionProof{Way: identity.WayPasskey, CredentialID: "two", TwoSteps: true}),
		at(identity.SessionProof{Way: identity.WayAuthenticator}),
		at(identity.SessionProof{Way: identity.WayRecoveryCode}),
		at(identity.SessionProof{Way: identity.WayEmailCode, IdentifierID: "work"}),
		at(identity.SessionProof{Way: identity.WayCompany, Source: "acme-sign-in", IdentifierID: "work"}),
		at(identity.SessionProof{Way: identity.WayPhoneCode, IdentifierID: "mobile"}),
		at(identity.SessionProof{Way: identity.WayPhoneCode, IdentifierID: "shared"}),
		at(identity.SessionProof{Way: identity.WayEmailCode, IdentifierID: "private"}),
	}
	assert.Equal(t, all, provable(v))

	stepsAllowed(identity.WayPassword)(&v)
	assert.Equal(t, all[:1], provable(v), "a way the project does not have")

	named := stepsAlice(stepsAddress("name", "reports@acme.example"))
	assert.Len(t, provable(named), 2)
	named.Identifiers[1].Use = identity.ForName
	assert.Equal(t, []identity.SessionProof{at(identity.SessionProof{Way: identity.WayEmailCode, IdentifierID: "work"})},
		provable(named), "an address that is only a name")
}

func TestAddressOptions(t *testing.T) {
	t.Parallel()

	provedBy := func(ways ...string) stepsWith {
		return stepsRuleOf("acme", func(r *identity.TenantRule) { r.AddressWays = ways })
	}
	connected := stepsConnected("acme-sign-in", "work")
	for _, c := range []struct {
		name, id string
		v        identity.Visitor
		want     string
	}{
		{"a personal address", "home", stepsPersonal(), "email_code home"},
		{"its domain with nothing said", "work", stepsAlice(), "email_code work"},
		{
			"its domain with nothing said and its sign-in on", "work", stepsAlice(connected),
			"email_code work or company acme-sign-in work",
		},
		{
			"its domain with its sign-in only", "work", stepsAlice(connected, provedBy(identity.WayCompany)),
			"company acme-sign-in work",
		},
		{
			"its domain with two providers", "work",
			stepsAlice(provedBy(identity.WayProvider), stepsRuleOf("acme", func(r *identity.TenantRule) {
				r.AddressProviders = []string{"google", "github"}
			})),
			"provider google work or provider github work",
		},
		{"its sign-in turned off", "work", stepsAlice(provedBy(identity.WayCompany)), stepsNothing},
		{
			"the rule of its company was not read", "work",
			stepsAlice(func(v *identity.Visitor) { delete(v.ControllerRules, "acme") }), stepsNothing,
		},
		{
			"an account at a provider", "account",
			stepsAlice(stepsAccountAt("account", identity.KindProvider, "google", "alice@example.com")),
			"provider google account",
		},
		{
			"an account at the company's sign-in", "account",
			stepsAlice(stepsAccountAt("account", identity.KindCompany, "acme-sign-in", "alice@acme.example"),
				stepsConnected("acme-sign-in", "account")),
			"company acme-sign-in account",
		},
		{
			"an account at the company's sign-in, which is off", "account",
			stepsAlice(stepsAccountAt("account", identity.KindCompany, "acme-sign-in", "alice@acme.example")), stepsNothing,
		},
		{"a phone", "mobile", stepsAlice(stepsPhone("mobile", "+15550100")), "phone_code mobile"},
		{
			"a username", "name",
			stepsAlice(stepsIdentifier(identity.Identifier{ID: "name", Kind: identity.KindUsername, Value: "alice"})),
			stepsNothing,
		},
		{
			"a phone where the project has no phone codes", "mobile",
			stepsAlice(stepsPhone("mobile", "+15550100"), stepsAllowed(identity.WayEmailCode)), stepsNothing,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			i := identifierAmong(c.v.Identifiers, c.id)
			require.NotNil(t, i)
			assert.Equal(t, c.want, stepsSay(addressOptions(c.v, *i)))
		})
	}
}

func TestAsk(t *testing.T) {
	t.Parallel()

	password, passkey := identity.Need{Way: identity.WayPassword}, identity.Need{Way: identity.WayPasskey}
	assert.Nil(t, ask(), "no steps")
	assert.Nil(t, ask(nil, nil), "every step met")
	assert.Equal(t, identity.Missing{{password}}, ask(nil, []identity.Need{password}, nil))
	assert.Equal(t, identity.Missing{{passkey}}, ask([]identity.Need{password, passkey}, []identity.Need{passkey}))
	assert.Equal(t, Never(), ask([]identity.Need{password}, []identity.Need{}), "one that no way meets")
}

func TestFewest(t *testing.T) {
	t.Parallel()

	need := func(way string) identity.Need { return identity.Need{Way: way} }
	password, passkey, code := need(identity.WayPassword), need(identity.WayPasskey), need(identity.WayAuthenticator)
	add := func(codes ...string) identity.Need {
		return identity.Need{Way: identity.WayPhoneCode, Add: true, CallingCodes: codes}
	}
	for _, c := range []struct {
		name        string
		steps, want identity.Missing
	}{
		{"nothing", nil, nil},
		{"no steps", identity.Missing{}, nil},
		{"one", identity.Missing{{password}}, identity.Missing{{password}}},
		{
			"a first step with a passkey among others and a second of the passkey alone",
			identity.Missing{{password, passkey}, {passkey}},
			identity.Missing{{passkey}},
		},
		{"two equal", identity.Missing{{password, passkey}, {passkey, password}}, identity.Missing{{password, passkey}}},
		{
			"two that only overlap",
			identity.Missing{{password, passkey}, {passkey, code}},
			identity.Missing{{password, passkey}, {passkey, code}},
		},
		{
			"three of which one brings the others about",
			identity.Missing{{password, passkey, code}, {passkey}, {passkey, code}},
			identity.Missing{{passkey}},
		},
		{
			"the order stays",
			identity.Missing{{password, passkey}, {code}, {passkey}},
			identity.Missing{{code}, {passkey}},
		},
		{"an empty step", identity.Missing{{password}, {}}, identity.Missing{{password}, {}}},
		{
			"a passkey to use and one to add",
			identity.Missing{{passkey}, {{Way: identity.WayPasskey, Add: true}}},
			identity.Missing{{passkey}, {{Way: identity.WayPasskey, Add: true}}},
		},
		{
			"codes to two addresses",
			identity.Missing{
				{{Way: identity.WayEmailCode, IdentifierID: "work"}}, {{Way: identity.WayEmailCode, IdentifierID: "home"}},
			},
			identity.Missing{
				{{Way: identity.WayEmailCode, IdentifierID: "work"}}, {{Way: identity.WayEmailCode, IdentifierID: "home"}},
			},
		},
		{"any phone and one of a named country", identity.Missing{{add()}, {add("1")}}, identity.Missing{{add("1")}}},
		{"one of a named country and any phone", identity.Missing{{add("1")}, {add()}}, identity.Missing{{add("1")}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, fewest(c.steps))
		})
	}
}
