package door

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/identity"
)

func TestOwnSteps(t *testing.T) {
	t.Parallel()

	const justNow = stepsNow - stepsRecent
	mobile, code := stepsPhone("mobile", "+15550100"), stepsProved(identity.WayPhoneCode, "mobile", stepsMinute)
	quiet := stepsUsed("mobile", 100*stepsDay)
	for _, c := range []struct {
		name  string
		v     identity.Visitor
		since int64
		want  []string
	}{
		{
			"a passkey", stepsAlice(stepsHas(HeldPasskey, "key"), stepsProved(identity.WayPasskey, "key", stepsDay)), 0,
			[]string{},
		},
		{"nothing", stepsAlice(stepsHas(HeldPassword, "")), 0, []string{"password"}},
		{
			"only the company's code",
			stepsAlice(stepsHas(HeldPassword, ""), stepsProved(identity.WayEmailCode, "work", 0)), 0,
			[]string{"password"},
		},
		{"a phone used last week", stepsAlice(mobile, stepsUsed("mobile", 7*stepsDay), code), 0, []string{}},
		{
			"a quiet phone, and a passkey to show",
			stepsAlice(mobile, quiet, code, stepsHas(HeldPasskey, "key")), 0,
			[]string{"passkey"},
		},
		{"a quiet phone and nothing else", stepsAlice(mobile, quiet, code), 0, []string{}},
		{
			"a quiet phone beside the passkey, both shown",
			stepsAlice(mobile, quiet, code, stepsHas(HeldPasskey, "key"), stepsProved(identity.WayPasskey, "key", 0)), 0,
			[]string{},
		},
		{"a quiet phone not shown, and nothing else", stepsAlice(mobile, quiet), 0, []string{"phone_code mobile"}},
		{"a quiet phone not shown is not offered", stepsAlice(mobile, quiet, stepsHas(HeldPassword, "")), 0, []string{"password"}},
		{
			"a session from before proofs were kept, for any age",
			stepsPersonal(stepsProved(identity.WayEarlier, "", 0)), 0,
			[]string{},
		},
		{
			"a session from before proofs were kept, for a recent one",
			stepsPersonal(stepsProved(identity.WayEarlier, "", 0)), justNow,
			[]string{"email_code home"},
		},
		{
			"two own addresses",
			stepsPersonal(stepsAddress("second", "alice@example.org")), 0,
			[]string{"email_code home or email_code second"},
		},
		{
			"a suspended one is not offered",
			stepsPersonal(stepsAddress("second", "alice@example.org"), stepsIn("second", identity.IdentifierSuspended)), 0,
			[]string{"email_code home"},
		},
		{
			"the only one is suspended", stepsPersonal(stepsIn("home", identity.IdentifierSuspended)), 0,
			[]string{stepsNothing},
		},
		{
			"a proof from just before", stepsPersonal(stepsProved(identity.WayEmailCode, "home", stepsRecent+1)), justNow,
			[]string{"email_code home"},
		},
		{
			"a proof from that very moment", stepsPersonal(stepsProved(identity.WayEmailCode, "home", stepsRecent)), justNow,
			[]string{},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, stepsMissing(ownSteps(c.v, c.since)))
		})
	}
}

func TestHeldSteps(t *testing.T) {
	t.Parallel()

	const justNow = stepsNow - stepsRecent
	ofBeta := func(v *identity.Visitor) {
		stepsAddress("other", "alice@beta.example")(v)
		stepsOnDomainOf("beta", "other")(v)
	}
	acmes := func(agoMs int64) stepsWith { return stepsProved(identity.WayEmailCode, "work", agoMs) }
	betas := func(agoMs int64) stepsWith { return stepsProved(identity.WayEmailCode, "other", agoMs) }
	keyOfAcme := func(v *identity.Visitor) {
		stepsHas(HeldPasskey, "key")(v)
		stepsMarked("acme", HeldPasskey, "key")(v)
	}
	for _, c := range []struct {
		name  string
		v     identity.Visitor
		since int64
		want  []string
	}{
		{"one company and its code", stepsAlice(acmes(stepsDay)), 0, []string{}},
		{"one company and no proof", stepsAlice(), 0, []string{"email_code work"}},
		{"one company, all its ways offered", stepsAlice(keyOfAcme), 0, []string{"passkey or email_code work"}},
		{
			"one company and a code that is too old", stepsAlice(acmes(stepsRecent + 1)), justNow, []string{"email_code work"},
		},
		{
			"one company and an authenticator alone",
			stepsAlice(stepsHas(HeldAuthenticator, ""), stepsMarked("acme", HeldAuthenticator, ""),
				stepsProved(identity.WayAuthenticator, "", 0)),
			0,
			[]string{"email_code work"},
		},
		{
			"one company and a session from before proofs were kept",
			stepsAlice(stepsProved(identity.WayEarlier, "", stepsMinute)), 0,
			[]string{"email_code work"},
		},
		{"two companies and one shown", stepsAlice(ofBeta, acmes(stepsMinute)), 0, []string{"email_code other"}},
		{
			"two companies and one shown twice",
			stepsAlice(ofBeta, keyOfAcme, acmes(stepsMinute), stepsProved(identity.WayPasskey, "key", 0)), 0,
			[]string{"email_code other"},
		},
		{"two companies and both shown", stepsAlice(ofBeta, acmes(stepsMinute), betas(0)), 0, []string{}},
		{
			"two companies and one of them too old, though any age would do for one",
			stepsAlice(ofBeta, acmes(stepsRecent+1), betas(0)), 0,
			[]string{"email_code work"},
		},
		{
			"two companies and none shown", stepsAlice(ofBeta), 0,
			[]string{"email_code work or email_code other", "email_code other"},
		},
		{
			"an address nobody controls, which is nobody's own",
			stepsPersonal(func(v *identity.Visitor) { v.Project.OwnAddresses = "public_mail" },
				stepsProved(identity.WayEmailCode, "home", 0)),
			0,
			[]string{stepsNothing},
		},
		{
			"no way that can prove anything now",
			stepsAlice(stepsIn("work", identity.IdentifierSuspended), acmes(0)), 0,
			[]string{stepsNothing},
		},
		{
			"an attached phone only",
			stepsAlice(stepsIn("work", identity.IdentifierSuspended),
				stepsAttached("shared", "acme", identity.KindPhone, "+15550100"),
				stepsProved(identity.WayPhoneCode, "shared", 0)),
			0,
			[]string{stepsNothing},
		},
		{
			"an attached phone beside the company's address",
			stepsAlice(stepsAttached("shared", "acme", identity.KindPhone, "+15550100"),
				stepsProved(identity.WayPhoneCode, "shared", 0)),
			0,
			[]string{"email_code work"},
		},
		{
			"one company, whose way the project turned off",
			stepsAlice(stepsAllowed(identity.WayPassword)), 0,
			[]string{stepsNothing},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, stepsMissing(heldSteps(c.v, c.since)))
		})
	}
}

func TestOwnFirst(t *testing.T) {
	t.Parallel()

	recovery := func(v *identity.Visitor) {
		stepsAddress("recovery", "alice@example.org")(v)
		stepsForRecovery("recovery")(v)
	}
	for _, c := range []struct {
		name string
		v    identity.Visitor
		want string
	}{
		{
			"a password, two passkeys and an address",
			stepsPersonal(stepsHas(HeldPassword, ""), stepsHas(HeldPasskey, "one"), stepsHas(HeldPasskey, "two")),
			"password or passkey or email_code home",
		},
		{"only an authenticator", stepsAlice(stepsHas(HeldAuthenticator, "")), stepsNothing},
		{
			"what counts as a company's",
			stepsAlice(stepsHas(HeldPassword, ""), stepsMarked("acme", HeldPassword, "")), stepsNothing,
		},
		{"a recovery address outside a hold", stepsPersonal(recovery), "email_code home"},
		{
			"a recovery address inside one",
			stepsPersonal(recovery, stepsProved(identity.WayEmailCode, "recovery", stepsMinute)),
			"email_code home or email_code recovery",
		},
		{
			"a way the project turned off",
			stepsPersonal(stepsHas(HeldPassword, ""), stepsHas(HeldPasskey, "key"), stepsAllowed(identity.WayPasskey)),
			"passkey",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, stepsSay(ownFirst(c.v)))
		})
	}
}
