package door

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/identity"
)

func TestOwnStrong(t *testing.T) {
	t.Parallel()

	passkey, password := stepsHas(HeldPasskey, "key"), stepsHas(HeldPassword, "")
	authenticator := stepsHas(HeldAuthenticator, "")
	for _, c := range []struct {
		name string
		v    identity.Visitor
		want []string
	}{
		{"an own passkey now", stepsAlice(passkey, stepsProved(identity.WayPasskey, "key", stepsMinute)), []string{}},
		{"an own passkey, not shown", stepsAlice(password, passkey), []string{"passkey"}},
		{
			"an own passkey that was not unlocked", stepsAlice(password, passkey, stepsTouched("key", 0)),
			[]string{"password or passkey"},
		},
		{
			"an own password alone",
			stepsAlice(password, authenticator, stepsProved(identity.WayPassword, "", stepsMinute)),
			[]string{"authenticator"},
		},
		{
			"an own password and an authenticator now",
			stepsAlice(password, authenticator, stepsProved(identity.WayPassword, "", stepsMinute),
				stepsProved(identity.WayAuthenticator, "", 0)),
			[]string{},
		},
		{
			"the authenticator too old",
			stepsAlice(password, authenticator, stepsProved(identity.WayPassword, "", stepsMinute),
				stepsProved(identity.WayAuthenticator, "", stepsHour)),
			[]string{"authenticator"},
		},
		{
			"the password too old",
			stepsAlice(password, authenticator, stepsProved(identity.WayPassword, "", stepsHour),
				stepsProved(identity.WayAuthenticator, "", 0)),
			[]string{"password", "authenticator"},
		},
		{
			"only marked ways",
			stepsAlice(passkey, stepsMarked("acme", HeldPasskey, "key"), stepsProved(identity.WayPasskey, "key", 0)),
			[]string{stepsNothing},
		},
		{
			"in a hold",
			stepsAlice(passkey, stepsAddress("recovery", "alice@example.org"), stepsForRecovery("recovery"),
				stepsProved(identity.WayEmailCode, "recovery", 0)),
			[]string{stepsNothing},
		},
		{
			"nothing to answer a second step with",
			stepsAlice(password, stepsProved(identity.WayPassword, "", 0)),
			[]string{stepsNothing},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, stepsMissing(New().OwnStrong(c.v)))
		})
	}
}

func TestCompanyStrong(t *testing.T) {
	t.Parallel()

	const toAdd = "passkey + or authenticator +"
	connected := stepsConnected("acme-sign-in", "work")
	passkey := func(agoMs int64) stepsWith {
		return func(v *identity.Visitor) {
			stepsHas(HeldPasskey, "key")(v)
			stepsProved(identity.WayPasskey, "key", agoMs)(v)
		}
	}
	for _, c := range []struct {
		name string
		v    identity.Visitor
		want []string
	}{
		{
			"the company's sign-in with two steps now",
			stepsAlice(connected, stepsSignedInAt("acme-sign-in", "work", true)),
			[]string{},
		},
		{
			"the company's sign-in with one",
			stepsAlice(connected, stepsSignedInAt("acme-sign-in", "work", false)),
			[]string{"company acme-sign-in work or " + toAdd},
		},
		{"an own passkey now", stepsAlice(passkey(stepsMinute)), []string{}},
		{
			"a passkey that was not unlocked",
			stepsAlice(stepsHas(HeldPasskey, "key"), stepsHas(HeldPassword, ""), stepsTouched("key", 0)),
			[]string{"email_code work or password or passkey or " + toAdd},
		},
		{"a passkey sixteen minutes old", stepsAlice(passkey(16 * stepsMinute)), []string{"passkey"}},
		{
			"a rule that asks again after five minutes, and a passkey six minutes old",
			stepsAlice(stepsRule(`{"again_after_seconds":300}`), passkey(6*stepsMinute)),
			[]string{"passkey"},
		},
		{
			"a rule that asks again after an hour, and a passkey sixteen minutes old",
			stepsAlice(stepsRule(`{"again_after_seconds":3600}`), passkey(16*stepsMinute)),
			[]string{"passkey"},
		},
		{
			"a rule that leaves passkeys out",
			stepsAlice(stepsRule(`{"ways":["password","authenticator"]}`), stepsHas(HeldPassword, ""), passkey(0)),
			[]string{"password"},
		},
		{
			"a rule that leaves passkeys out and asks for two steps itself",
			stepsAlice(stepsRule(`{"ways":["password","authenticator"],"two_steps":true}`), stepsHas(HeldPassword, ""), passkey(0)),
			[]string{"password", "authenticator +"},
		},
		{
			"a rule that leaves every second step out", stepsAlice(stepsRule(`{"ways":["email_code"]}`), passkey(0)),
			[]string{"email_code work"},
		},
		{
			"such a rule met, and a passkey beside it",
			stepsAlice(stepsRule(`{"ways":["email_code"]}`), passkey(0), stepsProved(identity.WayEmailCode, "work", 0)),
			[]string{},
		},
		{
			"such a rule met, and an authenticator beside it",
			stepsAlice(stepsRule(`{"ways":["email_code"]}`), stepsHas(HeldAuthenticator, ""),
				stepsProved(identity.WayEmailCode, "work", 0), stepsProved(identity.WayAuthenticator, "", 0)),
			[]string{},
		},
		{
			"such a rule met, and nothing beside it",
			stepsAlice(stepsRule(`{"ways":["email_code"]}`), stepsProved(identity.WayEmailCode, "work", 0)),
			[]string{toAdd},
		},
		{
			"such a rule met, and a passkey that is too old",
			stepsAlice(stepsRule(`{"ways":["email_code"]}`), passkey(16*stepsMinute), stepsProved(identity.WayEmailCode, "work", 0)),
			[]string{"passkey"},
		},
		{
			"a rule of the company's sign-in alone, whose provider says one step",
			stepsAlice(connected, stepsRule(`{"ways":["company"]}`), stepsSignedInAt("acme-sign-in", "work", false)),
			[]string{"company acme-sign-in work or " + toAdd},
		},
		{
			"the same, with a passkey of their own beside it",
			stepsAlice(connected, stepsRule(`{"ways":["company"]}`), stepsSignedInAt("acme-sign-in", "work", false), passkey(0)),
			[]string{},
		},
		{
			"the same passkey without the company's sign-in",
			stepsAlice(connected, stepsRule(`{"ways":["company"]}`), passkey(0)),
			[]string{"company acme-sign-in work"},
		},
		{
			"a project with neither passkeys nor authenticators, and the first step now",
			stepsAlice(stepsAllowed(identity.WayEmailCode, identity.WayPassword), stepsProved(identity.WayEmailCode, "work", 0)),
			[]string{},
		},
		{
			"such a project, and the first step sixteen minutes ago",
			stepsAlice(stepsAllowed(identity.WayEmailCode, identity.WayPassword), stepsHas(HeldPassword, ""),
				stepsProved(identity.WayEmailCode, "work", 16*stepsMinute)),
			[]string{"email_code work or password"},
		},
		{
			"a session from before proofs were kept is not recent, whatever its time",
			stepsAlice(stepsHas(HeldAuthenticator, ""), stepsProved(identity.WayEarlier, "", 0),
				stepsProved(identity.WayAuthenticator, "", 0)),
			[]string{"email_code work or passkey + or password +", "authenticator"},
		},
		{
			"another network", stepsAlice(stepsRule(`{"networks":["192.0.2.0/24"]}`), passkey(0)), []string{stepsNothing},
		},
		{
			"no place there",
			stepsAlice(passkey(0), func(v *identity.Visitor) { v.Membership = identity.TenantMembership{} }),
			[]string{stepsNothing},
		},
		{"a rule that does not read", stepsAlice(stepsRule(`{`), passkey(0)), []string{stepsNothing}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, stepsMissing(New().CompanyStrong(c.v)))
		})
	}

	t.Run("the visitor is unchanged after", func(t *testing.T) {
		t.Parallel()
		made := func() identity.Visitor {
			return stepsAlice(stepsRule(`{"again_after_seconds":3600}`), stepsProved(identity.WayEarlier, "", 0),
				passkey(16*stepsMinute), stepsProved(identity.WayEmailCode, "work", 0))
		}
		v := made()
		assert.Equal(t, []string{"passkey"}, stepsMissing(New().CompanyStrong(v)))
		assert.Equal(t, made(), v)
	})
}
