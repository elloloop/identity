package door

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/identity"
)

func TestHandOver(t *testing.T) {
	t.Parallel()
	const old, justNow = stepsRecent + 1, stepsRecent
	home := stepsAddress("home", "alice@example.com")
	password, passkey := stepsHas(HeldPassword, ""), stepsHas(HeldPasskey, "key")
	authenticator := stepsHas(HeldAuthenticator, "")

	for name, c := range map[string]struct {
		v    identity.Visitor
		asks []string
	}{
		"a code just typed": {stepsPersonal(stepsProved(identity.WayEmailCode, "home", justNow)), []string{}},
		"a code typed a moment too long ago": {
			stepsPersonal(stepsProved(identity.WayEmailCode, "home", old)), []string{"email_code home"},
		},
		"no way that the session was not opened by": {
			stepsPersonal(password, passkey, stepsPhone("phone", "+15550100001"), stepsProved(identity.WayEmailCode, "home", old)),
			[]string{"email_code home"},
		},
		"each way it was opened by": {
			stepsPersonal(password, passkey, stepsProved(identity.WayPassword, "home", old), stepsProved(identity.WayPasskey, "key", old)),
			[]string{"password or passkey"},
		},
		"another passkey than the one it was opened by": {
			stepsPersonal(passkey, stepsHas(HeldPasskey, "other"), stepsProved(identity.WayPasskey, "key", old)), []string{"passkey"},
		},
		"one of two just now": {
			stepsPersonal(password, stepsProved(identity.WayPassword, "home", stepsDay), stepsProved(identity.WayEmailCode, "home", 0)), []string{},
		},
		"a second step just now and the first of yesterday": {
			stepsPersonal(authenticator, stepsProved(identity.WayEmailCode, "home", stepsDay), stepsProved(identity.WayAuthenticator, "", 0)),
			[]string{"email_code home"},
		},
		"a company's way counts too": {stepsAlice(home, stepsProved(identity.WayEmailCode, "work", 0)), []string{}},
		"a company's address, as it says that its addresses are proved": {
			stepsAlice(home, stepsConnected("acme-sso", "work"), stepsRuleOf("acme", func(r *identity.TenantRule) {
				r.AddressWays = []string{identity.WayCompany}
			}), stepsProved(identity.WayEmailCode, "work", stepsDay)),
			[]string{"company acme-sso work"},
		},
		"a phone a company attached": {
			stepsAlice(stepsAttached("phone", "acme", identity.KindPhone, "+15550100001"), stepsProved(identity.WayPhoneCode, "phone", stepsDay)),
			[]string{"phone_code phone"},
		},
		"from before proofs were kept, however young": {
			stepsPersonal(password, stepsProved(identity.WayEarlier, "", 0)), []string{"password or email_code home"},
		},
		"from before proofs were kept, which no attached phone opened": {
			stepsAlice(stepsAttached("phone", "acme", identity.KindPhone, "+15550100001"), stepsProved(identity.WayEarlier, "", 0)),
			[]string{"email_code work"},
		},
		"one that had just been proved and is gone": {
			stepsPersonal(stepsProved(identity.WayPasskey, "gone", 0), stepsProved(identity.WayEmailCode, "home", old)),
			[]string{"email_code home"},
		},
		"nothing that could be proved again": {
			stepsPersonal(stepsProved(identity.WayPasskey, "gone", 0)), []string{stepsNothing},
		},
		"an account without a name": {
			stepsPersonal(func(v *identity.Visitor) { v.Kind, v.Identifiers = identity.ClaimAnonymous, nil },
				stepsProved(identity.WayAnonymous, "", 0)),
			[]string{stepsNothing},
		},
		"a way the project has no more": {
			stepsPersonal(stepsProved(identity.WayEmailCode, "home", old), stepsAllowed(identity.WayPassword)), []string{stepsNothing},
		},
	} {
		assert.Equal(t, c.asks, stepsMissing(HandOver(c.v)), name)
	}
}
