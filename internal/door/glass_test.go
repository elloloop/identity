package door

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/identity"
)

func TestInHold(t *testing.T) {
	t.Parallel()

	const week = 7 * stepsDay
	recovery := func(v *identity.Visitor) {
		stepsAddress("recovery", "alice@example.org")(v)
		stepsForRecovery("recovery")(v)
	}
	code := func(agoMs int64) stepsWith { return stepsProved(identity.WayEmailCode, "recovery", agoMs) }
	began := func(agoMs int64) stepsWith {
		return stepsChanged("recovery", func(i *identity.Identifier) { i.HoldStartedAtMs = stepsNow - agoMs })
	}
	for _, c := range []struct {
		name string
		v    identity.Visitor
		want bool
	}{
		{"a recovery address now", stepsPersonal(recovery, code(0), began(0)), true},
		{"one millisecond short of seven days", stepsPersonal(recovery, code(week-1), began(week-1)), true},
		{"seven days to the millisecond", stepsPersonal(recovery, code(week), began(week)), false},
		{"after", stepsPersonal(recovery, code(week+stepsDay), began(week+stepsDay)), false},
		{"nobody knows when the hold began, so from the proof", stepsPersonal(recovery, code(week-1)), true},
		{"seven days after such a proof", stepsPersonal(recovery, code(week)), false},
		{
			"a recovery address and then a passkey",
			stepsPersonal(recovery, code(stepsHour), stepsHas(HeldPasskey, "key"),
				stepsProved(identity.WayPasskey, "key", 0)), false,
		},
		{
			"a recovery address and a passkey that was removed since",
			stepsPersonal(recovery, code(stepsHour), stepsProved(identity.WayPasskey, "key", 0)), true,
		},
		{
			"a hold that began in another session and is over",
			stepsPersonal(recovery, code(0), began(week+stepsDay)), false,
		},
		{"a hold that began in another session and is not", stepsPersonal(recovery, code(0), began(stepsDay)), true},
		{"no proofs", stepsPersonal(recovery), false},
		{"an address that signs in", stepsPersonal(stepsProved(identity.WayEmailCode, "home", 0)), false},
		{
			"a recovery phone",
			stepsPersonal(stepsPhone("mobile", "+15550100"), stepsForRecovery("mobile"),
				stepsProved(identity.WayPhoneCode, "mobile", stepsMinute)), true,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, InHold(c.v))
		})
	}
}

func TestGlassSecond(t *testing.T) {
	t.Parallel()

	passkey, password := stepsHas(HeldPasskey, "key"), stepsHas(HeldPassword, "")
	authenticator := stepsHas(HeldAuthenticator, "")
	for _, c := range []struct {
		name string
		v    identity.Visitor
		want string
	}{
		{"an own passkey now", stepsAlice(passkey, stepsProved(identity.WayPasskey, "key", stepsMinute)), stepsMet},
		{"an own passkey too long ago", stepsAlice(passkey, stepsProved(identity.WayPasskey, "key", stepsRecent+1)), "passkey"},
		{"an own passkey that was not unlocked", stepsAlice(passkey, stepsTouched("key", 0)), "passkey"},
		{
			"such a passkey, and a password to go with it",
			stepsAlice(password, passkey, authenticator, stepsTouched("key", 0)), "password or passkey or authenticator",
		},
		{
			"such a passkey and the own password now",
			stepsAlice(password, passkey, stepsTouched("key", 0), stepsProved(identity.WayPassword, "", stepsMinute)),
			stepsMet,
		},
		{
			"such a passkey beside the company's code",
			stepsAlice(passkey, stepsTouched("key", 0), stepsProved(identity.WayEmailCode, "work", 0)), "passkey",
		},
		{
			"an own password and an own authenticator now",
			stepsAlice(password, authenticator, stepsProved(identity.WayPassword, "", stepsMinute),
				stepsProved(identity.WayAuthenticator, "", 0)), stepsMet,
		},
		{
			"an own password and a recovery code now",
			stepsAlice(password, authenticator, stepsProved(identity.WayPassword, "", stepsMinute),
				stepsProved(identity.WayRecoveryCode, "", 0)), stepsMet,
		},
		{
			"an own password and a marked authenticator",
			stepsAlice(password, authenticator, stepsMarked("acme", HeldAuthenticator, ""),
				stepsProved(identity.WayPassword, "", stepsMinute), stepsProved(identity.WayAuthenticator, "", 0)),
			stepsNothing,
		},
		{
			"an own authenticator beside the company's code",
			stepsAlice(authenticator, stepsProved(identity.WayEmailCode, "work", 0),
				stepsProved(identity.WayAuthenticator, "", 0)), "authenticator",
		},
		{
			"an old authenticator",
			stepsAlice(password, authenticator, stepsProved(identity.WayPassword, "", stepsMinute),
				stepsProved(identity.WayAuthenticator, "", stepsHour)), "authenticator",
		},
		{
			"everything there is to answer with",
			stepsAlice(password, stepsHas(HeldPasskey, "other"), passkey, authenticator, stepsHas(HeldRecoveryCodes, "")),
			"passkey or authenticator or recovery_code",
		},
		{"no second way", stepsAlice(password, stepsProved(identity.WayPassword, "", stepsMinute)), stepsNothing},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, stepsSay(glassSecond(c.v)))
		})
	}
}
