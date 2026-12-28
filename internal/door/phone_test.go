package door

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

func TestPhoneStep(t *testing.T) {
	t.Parallel()

	const (
		anyPhone = `{"verified_phone":true}`
		of1      = `{"verified_phone":true,"phone_calling_codes":["1"]}`
		number   = "+15550100"
		missing1 = "phone_code + of 1"
	)
	for _, c := range []struct {
		name string
		v    identity.Visitor
		want string
	}{
		{"not asked for", stepsAlice(stepsRule(`{"phone_calling_codes":["1"]}`)), stepsMet},
		{"a phone of the right code", stepsAlice(stepsRule(of1), stepsPhone("mobile", number)), stepsMet},
		{"one of another code", stepsAlice(stepsRule(of1), stepsPhone("mobile", "+447700900100")), missing1},
		{"no codes named", stepsAlice(stepsRule(anyPhone), stepsPhone("mobile", "+447700900100")), stepsMet},
		{
			"suspended", stepsAlice(stepsRule(of1), stepsPhone("mobile", number),
				stepsIn("mobile", identity.IdentifierSuspended)), missing1,
		},
		{
			"never proved", stepsAlice(stepsRule(of1), stepsPhone("mobile", number),
				stepsIn("mobile", identity.IdentifierUnproved)), missing1,
		},
		{
			"for recovery only", stepsAlice(stepsRule(of1), stepsPhone("mobile", number), stepsForRecovery("mobile")),
			missing1,
		},
		{
			"attached at this company",
			stepsAlice(stepsRule(of1), stepsAttached("shared", "acme", identity.KindPhone, number)), stepsMet,
		},
		{
			"attached here with another code",
			stepsAlice(stepsRule(of1), stepsAttached("shared", "acme", identity.KindPhone, "+447700900100")), missing1,
		},
		{
			"attached at another",
			stepsAlice(stepsRule(of1), stepsAttached("shared", "beta", identity.KindPhone, number)), missing1,
		},
		{
			"an address attached here",
			stepsAlice(stepsRule(anyPhone), stepsAttached("shared", "acme", identity.KindEmail, "alice@example.com")),
			"phone_code +",
		},
		{
			"attached here and the company takes no code to one",
			stepsAlice(stepsRule(`{"verified_phone":true,"ways":["password"]}`),
				stepsAttached("shared", "acme", identity.KindPhone, number)), "phone_code +",
		},
		{"none at all", stepsAlice(stepsRule(anyPhone)), "phone_code +"},
		{
			"none, and the project has no phone codes",
			stepsAlice(stepsRule(anyPhone), stepsAllowed(identity.WayPassword)), stepsNothing,
		},
		{
			"one from before the project had no phone codes",
			stepsAlice(stepsRule(anyPhone), stepsAllowed(identity.WayPassword), stepsPhone("mobile", number)), stepsMet,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			rule, err := RuleFor(c.v)
			require.NoError(t, err)
			assert.Equal(t, c.want, stepsSay(phoneStep(c.v, rule)))
		})
	}
}

func TestCallingCodeTaken(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name   string
		codes  []string
		number string
		want   bool
	}{
		{"none named", nil, "+15550100", true},
		{"+44 written with a plus", []string{"+44"}, "+447700900100", true},
		{"+44 written without", []string{"44"}, "+447700900100", true},
		{"the second of two", []string{"1", "44"}, "+447700900100", true},
		{"44 does not take a +4 number that goes on otherwise", []string{"44"}, "+490000000", false},
		{"+1 takes a longer code that begins with it", []string{"1"}, "+12465550100", true},
		{"+1246 does not take every +1", []string{"1246"}, "+15550100", false},
		{"a number with no plus", []string{"44"}, "447700900100", false},
		{"a number with no plus and none named", nil, "447700900100", false},
		{"a number with a space", nil, "+1 5550100", false},
		{"an empty number", nil, "", false},
		{"a plus alone", nil, "+", false},
		{"an empty code", []string{""}, "+15550100", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, CallingCodeTaken(c.codes, c.number))
		})
	}
}
