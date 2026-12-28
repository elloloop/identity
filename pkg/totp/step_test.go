package totp

import (
	"math/rand/v2"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stepCode is the code the authenticator of a secret shows during a step.
func stepCode(t *testing.T, secret string, step int64) string {
	t.Helper()
	code, err := totp.GenerateCode(secret, StepStart(step))
	require.NoError(t, err)
	return code
}

// otherThan is a code that is none of those given.
func otherThan(codes ...string) string {
	for _, candidate := range []string{"000000", "111111", "222222", "333333", "444444", "555555", "666666"} {
		taken := false
		for _, code := range codes {
			taken = taken || code == candidate
		}
		if !taken {
			return candidate
		}
	}
	panic("more codes were given than there are candidates")
}

func TestStepOf(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, time.March, 4, 10, 20, 47, 0, time.UTC)
	now := at.Unix() / period
	code := func(step int64) string { return stepCode(t, rfcTestSecret, step) }
	wrong := otherThan(code(now-1), code(now), code(now+1))

	cases := []struct {
		name   string
		secret string
		code   string
		at     time.Time
		step   int64
		ok     bool
	}{
		{name: "now", secret: rfcTestSecret, code: code(now), at: at, step: now, ok: true},
		{name: "the one before", secret: rfcTestSecret, code: code(now - 1), at: at, step: now - 1, ok: true},
		{name: "the one after", secret: rfcTestSecret, code: code(now + 1), at: at, step: now + 1, ok: true},
		{name: "two before", secret: rfcTestSecret, code: code(now - 2), at: at},
		{name: "two after", secret: rfcTestSecret, code: code(now + 2), at: at},
		{name: "wrong", secret: rfcTestSecret, code: wrong, at: at},
		{name: "with a space", secret: rfcTestSecret, code: code(now)[:3] + " " + code(now)[3:], at: at, step: now, ok: true},
		{name: "five digits", secret: rfcTestSecret, code: code(now)[:5], at: at},
		{name: "seven digits", secret: rfcTestSecret, code: code(now) + "0", at: at},
		{name: "empty", secret: rfcTestSecret, code: "", at: at},
		{name: "digits of another script", secret: rfcTestSecret, code: "١٢٣٤٥٦", at: at},
		{name: "no secret", secret: "", code: code(now), at: at},
		{name: "a secret that is none", secret: "not base32!", code: code(now), at: at},
		{
			name: "the last second of a step", secret: rfcTestSecret, code: code(now),
			at: StepStart(now + 1).Add(-time.Second), step: now, ok: true,
		},
		{
			name: "the first second of a step", secret: rfcTestSecret, code: code(now),
			at: StepStart(now), step: now, ok: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			step, ok := StepOf(tc.secret, tc.code, tc.at)
			assert.Equal(t, tc.ok, ok)
			assert.Equal(t, tc.step, step)
		})
	}
}

func TestStepStart(t *testing.T) {
	t.Parallel()
	assert.Equal(t, time.Unix(0, 0).UTC(), StepStart(0))
	assert.Equal(t, time.Unix(1_500, 0).UTC(), StepStart(50))
}

// The library's own check is the other opinion here.
func TestStepOfAgreesWithVerifyCode(t *testing.T) {
	t.Parallel()
	random := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- the same cases at every run, and no secret comes of them.
	for range 100 {
		secret, err := GenerateSecret()
		require.NoError(t, err)
		at := time.Unix(random.Int64N(4_000_000_000)+period*10, 0)
		step := at.Unix()/period + random.Int64N(7) - 3
		code := stepCode(t, secret, step)

		want, err := totp.ValidateCustom(code, secret, at, totp.ValidateOpts{
			Period: period, Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
		})
		require.NoError(t, err)

		_, got := StepOf(secret, code, at)
		assert.Equal(t, want, got, "a code %d steps away", step-at.Unix()/period)
	}
}
