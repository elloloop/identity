package totp

import (
	"crypto/subtle"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

// period is how many seconds a code is for.
const period = 30

// digits is how many a code has.
const digits = 6

// StepOf returns which 30 seconds a code was for, counted from the start of 1970, and whether it fits the secret at
// all. It takes the code of now, of the 30 seconds before and of those after, as VerifyCode does.
//
// A code is right for a minute and a half, so whoever sees one can use it again. A caller that must not let that happen
// keeps the step with the account and refuses one that is not later than the last.
func StepOf(secret, code string, at time.Time) (step int64, ok bool) {
	typed := onlyDigits(code)
	if secret == "" || len(typed) != digits {
		return 0, false
	}
	now := at.Unix() / period
	// All three are compared also after one fitted, so the time taken does not say which it was.
	for _, candidate := range []int64{now, now - 1, now + 1} {
		want, err := totp.GenerateCodeCustom(secret, StepStart(candidate), totp.ValidateOpts{
			Period:    period,
			Digits:    otp.DigitsSix,
			Algorithm: otp.AlgorithmSHA1,
		})
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(typed)) == 1 && !ok {
			step, ok = candidate, true
		}
	}
	return step, ok
}

// StepStart returns when a step begins.
func StepStart(step int64) time.Time { return time.Unix(step*period, 0).UTC() }

// onlyDigits leaves out whatever is typed between the digits of a code, such as the space most apps show in it.
func onlyDigits(code string) string {
	return strings.Map(func(r rune) rune {
		if r < '0' || r > '9' {
			return -1
		}
		return r
	}, code)
}
