//go:build e2e

package ways

import (
	"testing"
	"time"
)

// TestTheMailRelayIsSlow has a relay that takes twenty seconds for each message, then one that refuses everything.
func TestTheMailRelayIsSlow(t *testing.T) {
	t.Parallel()
	outageCases(t, map[string]func(*testing.T){
		"a code is waited for, and nothing else waits": outageCodes,
		"news waits, and a code goes ahead of it":      outageNews,
		"it stops in the middle of a message":          outageMidMessage,
		"it is one product's of two":                   outageOneOfTwo,
		"what carries texts does the same":             outageTexts,
	})
}

// TestAProviderHangs has a provider that takes a connection and never answers.
func TestAProviderHangs(t *testing.T) {
	t.Parallel()
	outageCases(t, map[string]func(*testing.T){
		"in every way it can":              outageBroken,
		"with two hundred people at once":  outageCrowdAtProvider,
		"only its keys are gone":           outageKeysGone,
		"it is a company's own of several": outageCompanysOwn,
	})
}

// TestTheDatabaseRestarts takes the database away for ten seconds while people sign in, renew, and are removed.
func TestTheDatabaseRestarts(t *testing.T) {
	t.Parallel()
	outageCases(t, map[string]func(*testing.T){
		"it is gone for ten seconds":          outageGone,
		"one connection is cut":               outageOneCut,
		"it takes no writes for a while":      outageReadOnly,
		"it is full":                          outageFull,
		"the service starts before it":        outageBefore,
		"the answer to a renewal is lost":     outageAnswersLost,
		"it goes while many people are at it": outageInFlight,
	})
}

// TestAListenerNeverAnswers has a product's webhook and an app that fail for a whole day.
func TestAListenerNeverAnswers(t *testing.T) {
	t.Parallel()
	outageCases(t, map[string]func(*testing.T){
		"one of two fails for an hour and is back": outageEarsFail,
		"one of two hangs":                         outageEarsHang,
		"it fails for more than a day":             outageEarsForGood,
		"it is removed while something waits":      outageEarsRemoved,
	})
}

// TestTheServiceIsGoneForAMinute stops the whole service while apps, gates and phones go on.
func TestTheServiceIsGoneForAMinute(t *testing.T) {
	t.Parallel()
	outageCases(t, map[string]func(*testing.T){
		"for a minute":                 outageServiceGone(time.Minute),
		"for an hour":                  outageServiceGone(62 * time.Minute), // Longer than an app session lasts.
		"one of two":                   outageOneServerGone,
		"everybody is back at once":    outageEverybodyBack,
		"it is stopped while it sends": outageStoppedAsItSends,
	})
}

// TestTheDayMovesOn lets a hundred days pass over a product with people in it, a day at a time, with nothing calling.
func TestTheDayMovesOn(t *testing.T) {
	t.Parallel()
	outageCases(t, map[string]func(*testing.T){
		"each thing ends on its day":                 outageEachOnItsDay,
		"two services sweep at once":                 outageTwoSweepAtOnce,
		"no work was done for a week":                outageWeekOff,
		"a product has a new key for its digests":    outageNewDigestKey,
		"no sweep takes more than its share":         outageShares,
		"what is kept for ever":                      outageKeptForEver,
		"the change to summer time":                  outageSummerTime,
		"the clock of one service is a minute ahead": outageClockAhead,
	})
}
