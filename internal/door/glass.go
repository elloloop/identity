package door

import (
	"cmp"
	"slices"

	"github.com/elloloop/identity/internal/identity"
)

// InHold says whether the session came in by a recovery address or number and still waits. It loads, lists, renews and
// signs out; it changes nothing, enters no company and approves nobody until the hold is over.
//
// One proof of any other way ends the wait for this session. The hold runs from when the address got the account back,
// also in another session, and from the proof where that is not known. A session with no standing proof is not in a
// hold: it opens nothing.
func InHold(v identity.Visitor) bool {
	proofs := stands(v)
	hold := millis(int64(v.Project.Times.RecoveryHoldDays) * 24 * 60 * 60)
	for _, p := range proofs {
		if p.Identifier == nil || p.Identifier.Use != identity.ForRecovery {
			return false
		}
		if v.NowMs >= cmp.Or(p.Identifier.HoldStartedAtMs, p.ProvedAtMs)+hold {
			return false
		}
	}
	return len(proofs) > 0
}

// glassSecond is the second step of an owner's own on the way past a rule, or nil when it is met: two steps by ways of
// their own, all within the project's recent_seconds.
//
// It offers what they have and nothing to add: a way added a moment ago is no proof here. Beside a passkey that was not
// unlocked any other way of their own is a second step too.
func glassSecond(v identity.Visitor) []identity.Need {
	isRecent := func(p standing) bool {
		return Recent(p.SessionProof, v.Project.Times.RecentSeconds, v.NowMs)
	}
	first := standingWhere(ownProofs(v), isRecent)
	second := standingWhere(stands(v), func(p standing) bool { return p.Own && p.secondStep() && isRecent(p) })
	if Two(sessionProofs(slices.Concat(first, second))) {
		return nil
	}
	options := []identity.Need{}
	if slices.ContainsFunc(first, isPasskey) {
		options = ownFirst(v)
	}
	for _, way := range Ways(v) {
		if way.Own && (way.Kind == HeldPasskey || !way.saysWho()) {
			options = withCredential(v, options, way.Kind)
		}
	}
	return options
}
