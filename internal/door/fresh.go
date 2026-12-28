package door

import (
	"slices"

	"github.com/elloloop/identity/internal/identity"
)

// freshSince is the moment a proof must be newer than to count at the company's door: how old the rule lets one be,
// how long the company went unused, and when somebody last ended this session's visit. It is 0 where none of them
// holds.
//
// The end of a visit stays when the session comes in again, so what was proved before it never counts there again. A
// company that ran idle takes what was proved since it was last used.
func freshSince(v identity.Visitor, rule identity.DoorRule) int64 {
	since := v.Visit.EndedAtMs
	if rule.AgainAfterSeconds > 0 {
		since = max(since, v.NowMs-millis(rule.AgainAfterSeconds))
	}
	if ranIdle(v.Visit, rule.IdleSeconds, v.NowMs) {
		since = max(since, v.Visit.LastUsedAtMs)
	}
	return since
}

// ranIdle says that a session came in by the rule and then left the company unused for longer than the rule lets it.
func ranIdle(visit identity.TenantVisit, idleSeconds, nowMs int64) bool {
	return visit.EnteredAtMs > 0 && idleSeconds > 0 && nowMs-visit.LastUsedAtMs > millis(idleSeconds)
}

// Inside says whether the session is inside the company now: its rule let it in, nobody has ended the visit, and it did
// not run idle. It does not ask whether the door would open once more. One that came in past the rule is not inside,
// and nobody is inside by a rule that cannot be read.
func Inside(v identity.Visitor) bool {
	rule, err := RuleFor(v)
	return err == nil && v.Visit.EnteredAtMs > 0 && !ranIdle(v.Visit, rule.IdleSeconds, v.NowMs)
}

// Recent says whether a proof is newer than the project's recent_seconds. A proof of an earlier session never is.
func Recent(p identity.SessionProof, recentSeconds, nowMs int64) bool {
	return p.Way != identity.WayEarlier && p.ProvedAtMs >= nowMs-millis(recentSeconds)
}

// Quiet says whether a phone went unused for so long that it may be somebody else's by now. It then opens nothing
// alone where the person has another way.
//
// Only LastUsedAtMs says when it was used. Adding a phone sets it. Whoever records a new proof of a phone that is quiet
// leaves it as it was until the person's own space has opened with it, or a stranger's first code would undo it.
func Quiet(i identity.Identifier, days int, nowMs int64) bool {
	if i.Kind != identity.KindPhone || days <= 0 {
		return false
	}
	return nowMs-i.LastUsedAtMs > millis(int64(days)*24*60*60)
}

// Until is the moment at which the company's door would shut again on this session, though nobody changed anything: the
// rule asks for a newer proof, an attached login goes unused for too long, or the place ends. It is 0 where there is no
// such moment, and where the door is shut.
//
// The door itself is asked at each moment at which a proof stops counting, the earliest first, so no part of a rule is
// written here a second time. How long the company may go unused is not in it: each use moves that on.
func Until(v identity.Visitor) int64 {
	rule, err := RuleFor(v)
	if err != nil || len(Door{}.Company(v)) > 0 {
		return 0
	}
	ends := v.Membership.EndsAtMs
	for _, moment := range proofEnds(v, rule) {
		if ends > 0 && moment >= ends {
			break
		}
		// The company stays in use until then, so that only the age of the proofs is asked about.
		then := v
		then.NowMs = moment
		then.Visit.LastUsedAtMs = moment
		if len(Door{}.Company(then)) > 0 {
			return moment
		}
	}
	return ends
}

// proofEnds are the moments after now at which a proof of the session stops counting by its age, the earliest first:
// when the rule asks for a newer one, and when an attached login has gone unused for too long.
func proofEnds(v identity.Visitor, rule identity.DoorRule) []int64 {
	var moments []int64
	if rule.AgainAfterSeconds > 0 {
		for _, proof := range v.Proofs {
			moments = append(moments, proof.ProvedAtMs+millis(rule.AgainAfterSeconds))
		}
	}
	for _, login := range v.Attached {
		moments = append(moments, login.StopsAtMs(v.Project.AttachedUnusedDays))
	}
	moments = slices.DeleteFunc(moments, func(moment int64) bool { return moment <= v.NowMs })
	slices.Sort(moments)
	return moments
}

// millis is a number of seconds in milliseconds.
func millis(seconds int64) int64 { return seconds * 1000 }
