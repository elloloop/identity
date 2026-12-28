package door

import (
	"slices"

	"github.com/elloloop/identity/internal/identity"
)

// HandOver says what is missing before a session may open another one with what it has: a first step of its own that was
// proved within recent_seconds. Else whoever holds its token for some minutes could make a session of their own of it.
//
// The options are the ways the session was opened by, as they are proved today. A session from before proofs were kept
// does not say which those were, so any way of the account will do.
func HandOver(v identity.Visitor) identity.Missing {
	var first []standing
	for _, p := range stands(v) {
		if !isFirst(p.Way) {
			continue
		}
		if Recent(p.SessionProof, v.Project.Times.RecentSeconds, v.NowMs) {
			return nil
		}
		first = append(first, p)
	}
	options := []identity.Need{}
	for _, proof := range provable(v) {
		opened := slices.ContainsFunc(first, func(p standing) bool { return opensAgain(v, proof, p) })
		if isFirst(proof.Way) && opened {
			options = withOption(options, identity.Need{
				Way: proof.Way, Source: proof.Source, IdentifierID: proof.IdentifierID,
			})
		}
	}
	return ask(options)
}

// opensAgain says whether a proof somebody could make now is one of what the session proved with p: the same address,
// number or account, however that is proved today, or another of the same kind of credential.
func opensAgain(v identity.Visitor, proof identity.SessionProof, p standing) bool {
	if p.Way == identity.WayEarlier {
		return attachedAmong(v.Attached, proof.IdentifierID) == nil
	}
	if _, _, ofAccount := credentialOf(p.SessionProof); ofAccount {
		return proof.Way == p.Way
	}
	return proof.IdentifierID == p.IdentifierID
}
