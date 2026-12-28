package door

import (
	"slices"

	"github.com/elloloop/identity/internal/identity"
)

// CanMeet says whether somebody could come in with what their account has now, if they proved all of it. A company's
// admin is told how many could not before a rule is saved.
//
// Where they call from is not asked, as that is not who they are. A way or a phone still to be added means that they
// cannot. A company's sign-in is taken for one step, as nobody knows what its provider will ask for. A code to an
// address that nobody ever proved is taken for one that nobody could read: whoever a company set up may have no mailbox
// behind theirs, and an admin hears of them before the rule holds and not after. The visitor given is not changed.
func CanMeet(v identity.Visitor) bool {
	v = Anywhere(v)
	v.Visit = identity.TenantVisit{}
	v.Proofs = slices.DeleteFunc(provable(v), func(proof identity.SessionProof) bool {
		i := identifierAmong(v.Identifiers, proof.IdentifierID)
		return i != nil && !surelyProves(*i, proof.Way)
	})
	v.Identifiers = provedNow(v)
	return len(Door{}.Company(v)) == 0
}

// surelyProves says whether somebody can prove an identifier in a way as far as anybody knows: a mailed code needs a
// mailbox, and only an address that was proved before is known to have one.
func surelyProves(i identity.Identifier, way string) bool {
	return way != identity.WayEmailCode || i.ProvedAtMs > 0
}

// provedNow are the account's identifiers as they would be with each one that can be proved now proved now.
func provedNow(v identity.Visitor) []identity.Identifier {
	identifiers := slices.Clone(v.Identifiers)
	for n, i := range identifiers {
		if i.State != identity.IdentifierActive {
			continue
		}
		if slices.ContainsFunc(addressOptions(v, i), func(option identity.Need) bool { return surelyProves(i, option.Way) }) {
			identifiers[n].ProvedAtMs = v.NowMs
		}
	}
	return identifiers
}
