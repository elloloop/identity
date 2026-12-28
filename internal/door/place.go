package door

import (
	"github.com/elloloop/identity/internal/identity"
)

// The reasons a door is closed whatever a person proves (identity.Place.Door), and the one where a proof would open it.
const (
	NotAMember      = "not_a_member"
	AddressGone     = "address_gone"
	Ended           = "ended"
	OtherNetwork    = "network"
	MoreProofNeeded = "more_proof_needed"
)

// NoWay is why no proof opens a place whose door itself is not closed: nothing the person has or could add meets what it
// asks (identity.Place.Shut).
const NoWay = "no_way"

// Closed says why nothing a person proves would open the company's door, or is empty where something would.
//
// A person the company switched off is told no more than a stranger; the list of their own companies says suspended
// itself. The network is asked last, so that somebody who has no place is not told which networks a company names. A
// rule that cannot be read closes nothing here, as Company lets nobody in by it.
func Closed(v identity.Visitor) string {
	place := v.Membership
	if place.ID == "" {
		return NotAMember
	}
	if place.Status == identity.PlacePaused {
		if place.PausedReason == Ended {
			return Ended
		}
		return AddressGone
	}
	if place.Status != identity.PlaceActive {
		return NotAMember
	}
	if isOver(place, v.NowMs) {
		return Ended
	}
	rule, err := RuleFor(v)
	if err != nil {
		return ""
	}
	if addressGone(v, rule) {
		return AddressGone
	}
	if !NetworkTaken(rule.Networks, v.Network) {
		return OtherNetwork
	}
	return ""
}

// isOver says whether a place has come to its end, also where nobody has paused it for that yet.
func isOver(place identity.TenantMembership, nowMs int64) bool {
	return place.EndsAtMs > 0 && place.EndsAtMs <= nowMs
}

// addressGone says whether the address somebody belongs by can no longer let them in here, whatever they prove. It is
// taken back or suspended, the rule wants one on the company's own domains and it is not, or the company whose domain it
// is on keeps it from being used here. A non-human's place has no address, so none that is gone.
//
// An address that is only unproved, or was proved before its company came, is asked for by belongStep and is not gone.
func addressGone(v identity.Visitor, rule identity.DoorRule) bool {
	if v.Membership.IdentifierID == "" {
		return false
	}
	address := identifierAmong(v.Identifiers, v.Membership.IdentifierID)
	if address == nil || address.State == identity.IdentifierTakenBack || address.State == identity.IdentifierSuspended {
		return true
	}
	domainOf := v.ControlledBy[address.ID]
	if rule.Address == identity.AddressOnOurDomains && domainOf != v.Membership.TenantID {
		return true
	}
	return !usableHere(v, domainOf)
}
