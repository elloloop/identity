// Package door decides what a session opens: a company, the person's own space, or a company past its rule.
//
// Everything here is a function of an identity.Visitor. It reads nothing and writes nothing, so every part of a rule
// is one table of cases, and whoever holds a Visitor may ask.
package door

import (
	"slices"

	"github.com/elloloop/identity/internal/identity"
)

// Door serves identity.Door.
type Door struct{}

// New returns the door.
func New() Door { return Door{} }

// Never is what is missing where nothing a person could prove would open the door: one step that no way meets.
func Never() identity.Missing { return identity.Missing{{}} }

// IsNever says whether no proof would do: some step has no way that meets it.
func IsNever(missing identity.Missing) bool {
	return slices.ContainsFunc(missing, func(step []identity.Need) bool { return len(step) == 0 })
}

// Company says which steps are missing to enter the visitor's company. None: come in. Where the door is closed
// whatever is proved, the answer is Never, and Closed says why.
//
// A rule nobody can read opens nothing. Whoever reads a visitor has asked Check before and answered such a rule as a
// fault of ours, so this is only the last line.
func (Door) Company(v identity.Visitor) identity.Missing {
	if Closed(v) != "" {
		return Never()
	}
	rule, err := RuleFor(v)
	if err != nil {
		return Never()
	}
	return stepsAt(v, rule, countedAt(v, rule))
}

// OwnSpace says which steps are missing for the person's own space. None: it is open. A proof of any age will do.
//
// An anonymous account has only its session, and that is enough. Where an account has no way of its own, every way is
// somebody else's, so nobody opens it alone unless it is all one company's.
func (Door) OwnSpace(v identity.Visitor) identity.Missing {
	return ownSpaceSince(v, 0)
}

// OwnSpaceRecent is OwnSpace where only a proof of the project's recent_seconds counts. A change to the ways in asks
// it.
func (Door) OwnSpaceRecent(v identity.Visitor) identity.Missing {
	return ownSpaceSince(v, v.NowMs-millis(v.Project.Times.RecentSeconds))
}

// ownSpaceSince says what is missing for the person's own space where a proof must be at or after a moment, 0 for any.
func ownSpaceSince(v identity.Visitor, since int64) identity.Missing {
	switch {
	case v.Kind == identity.ClaimAnonymous:
		return nil
	case OwnWays(v) > 0:
		return ownSteps(v, since)
	default:
		return heldSteps(v, since)
	}
}

// BreakGlass says what an owner the rule names still has to prove to come in past it: two steps of their own, just now.
// Anybody else, and an owner who has no two steps of their own, never does.
//
// The network of the rule is not asked: a rule that names a wrong one is just what this door is for. A place that has
// ended, or that is not active, opens nothing here either.
func (d Door) BreakGlass(v identity.Visitor) identity.Missing {
	place := v.Membership
	if place.Status != identity.PlaceActive || place.Role != identity.RoleOwner || isOver(place, v.NowMs) ||
		!slices.Contains(v.Rule.BreakGlassUserIDs, place.UserID) {
		return Never()
	}
	return d.OwnStrong(v)
}
