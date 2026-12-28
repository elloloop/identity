package door

import (
	"slices"

	"github.com/elloloop/identity/internal/identity"
)

// OwnStrong says what is missing of an unlocked passkey or two steps of the person's own within the project's
// recent_seconds. A project asks it before a change that reaches everybody.
//
// Nothing would do for a session in a recovery hold, and for an account with no way of its own: a way a company
// controls is no step here.
func (d Door) OwnStrong(v identity.Visitor) identity.Missing {
	if InHold(v) || OwnWays(v) == 0 {
		return Never()
	}
	return ask(append(d.OwnSpaceRecent(v), glassSecond(v))...)
}

// CompanyStrong says what is missing at a company's door of two steps within the project's recent_seconds. A company's
// admins are asked it before a change to how its people come in.
//
// The first step is one of the ways the rule takes, and everything else is the company's rule as it is: which
// companies' steps, which addresses, the network and the phone. So an admin meets no less than the rule. The one proof
// of a session from before proofs were kept is of no known age, so it is not recent.
func (Door) CompanyStrong(v identity.Visitor) identity.Missing {
	if Closed(v) != "" {
		return Never()
	}
	rule, err := RuleFor(v)
	if err != nil {
		return Never()
	}
	recent := v.Project.Times.RecentSeconds
	if rule.AgainAfterSeconds == 0 || recent < rule.AgainAfterSeconds {
		rule.AgainAfterSeconds = recent
	}
	recently := func(rule identity.DoorRule) []standing {
		return slices.DeleteFunc(countedAt(v, rule), func(p standing) bool { return p.Way == identity.WayEarlier })
	}
	counted, beside := recently(rule), besideRule(rule, v.Project)
	return ask(
		firstStep(v, rule, counted),
		belongStep(v, rule, counted),
		secondStep(v, beside, recently(beside)),
		ownStep(v, rule),
		phoneStep(v, rule),
	)
}

// besideRule is a rule as the second step of a change is asked under it. One that asks for two steps at the door says
// itself which they are.
//
// Any other lets people in with one, and may take nothing that makes a second: a password alone, or the sign-in of a
// company whose provider never says that it asked for two. Its admins could then change nothing again, nor the rule. So
// a passkey or an authenticator of theirs counts beside the first step, whether the rule takes it or not. Where the
// project has neither there is no second step to ask for, and the first is asked again.
func besideRule(rule identity.DoorRule, project identity.ProjectWays) identity.DoorRule {
	if rule.TwoSteps {
		return rule
	}
	beside := slices.Clone(rule.Ways)
	for _, way := range []string{identity.WayPasskey, identity.WayAuthenticator, identity.WayRecoveryCode} {
		if projectHas(project, way) {
			rule.TwoSteps = true
			if !slices.Contains(beside, way) {
				beside = append(beside, way)
			}
		}
	}
	rule.Ways = beside
	return rule
}
