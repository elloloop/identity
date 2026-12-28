package door

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/elloloop/identity/internal/identity"
)

// Programs is what a company's rule says of programs that act for its people. What the company never said, its project
// says for it (ways.default_rule.programs). What neither said is as everything starts: any program, that may change
// something, until somebody ends it, with tokens made by hand and as a non-human identity; no code typed on another
// screen, no network beside those of the rule, no guests, and people of every group.
//
// It fails where either cannot be read, and then no program acts for anybody there.
func Programs(rule identity.TenantRule, ways identity.ProjectWays) (identity.ProgramRule, error) {
	says := identity.ProgramRule{
		Allowed: identity.ProgramsAny, ChangesAllowed: true, TokensByHandAllowed: true, NonHumanAllowed: true,
	}
	var project defaultRule
	if err := decode(ways.DefaultRule, &project); err != nil {
		return identity.ProgramRule{}, fmt.Errorf("reading ways.default_rule: %w", err)
	}
	for _, own := range []struct {
		whose string
		raw   json.RawMessage
	}{{"ways.default_rule.programs", project.Programs}, {"what the rule of company " + rule.TenantID + " says of programs", rule.Programs}} {
		if err := decode(own.raw, &says); err != nil {
			return identity.ProgramRule{}, fmt.Errorf("reading %s: %w", own.whose, err)
		}
	}
	switch says.Allowed {
	case identity.ProgramsAny, identity.ProgramsKnown, identity.ProgramsListed, identity.ProgramsNobody:
	default:
		return identity.ProgramRule{}, errors.New("which programs are allowed is none of its words")
	}
	if says.LongestSeconds < 0 {
		return identity.ProgramRule{}, errors.New("the longest time of a program is below zero")
	}
	return says, nil
}
