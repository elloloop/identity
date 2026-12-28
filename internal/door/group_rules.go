package door

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/elloloop/identity/internal/identity"
)

// groupRulesMost is how many groups of a company may have a rule of their own. Whoever is in several has the first, so
// the list stays one whose order a person can follow.
const groupRulesMost = 20

// GroupRule is the rule for one of a company's groups as the column has it. What it asks is not read yet, as of all of
// them one holds.
type GroupRule struct {
	GroupID string          `json:"group_id"`
	Rule    json.RawMessage `json:"rule"`
}

// GroupRules reads the rules a company has for its groups, in their order. One that says nothing is an error and not a
// rule that asks for nothing, which would take whatever the project allows.
func GroupRules(groups json.RawMessage) ([]GroupRule, error) {
	var rules []GroupRule
	if err := decode(groups, &rules); err != nil {
		return nil, fmt.Errorf("reading groups: %w", err)
	}
	if slices.ContainsFunc(rules, func(r GroupRule) bool { return !isSet(r.Rule) }) {
		return nil, errors.New("reading groups: one of them has no rule")
	}
	return rules, nil
}

// ruleOfGroup is the rule of the first group that has one and that the visitor is in, or nil.
//
// A visitor whose groups nobody read (nil, and not empty) is an error where the company has such rules: they would come
// in by another rule, which may ask less, and nobody would see it.
func ruleOfGroup(v identity.Visitor) (json.RawMessage, error) {
	rules, err := GroupRules(v.Rule.Groups)
	if err != nil || len(rules) == 0 {
		return nil, err
	}
	if v.GroupIDs == nil {
		return nil, errors.New("nobody read which groups the visitor is in")
	}
	at := slices.IndexFunc(rules, func(r GroupRule) bool { return slices.Contains(v.GroupIDs, r.GroupID) })
	if at < 0 {
		return nil, nil
	}
	return rules[at].Rule, nil
}

// GroupsRuled are the groups a company has a rule for, in its order. None of them may be removed: without the rule its
// people would come in by another.
func GroupsRuled(rule identity.TenantRule) ([]string, error) {
	rules, err := GroupRules(rule.Groups)
	if err != nil {
		return nil, fmt.Errorf("the rule of company %s: %w", rule.TenantID, err)
	}
	groupIDs := make([]string, 0, len(rules))
	for _, r := range rules {
		groupIDs = append(groupIDs, r.GroupID)
	}
	return groupIDs, nil
}

// EachGroup returns the rules for groups with each as change makes it, for whoever has every rule of a company ask more
// or less. A list that does not read is returned as it is, so that whoever reads it next still finds it broken.
func EachGroup(groups json.RawMessage, change func(json.RawMessage) json.RawMessage) json.RawMessage {
	rules, err := GroupRules(groups)
	if err != nil || len(rules) == 0 {
		return groups
	}
	for n := range rules {
		rules[n].Rule = change(rules[n].Rule)
	}
	changed, err := json.Marshal(rules)
	if err != nil {
		// It is no JSON, so the door reads no rule in it and opens for nobody.
		return json.RawMessage("[")
	}
	return changed
}

// GroupPart names the rule of the group at a place in the list, from 0, as a refusal does.
func GroupPart(n int) string { return "groups[" + strconv.Itoa(n) + "].rule" }

// unfitGroups says why the list of rules for groups may not be there, whatever each of them asks.
func unfitGroups(groups json.RawMessage) (string, error) {
	rules, err := GroupRules(groups)
	if err != nil {
		return "", err
	}
	if len(rules) > groupRulesMost {
		return "groups may have at most " + strconv.Itoa(groupRulesMost) + " rules", nil
	}
	named := map[string]bool{}
	for _, r := range rules {
		if r.GroupID == "" || named[r.GroupID] {
			return "groups must name each group once, and none that is empty", nil
		}
		named[r.GroupID] = true
	}
	return "", nil
}
