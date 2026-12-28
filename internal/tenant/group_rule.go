package tenant

import (
	"cmp"
	"context"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
)

// What a saving does to the rule for one group, in the words of the audit line. One that moved holds before or after
// other groups' than it did, which is another rule for whoever is in two of them.
const (
	groupRuleAdded   = "added"
	groupRuleRemoved = "removed"
	groupRuleChanged = "changed"
	groupRuleMoved   = "moved"
)

// groupRuleChange is one thing that is done to the rule for one group. Fields are those of its door that change, where it
// had one before and has one after.
type groupRuleChange struct {
	GroupID string   `json:"group_id"`
	What    string   `json:"what"`
	Fields  []string `json:"fields,omitempty"`
}

// changedGroups says what happens to the rule for each group between two tidied lists. A group whose rule changes and
// moves is in the answer twice.
func changedGroups(was, next []identity.GroupRule) []groupRuleChange {
	var changes []groupRuleChange
	before, after := ruledGroups(was), ruledGroups(next)
	for _, groupID := range newlyNamed(after, before) {
		changes = append(changes, groupRuleChange{GroupID: groupID, What: groupRuleRemoved})
	}
	for _, group := range next {
		at := slices.Index(before, group.GroupID)
		if at < 0 {
			changes = append(changes, groupRuleChange{GroupID: group.GroupID, What: groupRuleAdded})
			continue
		}
		if fields := changedInDoor(was[at].Rule, group.Rule); len(fields) > 0 {
			changes = append(changes, groupRuleChange{GroupID: group.GroupID, What: groupRuleChanged, Fields: fields})
		}
	}
	stayed := keeping(before, func(id string) bool { return slices.Contains(after, id) })
	stay := keeping(after, func(id string) bool { return slices.Contains(before, id) })
	for place, groupID := range stay {
		if slices.Index(stayed, groupID) != place {
			changes = append(changes, groupRuleChange{GroupID: groupID, What: groupRuleMoved})
		}
	}
	return changes
}

// changedInDoor names the fields two doors differ in, in the order of the alphabet.
func changedInDoor(was, next identity.DoorRule) []string {
	var fields []string
	before := doorValues(was)
	for name, value := range doorValues(next) {
		if !reflect.DeepEqual(before[name], value) {
			fields = append(fields, name)
		}
	}
	slices.Sort(fields)
	return fields
}

// changedInGroups names the fields that change in the rule for any group, each once, where both lists are for the same
// groups in the same order.
func changedInGroups(was, next []identity.GroupRule) []string {
	var fields []string
	for place := range next {
		for _, name := range changedInDoor(was[place].Rule, next[place].Rule) {
			fields = append(fields, partGroups+"."+name)
		}
	}
	slices.Sort(fields)
	return slices.Compact(fields)
}

// ruledGroups are the groups that rules are for, in their order.
func ruledGroups(rules []identity.GroupRule) []string {
	groupIDs := make([]string, 0, len(rules))
	for _, group := range rules {
		groupIDs = append(groupIDs, group.GroupID)
	}
	return groupIDs
}

// groupFields names what a saving changes in the rules for groups as a refusal does: by the place each has in the list
// that is to be saved.
func groupFields(changes []groupRuleChange, next []identity.GroupRule) []string {
	var fields []string
	for _, changed := range changes {
		at := slices.IndexFunc(next, func(group identity.GroupRule) bool { return group.GroupID == changed.GroupID })
		if at < 0 {
			continue
		}
		if changed.What == groupRuleAdded {
			fields = append(fields, door.GroupPart(at))
		}
		for _, name := range changed.Fields {
			fields = append(fields, door.GroupPart(at)+"."+name)
		}
	}
	return fields
}

// fixedInGroups names what the rules for groups that a change adds or changes say otherwise than a part of the rule, where
// only the product's staff may change that field of the part. Without it an admin would put everybody into a group, and
// be rid of what they may not change. A rule for a group that stays as it is is not asked, also where it moves.
func fixedInGroups(c change) []string {
	parts := map[string]identity.DoorRule{partMembers: c.doors.Members, partGuests: c.doors.Guests}
	if c.doors.Ours != nil {
		parts[partOurs] = *c.doors.Ours
	}
	type fixedField struct {
		name  string
		value any
	}
	var kept []fixedField
	for part, asks := range parts {
		for name, value := range doorValues(asks) {
			if !isChangeable(part+"."+name, c.was.AdminsMayChange) {
				kept = append(kept, fixedField{name, value})
			}
		}
	}
	var fixed []string
	for place, group := range c.doors.Groups {
		isNew := func(changed groupRuleChange) bool {
			return changed.GroupID == group.GroupID && changed.What != groupRuleMoved
		}
		if !slices.ContainsFunc(c.groups, isNew) {
			continue
		}
		asks := doorValues(group.Rule)
		for _, field := range kept {
			if !reflect.DeepEqual(asks[field.name], field.value) {
				fixed = append(fixed, door.GroupPart(place)+"."+field.name)
			}
		}
	}
	slices.Sort(fixed)
	return slices.Compact(fixed)
}

// staysOpen refuses to move people into or out of a group that the rule has one of its own for, where whoever does it, or
// every owner, could not come in any more. Whoever moves comes in by another rule from then on, so it asks what a change
// of the rule does. The caller holds the company and has moved them.
func (s *Service) staysOpen(ctx context.Context, tenantID string) error {
	rule, err := s.Of(ctx, tenantID)
	if err != nil {
		return err
	}
	on, err := s.signInsOn(ctx, tenantID)
	if err != nil {
		return err
	}
	visitors, err := s.d.Visitors.OfTenant(ctx, tenantID, on)
	if err != nil {
		return fmt.Errorf("reading the people of a company: %w", err)
	}
	if err := s.mustPass(ctx, rule, visitors); err != nil {
		return err
	}
	return leavesAnOwner(visitors, rule)
}

// inGroup reads the name of a field in the rule for a group, such as groups[3].rule.ways: the place of the group, and
// the field, or empty for the whole of that rule.
func inGroup(field string) (place int, name string, is bool) {
	number, name, found := strings.Cut(strings.TrimPrefix(field, partGroups+"["), "].rule")
	place, err := strconv.Atoi(number)
	part := door.GroupPart(place)
	if !found || err != nil || place < 0 || field != part && !strings.HasPrefix(field, part+".") {
		return 0, "", false
	}
	return place, strings.TrimPrefix(name, "."), true
}

// cutField splits the name of a field of a rule into the part it is in and its name there. The rule for one group is a
// part like the others.
func cutField(field string) (part, name string, inPart bool) {
	if place, name, is := inGroup(field); is {
		return door.GroupPart(place), name, name != ""
	}
	return strings.Cut(field, ".")
}

// byGroup is a fault with each group by its id. What was wrong before a change and is wrong after it are the same
// words then, also where a group that is gone moved the others up.
func (f fault) byGroup(groups []identity.GroupRule) fault {
	for place, group := range groups {
		part, named := door.GroupPart(place), partGroups+"."+cmp.Or(group.GroupID, "none")
		f.field = strings.ReplaceAll(f.field, part, named)
		f.says = strings.ReplaceAll(f.says, part, named)
	}
	return f
}
