package tenant

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
)

// GroupGone takes the rule for a group out of a company's rule, in the transaction that is about to delete the group:
// the company's directory did, whose word is the company's own. The rule that is left has the next version, so whoever
// has the one before open reads it again before they save. Where the company has no rule for the group, nothing is
// written.
//
// Whoever was in the group comes in by another rule from then on, and what the one before opened is asked for again, as
// after SetRule. Nobody is asked whether that shuts them out, as a directory that is refused sends the same message
// again for ever. The audit line has what the rule for the group was, and those it shuts out are told.
//
// It holds the company, so a rule for the group that is saved at the same moment is either taken out here or refused, as
// there is no such group any more. The caller holds the accounts it needs before, and locks the group after.
func (s *Service) GroupGone(ctx context.Context, tenantID, groupID string) error {
	was, err := s.Hold(ctx, tenantID)
	if err != nil {
		return err
	}
	ruled, err := door.GroupsRuled(was)
	if err != nil {
		return fmt.Errorf("reading the rules a company has for its groups: %w", err)
	}
	if !slices.Contains(ruled, groupID) {
		return nil
	}
	c, err := withoutGroup(was, groupID)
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
	places, err := s.placesElsewhere(ctx, tenantID)
	if err != nil {
		return err
	}
	c.shutOut.Members, c.shutOut.Guests, c.newly = inside(visitors, c.was, c.next)
	c.shutOut.Used = usedElsewhere(places)
	if c.shutOut.NonHumans, err = s.nonHumansOut(ctx, tenantID, c.doors.NonHuman); err != nil {
		return err
	}
	_, _, err = s.apply(ctx, c)
	return err
}

// withoutGroup is the change that takes the rule for one group out of a rule and leaves everything else as it is
// written.
func withoutGroup(was identity.TenantRule, groupID string) (change, error) {
	left, err := door.GroupRules(was.Groups)
	if err != nil {
		return change{}, err
	}
	at := slices.IndexFunc(left, func(group door.GroupRule) bool { return group.GroupID == groupID })
	if at < 0 {
		return change{}, fmt.Errorf("the rule of company %s has none for the group", was.TenantID)
	}
	gone := groupRuleChange{GroupID: groupID, What: groupRuleRemoved}
	next := was
	if next.Groups, err = json.Marshal(slices.Delete(left, at, at+1)); err != nil {
		return change{}, fmt.Errorf("writing the rules for groups of company %s: %w", was.TenantID, err)
	}
	wasDoors, err := ReadDoors(was)
	if err != nil {
		return change{}, err
	}
	doors, err := ReadDoors(next)
	if err != nil {
		return change{}, err
	}
	return change{
		was: was, next: next, wasDoors: wasDoors, doors: doors, fields: []string{partGroups}, groups: []groupRuleChange{gone},
	}, nil
}
