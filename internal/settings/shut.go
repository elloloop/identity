package settings

import (
	"context"
	"fmt"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// shutBy says whether a change of what the project allows would leave companies with one rule a door that nobody can
// come in by, where somebody could before. One that nobody could enter before either is not this change's doing, and
// would otherwise stop every change of the project until its owner put it right.
func shutBy(doors store.CompanyDoors, before, after identity.ProjectWays) (bool, error) {
	open, err := opens(doors, after)
	if err != nil || open {
		return false, err
	}
	return opens(doors, before)
}

// opens says whether each door these companies have can be met by somebody.
func opens(doors store.CompanyDoors, ways identity.ProjectWays) (bool, error) {
	rule, err := ruleOf(doors, ways)
	open := false
	if err == nil {
		open, err = door.Opens(rule, ways, doors.Connected)
	}
	if err != nil {
		return false, fmt.Errorf("reading the rule of %d companies: %w", doors.Companies, err)
	}
	return open, nil
}

// ruleOf is the rule companies with these doors use, as far as it says who can come in. Those that set none have the
// project's default one, so a change of that can shut them too.
func ruleOf(doors store.CompanyDoors, ways identity.ProjectWays) (identity.TenantRule, error) {
	if !doors.Own {
		return door.Default(ways, "")
	}
	return identity.TenantRule{
		Members: doors.Members, Guests: doors.Guests, GuestsAllowed: doors.GuestsAllowed,
		Ours: doors.Ours, Children: doors.Children, Groups: doors.Groups,
		AddressWays: doors.AddressWays, AddressProviders: doors.AddressProviders,
	}, nil
}

// shutOut counts the companies of the project in the context that a change of what it allows would shut.
func (s *Service) shutOut(ctx context.Context, before, after identity.ProjectWays) (int, error) {
	all, err := s.projects.Doors(ctx)
	if err != nil {
		return 0, fmt.Errorf("reading the rules of a project's companies: %w", err)
	}
	before, after = s.InForce(before), s.InForce(after)
	shut := 0
	for _, doors := range all {
		is, err := shutBy(doors, before, after)
		if err != nil {
			return 0, err
		}
		if is {
			shut += doors.Companies
		}
	}
	return shut, nil
}
