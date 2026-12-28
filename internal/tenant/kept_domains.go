package tenant

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/identity"
)

// keepWith moves what the company keeps for nobody along with a change of which domain stands for which. A domain that
// becomes another name of one has nothing of its own any more, as its addresses are that one's. One that is another
// name no longer goes on keeping what it kept so far.
//
// It comes once the change is written and before any name gets another value.
func (s *Service) keepWith(ctx context.Context, change aliasing) error {
	domain, main := strings.ToLower(change.domain.Domain), strings.ToLower(change.main.Domain)
	from, to, stay := domain, main, false
	switch change.action {
	case domainSwapped:
		from, to = main, domain
	case domainUnaliased:
		from, to, stay = main, domain, true
	}
	if err := s.d.People.KeepElsewhere(ctx, change.domain.TenantID, from, to, stay); err != nil {
		return fmt.Errorf("moving what a company keeps to another domain: %w", err)
	}
	return nil
}

// keptAgainst returns the addresses that a company keeps for nobody on one of two domains and that somebody has on the
// other, where one of the two becomes another name of the other. Each reads as it would under the main one.
func (s *Service) keptAgainst(ctx context.Context, change aliasing) ([]string, error) {
	if change.action != domainAliased {
		return nil, nil
	}
	aside, err := s.clashing(ctx, change.domain, change.there, append([]identity.Domain{change.main}, change.others...)...)
	if err != nil {
		return nil, err
	}
	there, err := s.clashing(ctx, change.main, change.moving, change.domain)
	if err != nil {
		return nil, err
	}
	held := slices.Concat(aside, there)
	for i, mailbox := range held {
		held[i] = mailbox + "@" + strings.ToLower(change.main.Domain)
	}
	return held, nil
}

// clashing returns what stands before the "@" of the addresses that a company keeps on one domain and that somebody has
// on some others, in their order. names are those that somebody has there. An address that only a sign-in at a provider
// names counts too, as somebody comes in by it.
func (s *Service) clashing(ctx context.Context, on identity.Domain, names []identity.Identifier, others ...identity.Domain) ([]string, error) {
	kept, err := s.kept.On(ctx, on.TenantID, strings.ToLower(on.Domain))
	if err != nil {
		return nil, fmt.Errorf("reading the addresses that are kept on a domain: %w", err)
	}
	if len(kept) == 0 {
		return nil, nil
	}
	var has []string
	for _, name := range names {
		has = append(has, mailboxOf(name.Value))
	}
	for _, other := range others {
		remembered, err := s.d.Addresses.OnlyRemembered(ctx, other.Domain)
		if err != nil {
			return nil, fmt.Errorf("reading the addresses that sign-ins name on a domain: %w", err)
		}
		for _, address := range remembered {
			has = append(has, mailboxOf(addressName(identity.Identifier{Kind: identity.KindProvider, Address: address}).Value))
		}
	}
	var clash []string
	for _, row := range kept {
		if mailbox := mailboxOf(row.Address); slices.Contains(has, mailbox) {
			clash = append(clash, mailbox)
		}
	}
	return clash, nil
}

// keepNothing ends that a company keeps any address on a domain that is its own no more, once the domain's other names
// have ended: each of those goes on keeping them.
func (s *Service) keepNothing(ctx context.Context, d identity.Domain) error {
	if err := s.d.People.KeepNone(ctx, d.TenantID, strings.ToLower(d.Domain)); err != nil {
		return fmt.Errorf("ending what a company keeps on a domain: %w", err)
	}
	return nil
}

func mailboxOf(address string) string {
	mailbox, _, _ := strings.Cut(address, "@")
	return mailbox
}
