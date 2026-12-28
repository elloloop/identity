package tenant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/emailaddr"
)

// RemoveDomain gives a domain up, and says how many addresses were taken back with it. Whoever has the domain next
// starts with nothing. Sent again, it answers as the first time.
//
// The product's mail service gives up a domain it gave, and no other. Nobody else gives up such a one.
//
// One that was not verified is deleted and nothing else: no address was the company's by it.
func (s *Service) RemoveDomain(ctx context.Context, tenantID, domainID string) (takenBack int, err error) {
	err = s.d.DB.Change(ctx, changedMeanwhile(), func(ctx context.Context) error {
		before, err := s.ownDomain(ctx, tenantID, domainID)
		if err != nil {
			return err
		}
		if before == nil {
			takenBack, err = s.removedBefore(ctx, tenantID, domainID)
			return err
		}
		if err := mayGiveUp(identity.CallerOf(ctx), *before); err != nil {
			return err
		}
		accounts, companies, err := s.behind(ctx, *before)
		if err != nil {
			return err
		}
		if err := s.holdPeople(ctx, accounts); err != nil {
			return err
		}
		// The company is there, as it has a domain.
		if _, err := s.d.Tenants.Lock(ctx, companies...); err != nil {
			return fmt.Errorf("holding the companies a domain is about: %w", err)
		}
		if err := s.holdNames(ctx, before.Domain); err != nil {
			return err
		}

		row, err := s.ownDomain(ctx, tenantID, domainID)
		if err != nil {
			return err
		}
		if row == nil {
			takenBack, err = s.removedBefore(ctx, tenantID, domainID)
			return err
		}
		if err := mayGiveUp(identity.CallerOf(ctx), *row); err != nil {
			return err
		}
		accountsNow, companiesNow, err := s.behind(ctx, *row)
		if err != nil {
			return err
		}
		if !within(accountsNow, accounts) || !within(companiesNow, companies) {
			return changedMeanwhile()
		}
		takenBack, err = s.giveUp(ctx, *row)
		return err
	})
	if err != nil {
		return 0, err
	}
	return takenBack, nil
}

// ownDomain returns a domain of one company, or nil where the company has none with this id.
func (s *Service) ownDomain(ctx context.Context, tenantID, domainID string) (*identity.Domain, error) {
	row, err := s.d.Domains.ByID(ctx, domainID)
	if err != nil {
		return nil, fmt.Errorf("reading a domain: %w", err)
	}
	if row != nil && row.TenantID != tenantID {
		row = nil
	}
	return row, nil
}

// behind returns the accounts and the companies that change when a company gives a domain up, each once and in the
// order of their ids. Whoever has an address there or a sign-in that names one loses it, and with it a place in any
// company that hung on it. Whoever is on an alias of it gets back the address they typed.
//
// All of them are locked before anything is written, as the part that takes an address back locks them too: were the
// company held first, two companies that give up domains with the same people would wait for each other for ever. Of a
// domain that is not verified nobody loses anything.
func (s *Service) behind(ctx context.Context, d identity.Domain) (accounts, companies []string, err error) {
	if d.Status != domainVerified {
		return nil, []string{d.TenantID}, nil
	}
	accounts, companies, err = s.d.Addresses.Behind(ctx, d.Domain)
	if err != nil {
		return nil, nil, fmt.Errorf("reading who a domain is about: %w", err)
	}
	back, err := s.namesGivenBack(ctx, d)
	if err != nil {
		return nil, nil, err
	}
	accounts, companies = append(accounts, holdersOf(back)...), append(companies, d.TenantID)
	slices.Sort(accounts)
	slices.Sort(companies)
	return slices.Compact(accounts), slices.Compact(companies), nil
}

// giveUp deletes a domain that was read under the locks it needs, with everything the company had by it.
func (s *Service) giveUp(ctx context.Context, row identity.Domain) (takenBack int, err error) {
	verified := row.Status == domainVerified
	if verified {
		if err := s.nobodyBelongs(ctx, row); err != nil {
			return 0, err
		}
		if err := s.dropSignIn(ctx, row); err != nil {
			return 0, err
		}
		// This comes before anything is taken back. An address on an alias would else be read as the one under the main
		// domain, and taken from whoever has that.
		if err := s.endAliases(ctx, row); err != nil {
			return 0, err
		}
		if takenBack, err = s.takeBackOn(ctx, row); err != nil {
			return 0, err
		}
		if err := s.keepNothing(ctx, row); err != nil {
			return 0, err
		}
	}
	deleted, err := s.d.Domains.Delete(ctx, row.ID)
	if err != nil {
		return 0, fmt.Errorf("deleting a domain: %w", err)
	}
	if !deleted {
		return 0, errors.New("deleting a domain: it went although its company is held")
	}
	if verified {
		if err := s.writeRemoved(ctx, row); err != nil {
			return 0, err
		}
	}
	row.AliasOfDomainID = "" // Its own line says so already, where it stood for another.
	return takenBack, s.recordDomain(ctx, &row, nil, domainLine{
		Action: domainGivenUp, AddressesTakenBack: &takenBack, Reason: identity.CallerOf(ctx).Reason,
	})
}

// nobodyBelongs refuses while anybody belongs to the company by an address on a domain. Whoever belongs by one on an
// alias of it does not count, as they keep that address.
func (s *Service) nobodyBelongs(ctx context.Context, d identity.Domain) error {
	members, guests, err := s.d.Addresses.Belonging(ctx, d.TenantID, d.Domain)
	if err != nil {
		return fmt.Errorf("counting who belongs by a domain: %w", err)
	}
	if members+guests == 0 {
		return nil
	}
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.DomainInUse,
		"people belong to the company by an address on this domain: move them to another address first, or remove them").
		With(&identitypb.DomainInUseDetails{Members: int32(members), Guests: int32(guests)}) //nolint:gosec // Counts of rows.
}

// takeBackOn takes back every address on a domain together, also one that only a provider's sign-in names, and says how
// many they were. What hung on each goes with it, such as its app passwords and an account it alone opened, and so do
// the open invitations to an address there. An address of which only a digest is kept goes by that digest.
func (s *Service) takeBackOn(ctx context.Context, d identity.Domain) (takenBack int, err error) {
	held, err := s.namesOn(ctx, d)
	if err != nil {
		return 0, err
	}
	remembered, err := s.d.Addresses.OnlyRemembered(ctx, d.Domain)
	if err != nil {
		return 0, fmt.Errorf("reading the addresses that sign-ins name on a domain: %w", err)
	}
	names := make([]identity.Name, 0, len(held)+len(remembered))
	for _, name := range held {
		names = append(names, addressName(name))
	}
	for _, address := range remembered {
		names = append(names, addressName(identity.Identifier{Kind: identity.KindProvider, Address: address, Domain: d.Domain}))
	}
	taken, err := s.d.Leaving.Names(ctx, d.TenantID, identity.TakenWithDomain, identity.CallerOf(ctx).By(), names...)
	if err != nil {
		return 0, fmt.Errorf("taking back the addresses on a domain: %w", err)
	}
	if _, err := s.d.Invitations.RevokeOn(ctx, identity.ProjectOf(ctx).ID, d.TenantID, d.Domain); err != nil {
		return 0, fmt.Errorf("revoking the invitations to addresses on a domain: %w", err)
	}
	return taken.Addresses, nil
}

// removedBefore answers a call for a domain that is gone already, from the line its removal left.
func (s *Service) removedBefore(ctx context.Context, tenantID, domainID string) (int, error) {
	last, err := s.d.Audit.Last(ctx, tenantID, whatDomain, domainID)
	if err != nil {
		return 0, fmt.Errorf("reading what became of a domain: %w", err)
	}
	if last == nil {
		return 0, domainUnknown()
	}
	var line domainLine
	if err := json.Unmarshal(last.Details, &line); err != nil {
		return 0, fmt.Errorf("reading what became of a domain: %w", err)
	}
	if line.Action != domainGivenUp {
		return 0, domainUnknown()
	}
	if line.AddressesTakenBack == nil {
		return 0, errors.New("reading what became of a domain: its removal does not say how many addresses went")
	}
	return *line.AddressesTakenBack, nil
}

// addressName is the address of an identifier as the parts that take it back want it named. A provider's identifier
// has another value of its own, so its name is made of the address it remembers. Where only a digest is kept, that is
// the value and there is no address.
func addressName(i identity.Identifier) identity.Name {
	name := identity.Name{Kind: identity.KindEmail, Value: i.Value, Address: i.Address, Domain: i.Domain, KeyVersion: i.ValueKeyVersion}
	if i.Kind == identity.KindEmail {
		return name
	}
	if name.Value = i.Address; strings.Contains(i.Address, "@") {
		name.Value = emailaddr.Canonicalize(i.Address)
		return name
	}
	name.Address = ""
	return name
}
