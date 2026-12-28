package tenant

import (
	"context"
	"fmt"
	"slices"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// giveName gives one of the company's own non-human identities an address as its name, which people write to. It has it
// at once, no message goes there, and it is no way in. An identity of a person's, or of another company's, gets none
// here, also where it has a place in this company.
func (s *Service) giveName(ctx context.Context, tenantID, identityID, typed string) (Address, error) {
	var shown Address
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		held, err := s.holdAddress(ctx, tenantID, typed, "", identityID)
		if err != nil {
			return err
		}
		who, err := s.nonHumans.Get(ctx, identity.ProjectOf(ctx).ID, identityID)
		if err != nil {
			return fmt.Errorf("reading whose a non-human identity is: %w", err)
		}
		if who == nil || who.OwnerTenantID != tenantID {
			return noAddressTarget()
		}
		given, changed, err := s.d.People.GiveName(ctx, identityID, held.name, tenantID)
		if err != nil {
			return fmt.Errorf("giving a non-human identity an address: %w", err)
		}
		if given == nil {
			return addressHeld()
		}
		if changed {
			if err := s.gave(ctx, identityID, given.ID, held.name.Address, Offering{TenantID: tenantID, AtOnce: true}); err != nil {
				return err
			}
		}
		shown, err = s.shownAddress(ctx, tenantID, given.ID)
		return err
	})
	if err != nil {
		return Address{}, err
	}
	return shown, nil
}

// namesChanging returns every name that a domain's going to another company changes: those that get back the value they
// were typed with, and those of the non-human identities there.
func (s *Service) namesChanging(ctx context.Context, d identity.Domain) ([]identity.Identifier, error) {
	names, err := s.namesGivenBack(ctx, d)
	if err != nil {
		return nil, err
	}
	only, err := s.onlyNames(ctx, d)
	return append(names, only...), err
}

// onlyNames returns the addresses on a domain that are the names of non-human identities.
func (s *Service) onlyNames(ctx context.Context, d identity.Domain) ([]identity.Identifier, error) {
	names, err := s.namesOn(ctx, d)
	return slices.DeleteFunc(names, func(name identity.Identifier) bool { return name.Use != identity.ForName }), err
}

// freeNames takes the addresses of non-human identities on a domain back, before the domain goes to another company.
// The caller has locked the identities.
func (s *Service) freeNames(ctx context.Context, d identity.Domain) error {
	only, err := s.onlyNames(ctx, d)
	if err != nil {
		return err
	}
	names := make([]identity.Name, len(only))
	for i, name := range only {
		names[i] = addressName(name)
	}
	by := identity.CallerOf(ctx).By()
	if _, err := s.d.Leaving.Names(ctx, d.TenantID, identity.TakenWithDomain, by, names...); err != nil {
		return fmt.Errorf("taking back the names of non-human identities on a domain: %w", err)
	}
	return nil
}

func addressHeld() error {
	return identity.Refuse(connect.CodeAlreadyExists, refusal.AddressHeld, "somebody has this address already")
}
