package account

import (
	"cmp"
	"context"
	"fmt"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// GiveName gives a non-human identity an address of its company's as its name. It has it at once and nobody signs in
// with it. given is nil where another account has the address, and changed false where the identity has it already. A
// second one on the same domain is refused: a domain and its other names are one here.
//
// The caller holds the accounts that typed the address, the identity and the company, has seen that the identity is that
// company's, and writes the event and the audit line. No message goes to a non-human identity.
func (s *Service) GiveName(ctx context.Context, identityID string, address identity.Name, tenantID string) (given *identity.Identifier, changed bool, err error) {
	if address, err = s.onDomain(ctx, address); err != nil {
		return nil, false, err
	}
	has, free, err := s.makeRoom(ctx, identityID, address, func(own identity.Identifier) bool {
		return own.OfferedByTenantID == tenantID
	})
	if err != nil || !free {
		return nil, false, err
	}
	if has != nil {
		return has, false, nil
	}
	if err := s.oneName(ctx, identityID, address); err != nil {
		return nil, false, err
	}
	added, err := s.put(ctx, identityID, []identity.Name{address}, placed{
		Use: identity.ForName, State: identity.IdentifierActive, TenantID: tenantID,
	})
	if err != nil {
		return nil, false, err
	}
	return &added[0], true, nil
}

// oneName refuses a name for an identity that has another one on the same domain, or on another name of that domain.
func (s *Service) oneName(ctx context.Context, identityID string, address identity.Name) error {
	names, err := s.Of(ctx, identityID)
	if err != nil {
		return err
	}
	main, err := s.mainDomain(ctx, address.Domain)
	if err != nil {
		return err
	}
	for _, name := range names {
		other, err := s.mainDomain(ctx, name.Domain)
		if err != nil {
			return err
		}
		if other == main {
			return identity.Refuse(connect.CodeAlreadyExists, refusal.AddressHeld,
				"This identity has an address on this domain already. Take that one back first.")
		}
	}
	return nil
}

// mainDomain is the domain that the names on a domain are kept under: the one it is another name of, or itself.
func (s *Service) mainDomain(ctx context.Context, domain string) (string, error) {
	company, err := s.d.Rules.Controller(ctx, domain)
	if err != nil {
		return "", fmt.Errorf("reading whose domain a name is on: %w", err)
	}
	if company == nil {
		return domain, nil
	}
	return cmp.Or(company.Domain, domain), nil
}
