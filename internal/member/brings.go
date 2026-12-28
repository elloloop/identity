package member

import (
	"context"
	"fmt"

	"github.com/elloloop/identity/internal/identity"
)

// Brings says whether a company brings the reader of an address into a project that makes accounts only for whoever was
// asked for. An invitation that waits for them does, and so does the domain of the address where its company lets people
// join by themselves, each only where the project's owner lets companies do that.
//
// A company somebody made by themselves brings nobody, or anybody could open the project to whom they like. Whatever the
// invitations say, the domain is asked too, so the time it takes does not tell which of them it was.
func (s *Service) Brings(ctx context.Context, address identity.Name) (bool, error) {
	byInvitation, byDomain, err := s.d.Access.Brings(ctx)
	if err != nil {
		return false, fmt.Errorf("reading by what a company brings people here: %w", err)
	}
	var invited, joins bool
	if byInvitation {
		if invited, err = s.Waits(ctx, address); err != nil {
			return false, err
		}
	}
	if byDomain {
		if joins, err = s.joinsOnceProved(ctx, address); err != nil {
			return false, err
		}
	}
	return invited || joins, nil
}

// joinsOnceProved says whether somebody who proves an address now may join the company of its domain by themselves. An
// address that is kept as a digest names no domain any more, so it opens none.
func (s *Service) joinsOnceProved(ctx context.Context, address identity.Name) (bool, error) {
	if address.Kind != identity.KindEmail || address.KeyVersion != 0 {
		return false, nil
	}
	company, err := s.controller(ctx, address.Domain)
	if err != nil {
		return false, err
	}
	by, err := s.openedBy(ctx, standingAddress{
		Identifier: identity.Identifier{Kind: address.Kind, Address: address.Address, Domain: address.Domain, ProvedAtMs: s.now()},
		controller: company,
	}, nil)
	if err != nil {
		return false, err
	}
	return by != nil && by.company.CreatedBy == "", nil
}
