package connection

import (
	"context"
	"fmt"
	"slices"

	"github.com/elloloop/identity/internal/identity"
)

// Of returns a company's connections, drafts included.
func (s *Service) Of(ctx context.Context, tenantID string) ([]identity.SignInConnection, error) {
	return s.deps.Connections.Of(ctx, tenantID)
}

// For returns the connection that is on for a verified domain, or nil. It asks nothing of the outside, so it may
// stand in the way of every sign-in.
func (s *Service) For(ctx context.Context, domain string) (*identity.SignInConnection, error) {
	if !companyWayTaken(ctx) {
		return nil, nil //nolint:nilnil // Nil is "no connection speaks for it", as identity.Connections says.
	}
	c, err := s.deps.Rules.Controller(ctx, domain)
	if err != nil {
		return nil, fmt.Errorf("finding the company of a domain: %w", err)
	}
	if c == nil {
		return nil, nil //nolint:nilnil // As above.
	}
	rows, err := s.deps.Connections.Of(ctx, c.TenantID)
	if err != nil {
		return nil, fmt.Errorf("reading the connections of a domain's company: %w", err)
	}
	return pick(rows, c.DomainID), nil
}

// ProviderSince returns when a connection was first tried with the provider it has now, or 0 where it is not there or was
// never on. Whoever it named before that had an account at another provider.
func (s *Service) ProviderSince(ctx context.Context, connectionID string) (int64, error) {
	c, err := s.deps.Connections.ByID(ctx, connectionID)
	if err != nil {
		return 0, fmt.Errorf("reading a connection: %w", err)
	}
	if c == nil {
		return 0, nil
	}
	set, err := readSettings(*c)
	if err != nil {
		return 0, err
	}
	return set.Provider.SinceMs, nil
}

// companyWayTaken says whether the project lets its companies use a sign-in of their own.
func companyWayTaken(ctx context.Context) bool {
	ways := identity.ProjectOf(ctx).Ways
	return ways.CompanySignIn && slices.Contains(ways.Allowed, identity.WayCompany)
}

// pick returns the one connection that speaks for a domain of the company's: the one made for it, or else the one
// made for every domain no other names. Only one that is on counts.
func pick(rows []identity.SignInConnection, domainID string) *identity.SignInConnection {
	var forOthers *identity.SignInConnection
	for i := range rows {
		switch row := &rows[i]; {
		case row.State != StateOn:
		case row.DomainID == domainID:
			return row
		case row.DomainID == "":
			forOthers = row
		}
	}
	return forOthers
}

// speaksFor says whether a connection may name an address on a domain. The domain must be one its own company
// verified. For a draft it says what will hold once the draft is on. rows are the connections of the company, and c is
// the company on the domain, or nil.
func speaksFor(conn identity.SignInConnection, c *identity.Controller, rows []identity.SignInConnection) bool {
	if c == nil || c.TenantID != conn.TenantID {
		return false
	}
	if conn.DomainID != "" {
		return conn.DomainID == c.DomainID
	}
	// The one a draft replaces is not another: it is gone once the draft is on.
	return !slices.ContainsFunc(rows, func(row identity.SignInConnection) bool {
		return row.State == StateOn && row.DomainID == c.DomainID && row.ID != conn.ReplacesID
	})
}
