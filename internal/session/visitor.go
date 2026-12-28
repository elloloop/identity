package session

import (
	"cmp"
	"context"
	"fmt"
	"maps"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// membersPage is how many people of a company are read at once.
const membersPage = 500

// complete fills in what no table holds: the project's settings, the time, the network of the call, which addresses,
// attached ones too, are at a public mail provider, what the account is in the words of a claim, and the project's
// default rule for a company that has none of its own. A child of somebody is told as a person here: the family's part
// says who is one.
//
// It fails where a rule the door is decided by does not read, so a rule that is broken lets nobody in, and is never
// told to a person as a refusal. The visitor given is not changed.
func complete(v store.Visiting, ways identity.ProjectWays, public PublicMail, network string, nowMs int64) (store.Visiting, error) {
	v.Project, v.Network, v.NowMs = ways, network, nowMs
	v.Kind = visitorKind(v.Account)

	if v.Tenant.ID != "" && v.Rule.Version == 0 {
		rule, err := door.Default(ways, v.Tenant.ID)
		if err != nil {
			return store.Visiting{}, err
		}
		v.Rule = rule
	}
	controllers := make(map[string]identity.TenantRule, len(v.ControllerRules))
	for tenantID, rule := range v.ControllerRules {
		if rule.Version == 0 {
			var err error
			if rule, err = door.Default(ways, tenantID); err != nil {
				return store.Visiting{}, err
			}
		}
		controllers[tenantID] = rule
	}
	v.ControllerRules = controllers

	v.PublicMail = map[string]bool{}
	for _, i := range v.Identifiers {
		if i.Domain != "" && public.IsPublicEmailDomain(i.Domain) {
			v.PublicMail[i.ID] = true
		}
	}
	for _, login := range v.Attached {
		if login.Kind == identity.KindEmail && public.IsPublicEmailDomain(login.Value) {
			v.PublicMail[login.ID] = true
		}
	}
	if err := door.Check(v.Visitor); err != nil {
		return store.Visiting{}, err
	}
	return v, nil
}

// visitorKind is what an account is, in the words of a claim.
func visitorKind(a store.VisitedAccount) string {
	switch {
	case a.Kind == identity.UserKindNonHuman:
		return identity.ClaimNonHuman
	case a.IsAnonymous:
		return identity.ClaimAnonymous
	default:
		return identity.ClaimPerson
	}
}

// completed fills in several visitors for the call of the context, all at the same moment.
func (s *Service) completed(ctx context.Context, all []store.Visiting, nowMs int64) ([]store.Visiting, error) {
	ways, network := identity.ProjectOf(ctx).Ways, identity.CallerOf(ctx).Network
	done := make([]store.Visiting, 0, len(all))
	for _, v := range all {
		v, err := complete(v, ways, s.d.PublicMail, network, nowMs)
		if err != nil {
			return nil, err
		}
		done = append(done, v)
	}
	return done, nil
}

// at reads a session at one door, for the call of the context. It returns nil for a session that is not there.
func (s *Service) at(ctx context.Context, sid, tenantID string) (*store.Visiting, error) {
	v, err := s.d.Visitors.At(ctx, sid, tenantID)
	if err != nil {
		return nil, fmt.Errorf("reading the visitor: %w", err)
	}
	if v == nil {
		return v, nil
	}
	done, err := s.completed(ctx, []store.Visiting{*v}, s.now())
	if err != nil {
		return nil, err
	}
	return &done[0], nil
}

// Visitor returns the session at the door of a company, or at the person's own space where tenantID is empty. network
// is where the person asks from, or empty where that is not asked.
func (s *Service) Visitor(ctx context.Context, sid, tenantID, network string) (identity.Visitor, error) {
	caller := identity.CallerOf(ctx)
	caller.Network = network
	v, err := s.live(identity.WithCaller(ctx, caller), sid, tenantID)
	if err != nil {
		return identity.Visitor{}, err
	}
	if network == "" {
		return door.Anywhere(v.Visitor), nil
	}
	return v.Visitor, nil
}

// OfSession returns the visitor a session is at a company's door, with its proofs, or nil without a place there. It
// reads in the caller's transaction, so it sees what that has written.
func (s *Service) OfSession(ctx context.Context, sid, tenantID string) (*identity.Visitor, error) {
	v, err := s.at(ctx, sid, tenantID)
	if err != nil {
		return nil, err
	}
	if v == nil || v.Session.RevokedAtMs != 0 || v.Membership.ID == "" {
		return nil, nil //nolint:nilnil // Nil is "has no place there", and each caller says what that means.
	}
	return &v.Visitor, nil
}

// OfAccount returns the visitor an account is at the door of a company, or at the person's own space where tenantID is
// empty, with nobody signed in: it proved nothing, was never in, and calls from no network, whoever the call of the
// context is. It reads in the caller's transaction, and returns nil for an account that is not there.
//
// A company the account has no place in, or that is not there, comes back without a place. Whether the account itself may
// be used is not asked here: one that is suspended or merged into another is returned like any other.
func (s *Service) OfAccount(ctx context.Context, userID, tenantID string) (*identity.Visitor, error) {
	found, err := s.d.Visitors.Of(ctx, userID, tenantID)
	if err != nil {
		return nil, fmt.Errorf("reading an account at a door: %w", err)
	}
	if found == nil {
		return nil, nil //nolint:nilnil // Nil is "no such account", and each caller says what that means.
	}
	caller := identity.CallerOf(ctx)
	caller.Network = ""
	done, err := s.completed(identity.WithCaller(ctx, caller), []store.Visiting{*found}, s.now())
	if err != nil {
		return nil, err
	}
	return &done[0].Visitor, nil
}

// OfTenant returns a visitor for every active place in a company, without proofs. on are the company's own sign-ins to
// count as turned on, whatever their state is, and no other of its sign-ins counts.
//
// A person that cannot be read fails the whole answer: a count that leaves somebody out would tell an owner that nobody
// is shut out.
func (s *Service) OfTenant(ctx context.Context, tenantID string, on []identity.SignInConnection) ([]identity.Visitor, error) {
	var visitors []identity.Visitor
	nowMs, after := s.now(), ""
	for {
		page, err := s.d.Visitors.InTenant(ctx, tenantID, after, membersPage)
		if err != nil {
			return nil, fmt.Errorf("reading the people of a company: %w", err)
		}
		people, err := s.completed(ctx, page, nowMs)
		if err != nil {
			return nil, err
		}
		for _, v := range people {
			v.Connections = connectionsWith(v, tenantID, on)
			visitors = append(visitors, v.Visitor)
			after = v.Account.ID
		}
		if len(page) < membersPage {
			return visitors, nil
		}
	}
}

// connectionsWith are the sign-ins of companies for a visitor's addresses, as they would be if of one company's these
// were on and no others. Of those, the one that names the domain of an address comes before the one for every domain
// no other names.
func connectionsWith(v store.Visiting, tenantID string, on []identity.SignInConnection) map[string]string {
	connections := maps.Clone(v.Connections)
	if connections == nil {
		connections = map[string]string{}
	}
	for _, i := range v.Identifiers {
		if v.ControlledBy[i.ID] != tenantID {
			continue
		}
		named, forTheRest := "", ""
		for _, connection := range on {
			switch connection.DomainID {
			case v.DomainIDs[i.ID]:
				named = connection.ID
			case "":
				forTheRest = connection.ID
			}
		}
		if id := cmp.Or(named, forTheRest); id != "" {
			connections[i.ID] = id
		} else {
			delete(connections, i.ID)
		}
	}
	return connections
}

// OfPlaces returns a visitor for each of these places, wherever they are, in the order given, without proofs. A place
// that is gone is left out.
func (s *Service) OfPlaces(ctx context.Context, membershipIDs ...string) ([]identity.Visitor, error) {
	found, err := s.d.Visitors.AtPlaces(ctx, membershipIDs)
	if err != nil {
		return nil, fmt.Errorf("reading the people of some places: %w", err)
	}
	people, err := s.completed(ctx, found, s.now())
	if err != nil {
		return nil, err
	}
	visitors := make([]identity.Visitor, 0, len(people))
	for _, v := range people {
		visitors = append(visitors, v.Visitor)
	}
	return visitors, nil
}
