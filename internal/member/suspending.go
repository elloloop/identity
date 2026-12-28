package member

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/identity"
)

// switchedOff is why a session ended whose company switched its holder off.
const switchedOff = "account_suspended"

// Suspend switches somebody off in a company, and with them every address the company gave them. Nothing is freed and
// nothing is lost: Resume brings all of it back. Somebody else who names one of the addresses is not touched.
//
// Somebody without a place in the company is switched off all the same, as the addresses may let them in elsewhere.
// Suspending twice is suspending once.
func (s *Service) Suspend(ctx context.Context, tenantID, userID, by string) error {
	return s.changes(ctx, func(ctx context.Context) error {
		projectID := identity.ProjectOf(ctx).ID
		names, err := s.oursOf(ctx, tenantID, userID)
		if err != nil {
			return err
		}
		if err := s.shutProofs(ctx, names); err != nil {
			return err
		}
		g, err := s.gatherHuman(ctx, tenantID, userID, names)
		if err != nil {
			return err
		}
		u := g.user(userID)
		if u == nil {
			return nil
		}
		place, err := s.lockPlace(ctx, tenantID, userID)
		if err != nil {
			return err
		}
		if takesPart(place) {
			// The last active owner is refused here, before anything is written.
			if err := s.stop(ctx, tenantID, userID, identity.SuspendedByDirectory); err != nil {
				return err
			}
		}
		off, err := s.d.People.SetAside(ctx, userID, identifierIDs(g.of(userID)))
		if err != nil {
			return fmt.Errorf("switching off the names of an account: %w", err)
		}
		for _, i := range off {
			if _, err := s.Pause(ctx, identity.Places{IdentifierID: i.ID, NotTenantID: tenantID}, pausedSwitched); err != nil {
				return err
			}
		}
		if len(off) > 0 {
			if _, err := s.d.Proving.Unproved(ctx, projectID, identifierIDs(off), identity.End{Why: switchedOff, By: by}); err != nil {
				return fmt.Errorf("ending the sessions of names that are switched off: %w", err)
			}
		}
		if u.ManagedByTenantID == tenantID {
			return s.shutMade(ctx, userID, by)
		}
		return nil
	})
}

// shutMade signs out everywhere an account that the company made, as every way of it is the company's, and ends its
// links and codes that wait. Its caller has the account locked.
func (s *Service) shutMade(ctx context.Context, userID, by string) error {
	projectID := identity.ProjectOf(ctx).ID
	revoked, err := s.d.TenantInvitations.RevokeSetups(ctx, projectID, userID)
	if err != nil {
		return fmt.Errorf("ending the set-up links of an account: %w", err)
	}
	if revoked > 0 {
		if _, err := s.d.People.NextSetup(ctx, userID); err != nil {
			return fmt.Errorf("numbering the set-up of an account: %w", err)
		}
	}
	if _, err := s.d.Ending.Sessions(ctx, projectID, userID, identity.End{Why: switchedOff, By: by}); err != nil {
		return fmt.Errorf("ending the sessions of an account: %w", err)
	}
	return nil
}

// Resume undoes Suspend, and nothing that a person did: a place that an admin or the product's staff suspended stays
// suspended, which is no error. Whoever wants to know reads the place. The names that Suspend switched off sign in again
// all the same, as they may open other companies.
//
// A place in another company that the person moved to another address meanwhile stays there, and a place here that was
// removed meanwhile is not made again. Sessions, visits and app sessions that ended stay ended: they begin again when
// the person enters.
func (s *Service) Resume(ctx context.Context, tenantID, userID string) error {
	return s.changes(ctx, func(ctx context.Context) error {
		names, err := s.oursOf(ctx, tenantID, userID)
		if err != nil {
			return err
		}
		g, err := s.gatherHuman(ctx, tenantID, userID, names)
		if err != nil {
			return err
		}
		if g.user(userID) == nil {
			return nil
		}
		on, err := s.d.People.PutBack(ctx, userID, identifierIDs(g.of(userID)))
		if err != nil {
			return fmt.Errorf("switching on the names of an account: %w", err)
		}
		if err := s.resumePlace(ctx, tenantID, userID); err != nil {
			return err
		}
		return s.openElsewhere(ctx, tenantID, on)
	})
}

// resumePlace opens the place of somebody whom the directory switched off, on the address it hangs on. It stays paused
// where it was paused before, where its end came meanwhile, or where its address went meanwhile.
func (s *Service) resumePlace(ctx context.Context, tenantID, userID string) error {
	place, err := s.lockPlace(ctx, tenantID, userID)
	if err != nil {
		return err
	}
	if place == nil || place.Status != identity.PlaceSuspended || place.SuspendedBy != identity.SuspendedByDirectory {
		return nil
	}
	ids, err := s.d.People.Of(ctx, userID)
	if err != nil {
		return fmt.Errorf("reading the names of an account: %w", err)
	}
	next := *place
	next.SuspendedBy, next.UpdatedAtMs = "", s.now()
	switch {
	case place.PausedReason != "":
	case pastEnd(*place, next.UpdatedAtMs):
		next.PausedReason = pausedEnded
	case place.IdentifierID != "" && hangsOn(ids, place.IdentifierID) == nil:
		next.PausedReason = pausedTakenBack
	}
	change, details := changeRestored, map[string]string(nil)
	next.Status = identity.PlaceActive
	if next.PausedReason != "" {
		next.Status = identity.PlacePaused
		change, details = changePaused, map[string]string{"reason": next.PausedReason, "from": place.Status}
	}
	if err := s.rewrite(ctx, next, place.Status); err != nil {
		return err
	}
	return s.news(ctx, place, next, change, details)
}

// identifierIDs returns the ids of identifiers.
func identifierIDs(ids []identity.Identifier) []string {
	out := make([]string, len(ids))
	for i, one := range ids {
		out[i] = one.ID
	}
	return out
}

// oursOf returns the names of an account that are a company's: every address on a domain it verified, and for an
// account it made its username too. An address that a sign-in at a provider only names is among them.
func (s *Service) oursOf(ctx context.Context, tenantID, userID string) ([]identity.Name, error) {
	u, err := s.d.People.User(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("reading an account: %w", err)
	}
	if u == nil {
		return nil, nil
	}
	ids, err := s.d.People.Of(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("reading the names of an account: %w", err)
	}
	domains, err := s.d.Domains.Of(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("reading the domains of a company: %w", err)
	}
	var names []identity.Name
	for _, i := range companysOwn(*u, ids, domains, tenantID) {
		name := i.Name()
		if i.Kind == identity.KindProvider || i.Kind == identity.KindCompany {
			if name, err = s.namedBy(ctx, i); err != nil {
				return nil, err
			}
		}
		if !slices.ContainsFunc(names, func(n identity.Name) bool { return n.Value == name.Value }) {
			names = append(names, name)
		}
	}
	return names, nil
}

// namedBy returns the address that a sign-in at a provider or a company names, as a name that can be held. Of one that
// is kept as a digest, the digest is the value.
func (s *Service) namedBy(ctx context.Context, i identity.Identifier) (identity.Name, error) {
	if !strings.Contains(i.Address, "@") {
		return identity.Name{Kind: identity.KindEmail, Value: i.Address, Domain: i.Domain, KeyVersion: i.ValueKeyVersion}, nil
	}
	name, err := s.d.People.Typed(ctx, identity.KindEmail, i.Address)
	if err != nil {
		return identity.Name{}, fmt.Errorf("reading the address a sign-in names: %w", err)
	}
	return name, nil
}

// companysOwn returns those of an account's identifiers that are a company's.
func companysOwn(u identity.User, ids []identity.Identifier, domains []identity.Domain, tenantID string) []identity.Identifier {
	return slices.DeleteFunc(slices.Clone(ids), func(i identity.Identifier) bool {
		made := i.Kind == identity.KindUsername && u.ManagedByTenantID == tenantID
		return !made && !onDomainOf(domains, i)
	})
}
